// Package ecs collects the Elastic Container Service view of an AWS account:
// clusters, services, task definitions, and the tasks actually running.
//
// It exists to close the compute→image join the rest of the graph cannot make.
// The flagship toxic combination (docs/01-mvp-scope.md §1) is "internet-exposed
// compute + a role that can pass any role + a critical CVE in its container
// image", and the rule engine performs that last hop through a node attribute
// literally named "image" (internal/rules, "Collector conventions"). None of
// the other collectors can set it: an EC2 instance runs an AMI, a Lambda
// function runs a zip, and an ECR repository is the registry, not the workload.
// The task definition is where AWS records which image a workload runs, so this
// is the only collector that can make the flagship rule fire on a real account.
//
// # What lands in the graph
//
// Clusters, services and task definitions become resource nodes keyed by ARN.
// The task definition carries the image references and the container posture
// facts; the service carries the runtime posture — desired and running counts,
// launch type, awsvpc public-IP assignment, attached load balancers — and
// mirrors its task definition's image attrs so a rule anchored on the service
// can reach the same join without a second hop.
//
// Two edge families come out of this collector, and only two:
//
//   - can-assume from a task definition to its task role and to its execution
//     role, distinguished by the "role_type" edge attr. This is the edge that
//     ties a container workload to an identity: whoever gets code execution in
//     the container reads the task role's credentials from the task metadata
//     endpoint, exactly as an EC2 instance reads its instance profile. The
//     privilege-escalation detectors traverse can-assume, so without this edge
//     a compromised container is a dead end in the graph.
//   - the same can-assume edges from the service, tagged
//     source="ecs-service", because the credentials a service's tasks hold are
//     the credentials of the task definition it runs. The built-in rules anchor
//     on "AWS::ECS::Service" and chain from there, and a service with no
//     identity edge could never satisfy them.
//
// # What deliberately does not land in the graph
//
// No exposes edge, to graph.Internet or to anything else. Two reasons, and both
// matter:
//
// Internet reachability is the exposure collector's exclusive determination. It
// is the only collector that reads security groups, NACLs, subnet routes and
// load balancer schemes, which is what the question actually requires. A
// service with an internet-facing load balancer attached and no route to an
// internet gateway is not reachable, and a collector that inferred "public"
// from the presence of a LoadBalancers block would manufacture exactly the
// false critical that makes a security tool ignorable. The load balancer target
// groups are recorded as the "load_balancers" node attr instead, so the two
// slices can be correlated by whoever holds both.
//
// A service to its cluster, and a service to its task definition, are not
// exposes edges either. In this codebase exposes means a network path — "a
// resource fronts another", the load-balancer and CloudFront-origin shape. A
// cluster containing a service is namespacing, and a service referencing a task
// definition is configuration; neither carries traffic. Modeling containment as
// exposes would corrupt the one edge kind whose meaning the rule engine and the
// reports depend on, so both relationships are node attrs: "cluster" and
// "task_definition".
//
// # Failure model
//
// Per-object failures are warnings and collection continues: one unreadable
// task definition must never discard an otherwise complete account scan. ECS
// also reports missing identifiers inline, in the Failures array of a describe
// response rather than as an error, and those are recorded too. Collect returns
// an error only when the whole pass produced nothing — no client, no graph, or
// both top-level enumerations refusing.
//
// Every call is a read of the control plane. Nothing here execs into a
// container, reads an image layer, or touches block storage
// (docs/04-legal-guardrails.md §1).
package ecs

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsecs "github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"

	"github.com/nitzama1/osprey/internal/graph"
)

// CloudFormation-style node types, matching the vocabulary the rule files match
// on (internal/rules, "Collector conventions").
const (
	TypeCluster        = "AWS::ECS::Cluster"
	TypeService        = "AWS::ECS::Service"
	TypeTaskDefinition = "AWS::ECS::TaskDefinition"
)

// Provenance and role tags stamped on the identity edges, so a report can say
// which ECS object granted the credentials and in which capacity.
const (
	sourceTaskDefinition = "ecs-task-definition"
	sourceService        = "ecs-service"

	// roleTypeTask is the role the containers themselves receive, via the task
	// metadata endpoint. Code execution in the container is code execution as
	// this role.
	roleTypeTask = "task"
	// roleTypeExecution is the role the ECS agent uses on the task's behalf to
	// pull images and ship logs. It is a weaker but still real identity: it
	// commonly holds ecr:GetAuthorizationToken and secretsmanager:GetSecretValue
	// for the task's injected secrets.
	roleTypeExecution = "execution"
)

// Collector reads the ECS control plane of one account and region.
//
// ECS is an interface so tests inject fakes; a nil client makes Collect a
// no-op error rather than an accidental credential lookup. A Collector is
// single-use per pass and is not safe for concurrent use.
type Collector struct {
	ECS API

	// Region labels nodes whose ARN does not name one. ECS ARNs always do, so
	// this is only a fallback for a malformed response.
	Region string

	warnings []string
}

// New builds a Collector over the real ECS client.
func New(cfg aws.Config) *Collector {
	return &Collector{ECS: awsecs.NewFromConfig(cfg), Region: cfg.Region}
}

// Collect folds the account's container workloads into g.
//
// The order is forced by the data: services and running tasks name the task
// definitions that matter, and services mirror attributes resolved from their
// task definition, so every revision is described before any node is emitted.
func (c *Collector) Collect(ctx context.Context, g *graph.Graph) error {
	if g == nil {
		return errors.New("ecs: nil graph")
	}
	if c.ECS == nil {
		return errors.New("ecs: no client configured")
	}
	c.warnings = nil

	clusters, clusterErr := c.loadClusters(ctx)
	if clusterErr != nil {
		c.warnf("ecs:ListClusters: %v", clusterErr)
	}

	var services []ecstypes.Service
	var tasks []ecstypes.Task
	for _, cl := range clusters {
		arn := deref(cl.ClusterArn)
		if arn == "" {
			continue
		}
		services = append(services, c.loadServices(ctx, arn)...)
		tasks = append(tasks, c.loadTasks(ctx, arn)...)
	}

	defARNs, defErr := c.loadTaskDefinitionARNs(ctx)
	if defErr != nil {
		c.warnf("ecs:ListTaskDefinitions: %v", defErr)
	}

	// Nothing enumerated and both enumerations refused: there is no partial
	// result to report, only a broken pass.
	if clusterErr != nil && defErr != nil && len(clusters) == 0 && len(defARNs) == 0 {
		return fmt.Errorf("ecs: no objects could be enumerated: %s", strings.Join(c.warnings, "; "))
	}

	// A revision a live service or a running task references is in scope even
	// when it has been deregistered and so never appeared in the ACTIVE list.
	// Appending blindly and deduping once is linear; testing membership per
	// reference would rescan the whole revision list for every service.
	for _, svc := range services {
		defARNs = append(defARNs, deref(svc.TaskDefinition))
	}
	for _, t := range tasks {
		defARNs = append(defARNs, deref(t.TaskDefinitionArn))
	}
	defARNs = dedupe(defARNs)

	running := runningTaskCounts(tasks)

	defs := make(map[string]*taskDefView, len(defARNs))
	for _, arn := range defARNs {
		td, ok := c.describeTaskDefinition(ctx, arn)
		if !ok {
			continue
		}
		if view := c.emitTaskDefinition(g, td, running[arn]); view != nil {
			defs[view.arn] = view
		}
	}

	for _, cl := range clusters {
		c.emitCluster(g, cl)
	}
	for _, svc := range services {
		c.emitService(g, svc, defs)
	}
	return nil
}

// Warnings reports the per-object and per-page failures of the most recent
// Collect, each prefixed with the API operation that produced it. The caller
// maps these onto model.ScannerError and marks the scan partial.
func (c *Collector) Warnings() []string { return c.warnings }

func (c *Collector) warnf(format string, args ...any) {
	c.warnings = append(c.warnings, fmt.Sprintf(format, args...))
}

// runningTaskCounts tallies the running tasks per task definition revision, so
// a template that nothing is executing can be told apart from production.
func runningTaskCounts(tasks []ecstypes.Task) map[string]int {
	counts := make(map[string]int, len(tasks))
	for _, t := range tasks {
		if arn := deref(t.TaskDefinitionArn); arn != "" {
			counts[arn]++
		}
	}
	return counts
}
