package ecs

import (
	"context"
	"slices"

	awsecs "github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

// maxPages bounds every paginated read. A service that keeps handing back the
// same token, or an account larger than this, stops the loop instead of
// spinning forever; the same-token guard in advance catches the common case of
// a client that never clears its token.
const maxPages = 500

// Describe batch limits imposed by the ECS API. Sending more identifiers than
// these in one call is a validation error, so every describe chunks its input.
const (
	describeClustersBatch = 100
	describeServicesBatch = 10
	describeTasksBatch    = 100
)

// loadClusters reads every cluster in the account. A mid-pagination failure
// returns the ARNs that did arrive alongside the error, so one bad page does
// not erase the clusters already listed.
func (c *Collector) loadClusters(ctx context.Context) ([]ecstypes.Cluster, error) {
	var arns []string
	var token *string
	var listErr error
	for range maxPages {
		out, err := c.ECS.ListClusters(ctx, &awsecs.ListClustersInput{NextToken: token})
		if err != nil {
			listErr = err
			break
		}
		if out == nil {
			break
		}
		arns = append(arns, out.ClusterArns...)
		if !advance(&token, out.NextToken) {
			break
		}
	}

	var clusters []ecstypes.Cluster
	for batch := range slices.Chunk(arns, describeClustersBatch) {
		out, err := c.ECS.DescribeClusters(ctx, &awsecs.DescribeClustersInput{
			Clusters: batch,
			Include:  []ecstypes.ClusterField{ecstypes.ClusterFieldSettings},
		})
		if err != nil {
			c.warnf("ecs:DescribeClusters(%s): %v", summarize(batch), err)
			continue
		}
		if out == nil {
			continue
		}
		clusters = append(clusters, out.Clusters...)
		c.noteFailures("ecs:DescribeClusters", out.Failures)
	}
	return clusters, listErr
}

// loadServices reads every service in one cluster. Failures are warnings
// against that cluster: an unreadable cluster must not discard the others.
func (c *Collector) loadServices(ctx context.Context, cluster string) []ecstypes.Service {
	var arns []string
	var token *string
	for range maxPages {
		out, err := c.ECS.ListServices(ctx, &awsecs.ListServicesInput{
			Cluster:   new(cluster),
			NextToken: token,
		})
		if err != nil {
			c.warnf("ecs:ListServices(%s): %v", cluster, err)
			break
		}
		if out == nil {
			break
		}
		arns = append(arns, out.ServiceArns...)
		if !advance(&token, out.NextToken) {
			break
		}
	}

	var services []ecstypes.Service
	for batch := range slices.Chunk(arns, describeServicesBatch) {
		out, err := c.ECS.DescribeServices(ctx, &awsecs.DescribeServicesInput{
			Cluster:  new(cluster),
			Services: batch,
		})
		if err != nil {
			c.warnf("ecs:DescribeServices(%s): %v", summarize(batch), err)
			continue
		}
		if out == nil {
			continue
		}
		services = append(services, out.Services...)
		c.noteFailures("ecs:DescribeServices", out.Failures)
	}
	return services
}

// loadTasks reads the tasks a cluster is currently meant to be running. They
// are what separates a task definition that describes production from one of
// the dozens of stale revisions every account accumulates.
func (c *Collector) loadTasks(ctx context.Context, cluster string) []ecstypes.Task {
	var arns []string
	var token *string
	for range maxPages {
		out, err := c.ECS.ListTasks(ctx, &awsecs.ListTasksInput{
			Cluster:       new(cluster),
			DesiredStatus: ecstypes.DesiredStatusRunning,
			NextToken:     token,
		})
		if err != nil {
			c.warnf("ecs:ListTasks(%s): %v", cluster, err)
			break
		}
		if out == nil {
			break
		}
		arns = append(arns, out.TaskArns...)
		if !advance(&token, out.NextToken) {
			break
		}
	}

	var tasks []ecstypes.Task
	for batch := range slices.Chunk(arns, describeTasksBatch) {
		out, err := c.ECS.DescribeTasks(ctx, &awsecs.DescribeTasksInput{
			Cluster: new(cluster),
			Tasks:   batch,
		})
		if err != nil {
			c.warnf("ecs:DescribeTasks(%s): %v", summarize(batch), err)
			continue
		}
		if out == nil {
			continue
		}
		tasks = append(tasks, out.Tasks...)
		c.noteFailures("ecs:DescribeTasks", out.Failures)
	}
	return tasks
}

// loadTaskDefinitionARNs lists the active task definition revisions. Only
// ACTIVE revisions are enumerated — an account keeps every revision it has ever
// registered, and describing thousands of deregistered templates costs a great
// many API calls to learn about images nothing can run. Revisions that are
// deregistered but still referenced by a live service or a running task are
// picked up separately, from those references.
func (c *Collector) loadTaskDefinitionARNs(ctx context.Context) ([]string, error) {
	var arns []string
	var token *string
	for range maxPages {
		out, err := c.ECS.ListTaskDefinitions(ctx, &awsecs.ListTaskDefinitionsInput{
			Status:    ecstypes.TaskDefinitionStatusActive,
			NextToken: token,
		})
		if err != nil {
			return arns, err
		}
		if out == nil {
			return arns, nil
		}
		arns = append(arns, out.TaskDefinitionArns...)
		if !advance(&token, out.NextToken) {
			break
		}
	}
	return arns, nil
}

// describeTaskDefinition reads one revision. A failure here is per-object: the
// remaining task definitions still land in the graph.
func (c *Collector) describeTaskDefinition(ctx context.Context, arn string) (ecstypes.TaskDefinition, bool) {
	out, err := c.ECS.DescribeTaskDefinition(ctx, &awsecs.DescribeTaskDefinitionInput{
		TaskDefinition: new(arn),
	})
	if err != nil {
		c.warnf("ecs:DescribeTaskDefinition(%s): %v", arn, err)
		return ecstypes.TaskDefinition{}, false
	}
	if out == nil || out.TaskDefinition == nil {
		c.warnf("ecs:DescribeTaskDefinition(%s): empty response", arn)
		return ecstypes.TaskDefinition{}, false
	}
	return *out.TaskDefinition, true
}

// noteFailures records the per-identifier failures ECS reports inline instead
// of as an error. A missing cluster or a service deleted mid-scan arrives this
// way, and dropping it silently would make the collector claim a completeness
// it does not have.
func (c *Collector) noteFailures(op string, failures []ecstypes.Failure) {
	for _, f := range failures {
		reason := deref(f.Reason)
		if detail := deref(f.Detail); detail != "" {
			reason += ": " + detail
		}
		if reason == "" {
			reason = "unspecified failure"
		}
		c.warnf("%s(%s): %s", op, deref(f.Arn), reason)
	}
}

// advance moves a pagination cursor forward, reporting whether another page is
// worth requesting. A repeated or empty token ends the loop.
func advance(cursor **string, next *string) bool {
	if next == nil || *next == "" {
		return false
	}
	if *cursor != nil && **cursor == *next {
		return false
	}
	*cursor = new(*next)
	return true
}
