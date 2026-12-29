package ecs

import (
	"context"
	"slices"
	"strings"
	"testing"

	awsecs "github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"

	"github.com/nitzama1/osprey/internal/graph"
)

const (
	prodCluster    = "arn:aws:ecs:eu-west-1:111122223333:cluster/prod"
	batchCluster   = "arn:aws:ecs:eu-west-1:111122223333:cluster/batch"
	apiService     = "arn:aws:ecs:eu-west-1:111122223333:service/prod/api"
	webService     = "arn:aws:ecs:eu-west-1:111122223333:service/prod/web"
	apiTaskDef     = "arn:aws:ecs:eu-west-1:111122223333:task-definition/api:7"
	webTaskDef     = "arn:aws:ecs:eu-west-1:111122223333:task-definition/web:2"
	sidecarTaskDef = "arn:aws:ecs:eu-west-1:111122223333:task-definition/sidecar:1"
	taskRole       = "arn:aws:iam::111122223333:role/api-task"
	execRole       = "arn:aws:iam::111122223333:role/ecs-execution"
	apiImage       = "111122223333.dkr.ecr.eu-west-1.amazonaws.com/api:1.4.2"
)

func container(name, image string) ecstypes.ContainerDefinition {
	return ecstypes.ContainerDefinition{Name: new(name), Image: new(image)}
}

func taskDef(arn, family string, revision int32, containers ...ecstypes.ContainerDefinition) ecstypes.TaskDefinition {
	return ecstypes.TaskDefinition{
		TaskDefinitionArn:    new(arn),
		Family:               new(family),
		Revision:             revision,
		NetworkMode:          ecstypes.NetworkModeAwsvpc,
		Status:               ecstypes.TaskDefinitionStatusActive,
		ContainerDefinitions: containers,
	}
}

func collect(t *testing.T, f *fakeECS) (*Collector, *graph.Graph) {
	t.Helper()
	c := &Collector{ECS: f, Region: "eu-west-1"}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	return c, g
}

func node(t *testing.T, g *graph.Graph, id string) *graph.Node {
	t.Helper()
	n, ok := g.Node(id)
	if !ok {
		t.Fatalf("node %q missing from graph", id)
	}
	return n
}

func attr(t *testing.T, g *graph.Graph, id, key string) string {
	t.Helper()
	return node(t, g, id).Attrs[key]
}

// edgeAttrs returns the attrs of the (from, to, kind) edge, or nil.
func edgeAttrs(g *graph.Graph, from, to string, kind graph.EdgeKind) map[string]string {
	for e := range g.OutKind(from, kind) {
		if e.To == to {
			return e.Attrs
		}
	}
	return nil
}

// TestCollectPaginatesEveryList walks two pages of clusters, two pages of
// services in each cluster and two pages of task definitions, and requires
// every object from every page to reach the graph. Reading only page one is
// the failure mode that silently under-reports an account, and it looks
// identical to a correct scan from the outside.
func TestCollectPaginatesEveryList(t *testing.T) {
	f := &fakeECS{
		clusterPages: []*awsecs.ListClustersOutput{
			{ClusterArns: []string{prodCluster}, NextToken: new("c2")},
			{ClusterArns: []string{batchCluster}},
		},
		clusters: map[string]ecstypes.Cluster{
			prodCluster:  {ClusterArn: new(prodCluster), ClusterName: new("prod"), Status: new("ACTIVE")},
			batchCluster: {ClusterArn: new(batchCluster), ClusterName: new("batch"), Status: new("ACTIVE")},
		},
		servicePages: map[string][]*awsecs.ListServicesOutput{
			prodCluster: {
				{ServiceArns: []string{apiService}, NextToken: new("s2")},
				{ServiceArns: []string{webService}},
			},
		},
		services: map[string]ecstypes.Service{
			apiService: {
				ServiceArn: new(apiService), ServiceName: new("api"),
				ClusterArn: new(prodCluster), TaskDefinition: new(apiTaskDef),
			},
			webService: {
				ServiceArn: new(webService), ServiceName: new("web"),
				ClusterArn: new(prodCluster), TaskDefinition: new(webTaskDef),
			},
		},
		defPages: []*awsecs.ListTaskDefinitionsOutput{
			{TaskDefinitionArns: []string{apiTaskDef}, NextToken: new("d2")},
			{TaskDefinitionArns: []string{webTaskDef}},
		},
		defs: map[string]ecstypes.TaskDefinition{
			apiTaskDef: taskDef(apiTaskDef, "api", 7, container("api", apiImage)),
			webTaskDef: taskDef(webTaskDef, "web", 2, container("web", "nginx:1.27")),
		},
	}
	c, g := collect(t, f)

	for _, want := range []struct{ id, typ string }{
		{prodCluster, TypeCluster},
		{batchCluster, TypeCluster},
		{apiService, TypeService},
		{webService, TypeService},
		{apiTaskDef, TypeTaskDefinition},
		{webTaskDef, TypeTaskDefinition},
	} {
		if got := node(t, g, want.id).Type; got != want.typ {
			t.Errorf("node %q type = %q, want %q", want.id, got, want.typ)
		}
	}
	if len(c.Warnings()) != 0 {
		t.Errorf("unexpected warnings: %v", c.Warnings())
	}
	if got := f.calls["ListClusters"]; got != 2 {
		t.Errorf("ListClusters called %d times, want 2", got)
	}
	if got := f.calls["ListServices:"+prodCluster]; got != 2 {
		t.Errorf("ListServices called %d times, want 2", got)
	}
	if got := f.calls["ListTaskDefinitions"]; got != 2 {
		t.Errorf("ListTaskDefinitions called %d times, want 2", got)
	}
}

// TestSingleContainerImageAttr pins the exact join key. The rule engine matches
// the image attr against what a scanner reported, so any rewriting of the
// reference — normalizing the registry host, expanding the tag — turns every
// image join into a silent no-op.
func TestSingleContainerImageAttr(t *testing.T) {
	f := &fakeECS{
		defPages: []*awsecs.ListTaskDefinitionsOutput{{TaskDefinitionArns: []string{apiTaskDef}}},
		defs: map[string]ecstypes.TaskDefinition{
			apiTaskDef: taskDef(apiTaskDef, "api", 7, container("api", apiImage)),
		},
	}
	_, g := collect(t, f)

	if got := attr(t, g, apiTaskDef, "image"); got != apiImage {
		t.Errorf("image = %q, want %q", got, apiImage)
	}
	if got := attr(t, g, apiTaskDef, "images"); got != apiImage {
		t.Errorf("images = %q, want %q", got, apiImage)
	}
	if got := attr(t, g, apiTaskDef, "image_count"); got != "1" {
		t.Errorf("image_count = %q, want 1", got)
	}
	if got := node(t, g, apiTaskDef).Name; got != "api:7" {
		t.Errorf("name = %q, want api:7", got)
	}
	if got := node(t, g, apiTaskDef).Region; got != "eu-west-1" {
		t.Errorf("region = %q, want eu-west-1", got)
	}
}

// TestMultiContainerPreservesEveryImage requires that a sidecar task loses
// nothing: the primary is the essential container rather than whichever
// container happens to be listed first, and every distinct reference survives
// in images.
func TestMultiContainerPreservesEveryImage(t *testing.T) {
	logRouter := container("log-router", "public.ecr.aws/aws-observability/aws-for-fluent-bit:2.32.0")
	logRouter.Essential = new(false)
	app := container("app", apiImage)
	proxy := container("proxy", "envoyproxy/envoy:v1.31")

	f := &fakeECS{
		defPages: []*awsecs.ListTaskDefinitionsOutput{{TaskDefinitionArns: []string{sidecarTaskDef}}},
		defs: map[string]ecstypes.TaskDefinition{
			sidecarTaskDef: taskDef(sidecarTaskDef, "sidecar", 1, logRouter, app, proxy),
		},
	}
	_, g := collect(t, f)

	if got := attr(t, g, sidecarTaskDef, "image"); got != apiImage {
		t.Errorf("image = %q, want the first essential container's image %q", got, apiImage)
	}
	want := strings.Join([]string{deref(logRouter.Image), apiImage, deref(proxy.Image)}, ",")
	if got := attr(t, g, sidecarTaskDef, "images"); got != want {
		t.Errorf("images = %q, want %q", got, want)
	}
	if got := attr(t, g, sidecarTaskDef, "image_count"); got != "3" {
		t.Errorf("image_count = %q, want 3", got)
	}
	if got := attr(t, g, sidecarTaskDef, "container_count"); got != "3" {
		t.Errorf("container_count = %q, want 3", got)
	}
}

// TestRoleEdgesDistinguishTaskFromExecution is the compute→identity link the
// privilege-escalation detectors traverse. Both roles must be reachable and
// must be told apart: the task role is what code in the container holds, the
// execution role is what the agent uses on its behalf.
func TestRoleEdgesDistinguishTaskFromExecution(t *testing.T) {
	td := taskDef(apiTaskDef, "api", 7, container("api", apiImage))
	td.TaskRoleArn = new(taskRole)
	td.ExecutionRoleArn = new(execRole)

	f := &fakeECS{
		clusterPages: []*awsecs.ListClustersOutput{{ClusterArns: []string{prodCluster}}},
		clusters: map[string]ecstypes.Cluster{
			prodCluster: {ClusterArn: new(prodCluster), ClusterName: new("prod")},
		},
		servicePages: map[string][]*awsecs.ListServicesOutput{
			prodCluster: {{ServiceArns: []string{apiService}}},
		},
		services: map[string]ecstypes.Service{
			apiService: {
				ServiceArn: new(apiService), ServiceName: new("api"),
				ClusterArn: new(prodCluster), TaskDefinition: new(apiTaskDef),
			},
		},
		defPages: []*awsecs.ListTaskDefinitionsOutput{{TaskDefinitionArns: []string{apiTaskDef}}},
		defs:     map[string]ecstypes.TaskDefinition{apiTaskDef: td},
	}
	_, g := collect(t, f)

	cases := []struct {
		from, to, source, roleType string
	}{
		{apiTaskDef, taskRole, sourceTaskDefinition, roleTypeTask},
		{apiTaskDef, execRole, sourceTaskDefinition, roleTypeExecution},
		{apiService, taskRole, sourceService, roleTypeTask},
		{apiService, execRole, sourceService, roleTypeExecution},
	}
	for _, tc := range cases {
		attrs := edgeAttrs(g, tc.from, tc.to, graph.EdgeCanAssume)
		if attrs == nil {
			t.Fatalf("missing can-assume edge %s -> %s", tc.from, tc.to)
		}
		if attrs["role_type"] != tc.roleType {
			t.Errorf("edge %s -> %s role_type = %q, want %q", tc.from, tc.to, attrs["role_type"], tc.roleType)
		}
		if attrs["source"] != tc.source {
			t.Errorf("edge %s -> %s source = %q, want %q", tc.from, tc.to, attrs["source"], tc.source)
		}
	}
	if got := attr(t, g, apiTaskDef, "task_role_arn"); got != taskRole {
		t.Errorf("task_role_arn = %q, want %q", got, taskRole)
	}
	if got := attr(t, g, apiTaskDef, "execution_role_arn"); got != execRole {
		t.Errorf("execution_role_arn = %q, want %q", got, execRole)
	}
}

// TestNoRolesEmitsNoEdges: a task definition without roles is the common case
// for a stateless container that calls nothing, and inventing an edge for it
// would manufacture escalation paths out of nothing.
func TestNoRolesEmitsNoEdges(t *testing.T) {
	f := &fakeECS{
		defPages: []*awsecs.ListTaskDefinitionsOutput{{TaskDefinitionArns: []string{webTaskDef}}},
		defs: map[string]ecstypes.TaskDefinition{
			webTaskDef: taskDef(webTaskDef, "web", 2, container("web", "nginx:1.27")),
		},
	}
	_, g := collect(t, f)

	if g.EdgeCount() != 0 {
		var got []string
		for e := range g.Edges() {
			got = append(got, string(e.Kind)+" "+e.From+" -> "+e.To)
		}
		t.Errorf("expected no edges, got %v", got)
	}
	n := node(t, g, webTaskDef)
	for _, key := range []string{"task_role_arn", "execution_role_arn"} {
		if _, ok := n.Attrs[key]; ok {
			t.Errorf("attr %q present on a role-less task definition", key)
		}
	}
}

// TestDescribeTaskDefinitionFailureIsWarning: one denied revision must cost one
// warning, not the scan. The warning names the operation and the ARN so a
// report can say exactly what was not read.
func TestDescribeTaskDefinitionFailureIsWarning(t *testing.T) {
	f := &fakeECS{
		defPages: []*awsecs.ListTaskDefinitionsOutput{
			{TaskDefinitionArns: []string{apiTaskDef, webTaskDef, sidecarTaskDef}},
		},
		defs: map[string]ecstypes.TaskDefinition{
			apiTaskDef:     taskDef(apiTaskDef, "api", 7, container("api", apiImage)),
			sidecarTaskDef: taskDef(sidecarTaskDef, "sidecar", 1, container("app", "alpine:3.20")),
		},
		defErr: map[string]error{webTaskDef: boom("describe")},
	}
	c, g := collect(t, f)

	if _, ok := g.Node(webTaskDef); ok {
		t.Error("the failed revision must not appear in the graph")
	}
	for _, id := range []string{apiTaskDef, sidecarTaskDef} {
		if _, ok := g.Node(id); !ok {
			t.Errorf("revision %q was dropped by an unrelated failure", id)
		}
	}
	want := "ecs:DescribeTaskDefinition(" + webTaskDef + "): describe exploded"
	if got := c.Warnings(); !slices.Contains(got, want) {
		t.Errorf("warnings = %v, want one equal to %q", got, want)
	}
	if len(c.Warnings()) != 1 {
		t.Errorf("warnings = %v, want exactly one", c.Warnings())
	}
}

// TestNeverEmitsInternetEdge is the boundary between this slice and the
// exposure collector. A service with a public IP and two load balancers in
// front of it still says nothing about internet reachability here: only the
// collector that reads security groups, route tables and NACLs can decide that,
// and a duplicated claim from this side would be a critical finding no network
// path supports.
func TestNeverEmitsInternetEdge(t *testing.T) {
	td := taskDef(apiTaskDef, "api", 7, container("api", apiImage))
	td.TaskRoleArn = new(taskRole)
	td.ExecutionRoleArn = new(execRole)

	svc := ecstypes.Service{
		ServiceArn: new(apiService), ServiceName: new("api"),
		ClusterArn: new(prodCluster), TaskDefinition: new(apiTaskDef),
		LaunchType: ecstypes.LaunchTypeFargate,
		NetworkConfiguration: &ecstypes.NetworkConfiguration{
			AwsvpcConfiguration: &ecstypes.AwsVpcConfiguration{
				Subnets:        []string{"subnet-a", "subnet-b"},
				SecurityGroups: []string{"sg-1"},
				AssignPublicIp: ecstypes.AssignPublicIpEnabled,
			},
		},
		LoadBalancers: []ecstypes.LoadBalancer{
			{TargetGroupArn: new("arn:aws:elasticloadbalancing:eu-west-1:111122223333:targetgroup/api/abc")},
			{LoadBalancerName: new("legacy-elb")},
		},
	}

	f := &fakeECS{
		clusterPages: []*awsecs.ListClustersOutput{{ClusterArns: []string{prodCluster}}},
		clusters: map[string]ecstypes.Cluster{
			prodCluster: {ClusterArn: new(prodCluster), ClusterName: new("prod")},
		},
		servicePages: map[string][]*awsecs.ListServicesOutput{
			prodCluster: {{ServiceArns: []string{apiService}}},
		},
		services: map[string]ecstypes.Service{apiService: svc},
		taskPages: map[string][]*awsecs.ListTasksOutput{
			prodCluster: {{TaskArns: []string{"task-1"}}},
		},
		tasks: map[string]ecstypes.Task{
			"task-1": {TaskArn: new("task-1"), TaskDefinitionArn: new(apiTaskDef), ClusterArn: new(prodCluster)},
		},
		defPages: []*awsecs.ListTaskDefinitionsOutput{{TaskDefinitionArns: []string{apiTaskDef}}},
		defs:     map[string]ecstypes.TaskDefinition{apiTaskDef: td},
	}
	_, g := collect(t, f)

	if _, ok := g.Node(graph.Internet); ok {
		t.Fatal("the Internet sentinel must not be created by this collector")
	}
	for e := range g.Edges() {
		if e.To == graph.Internet || e.From == graph.Internet {
			t.Errorf("edge touching the Internet sentinel: %+v", e)
		}
		if e.Kind == graph.EdgeExposes {
			t.Errorf("exposes edge emitted by the ECS collector: %+v", e)
		}
		if e.Kind != graph.EdgeCanAssume {
			t.Errorf("unexpected edge kind %q: %+v", e.Kind, e)
		}
	}
	if g.IsInternetExposed(apiService) {
		t.Error("service must not be marked internet-exposed by this collector")
	}

	// The facts the exposure slice needs to correlate are still recorded.
	if got := attr(t, g, apiService, "public_ip"); got != "true" {
		t.Errorf("public_ip = %q, want true", got)
	}
	wantLBs := "arn:aws:elasticloadbalancing:eu-west-1:111122223333:targetgroup/api/abc,legacy-elb"
	if got := attr(t, g, apiService, "load_balancers"); got != wantLBs {
		t.Errorf("load_balancers = %q, want %q", got, wantLBs)
	}
}

// TestServiceRelationshipsAreAttrs pins the modeling decision: containment and
// configuration are node attrs, because exposes means a network path in this
// codebase and a cluster does not carry traffic.
func TestServiceRelationshipsAreAttrs(t *testing.T) {
	svc := ecstypes.Service{
		ServiceArn: new(apiService), ServiceName: new("api"),
		ClusterArn: new(prodCluster), TaskDefinition: new(apiTaskDef),
		DesiredCount: 4, RunningCount: 3, PendingCount: 1,
		LaunchType:         ecstypes.LaunchTypeFargate,
		SchedulingStrategy: ecstypes.SchedulingStrategyReplica,
		Status:             new("ACTIVE"),
		RoleArn:            new("arn:aws:iam::111122223333:role/aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS"),
	}
	f := &fakeECS{
		clusterPages: []*awsecs.ListClustersOutput{{ClusterArns: []string{prodCluster}}},
		clusters: map[string]ecstypes.Cluster{
			prodCluster: {
				ClusterArn: new(prodCluster), ClusterName: new("prod"), Status: new("ACTIVE"),
				ActiveServicesCount: 1, RunningTasksCount: 3,
				Settings: []ecstypes.ClusterSetting{{
					Name:  ecstypes.ClusterSettingNameContainerInsights,
					Value: new("enabled"),
				}},
			},
		},
		servicePages: map[string][]*awsecs.ListServicesOutput{
			prodCluster: {{ServiceArns: []string{apiService}}},
		},
		services: map[string]ecstypes.Service{apiService: svc},
		defPages: []*awsecs.ListTaskDefinitionsOutput{{TaskDefinitionArns: []string{apiTaskDef}}},
		defs: map[string]ecstypes.TaskDefinition{
			apiTaskDef: taskDef(apiTaskDef, "api", 7, container("api", apiImage)),
		},
	}
	_, g := collect(t, f)

	want := map[string]string{
		"cluster":             prodCluster,
		"task_definition":     apiTaskDef,
		"desired_count":       "4",
		"running_count":       "3",
		"pending_count":       "1",
		"launch_type":         "FARGATE",
		"scheduling_strategy": "REPLICA",
		"status":              "ACTIVE",
		"network_mode":        "awsvpc",
		"image":               apiImage,
		"execute_command":     "false",
		"service_role_arn":    deref(svc.RoleArn),
	}
	for k, v := range want {
		if got := attr(t, g, apiService, k); got != v {
			t.Errorf("service attr %q = %q, want %q", k, got, v)
		}
	}
	if g.EdgeCount() != 0 {
		t.Errorf("expected no edges between service, cluster and task definition; got %d", g.EdgeCount())
	}
	if got := attr(t, g, prodCluster, "container_insights"); got != "enabled" {
		t.Errorf("container_insights = %q, want enabled", got)
	}
	// The scheduler's own service-linked role is a fact, never an identity the
	// workload can reach.
	if attrs := edgeAttrs(g, apiService, deref(svc.RoleArn), graph.EdgeCanAssume); attrs != nil {
		t.Error("the ECS service-linked role must not become a can-assume edge")
	}
}

// TestContainerPostureAggregation checks the two directions the per-container
// flags fold in: one privileged container is enough to compromise the host,
// while a read-only root filesystem only helps when every container has one.
func TestContainerPostureAggregation(t *testing.T) {
	lax := container("app", apiImage)
	strict := container("proxy", "envoyproxy/envoy:v1.31")
	strict.Privileged = new(true)
	strict.ReadonlyRootFilesystem = new(true)

	allStrict := container("only", "alpine:3.20")
	allStrict.ReadonlyRootFilesystem = new(true)

	f := &fakeECS{
		defPages: []*awsecs.ListTaskDefinitionsOutput{
			{TaskDefinitionArns: []string{apiTaskDef, webTaskDef}},
		},
		defs: map[string]ecstypes.TaskDefinition{
			apiTaskDef: taskDef(apiTaskDef, "api", 7, lax, strict),
			webTaskDef: taskDef(webTaskDef, "web", 2, allStrict),
		},
	}
	_, g := collect(t, f)

	if got := attr(t, g, apiTaskDef, "privileged"); got != "true" {
		t.Errorf("privileged = %q, want true when any container is privileged", got)
	}
	if got := attr(t, g, apiTaskDef, "readonly_root_filesystem"); got != "false" {
		t.Errorf("readonly_root_filesystem = %q, want false when one container is writable", got)
	}
	if got := attr(t, g, webTaskDef, "privileged"); got != "false" {
		t.Errorf("privileged = %q, want an explicit false", got)
	}
	if got := attr(t, g, webTaskDef, "readonly_root_filesystem"); got != "true" {
		t.Errorf("readonly_root_filesystem = %q, want true", got)
	}
}

// TestDeregisteredRevisionStillReferencedIsCollected: ListTaskDefinitions only
// enumerates ACTIVE revisions, but a service keeps running the revision it was
// deployed with after that revision is deregistered. Missing it would lose the
// image of a workload that is actually in production.
func TestDeregisteredRevisionStillReferencedIsCollected(t *testing.T) {
	inactive := taskDef(webTaskDef, "web", 2, container("web", "nginx:1.21"))
	inactive.Status = ecstypes.TaskDefinitionStatusInactive

	f := &fakeECS{
		clusterPages: []*awsecs.ListClustersOutput{{ClusterArns: []string{prodCluster}}},
		clusters: map[string]ecstypes.Cluster{
			prodCluster: {ClusterArn: new(prodCluster), ClusterName: new("prod")},
		},
		servicePages: map[string][]*awsecs.ListServicesOutput{
			prodCluster: {{ServiceArns: []string{webService}}},
		},
		services: map[string]ecstypes.Service{
			webService: {
				ServiceArn: new(webService), ServiceName: new("web"),
				ClusterArn: new(prodCluster), TaskDefinition: new(webTaskDef),
			},
		},
		taskPages: map[string][]*awsecs.ListTasksOutput{
			prodCluster: {{TaskArns: []string{"task-1", "task-2"}}},
		},
		tasks: map[string]ecstypes.Task{
			"task-1": {TaskArn: new("task-1"), TaskDefinitionArn: new(webTaskDef)},
			"task-2": {TaskArn: new("task-2"), TaskDefinitionArn: new(webTaskDef)},
		},
		defPages: []*awsecs.ListTaskDefinitionsOutput{{TaskDefinitionArns: []string{apiTaskDef}}},
		defs: map[string]ecstypes.TaskDefinition{
			apiTaskDef: taskDef(apiTaskDef, "api", 7, container("api", apiImage)),
			webTaskDef: inactive,
		},
	}
	_, g := collect(t, f)

	if got := attr(t, g, webTaskDef, "image"); got != "nginx:1.21" {
		t.Errorf("deregistered but running revision image = %q, want nginx:1.21", got)
	}
	if got := attr(t, g, webTaskDef, "running_tasks"); got != "2" {
		t.Errorf("running_tasks = %q, want 2", got)
	}
	if got := attr(t, g, apiTaskDef, "running_tasks"); got != "0" {
		t.Errorf("running_tasks = %q, want an explicit 0", got)
	}
	// Each revision is described exactly once even though the service, the
	// tasks and the ACTIVE listing all name one.
	if got := len(f.describedDefs); got != 2 {
		t.Errorf("DescribeTaskDefinition called %d times for 2 revisions: %v", got, f.describedDefs)
	}
}

// TestDescribeServicesBatching: DescribeServices accepts ten identifiers per
// call, and exceeding that is a validation error rather than a partial answer.
func TestDescribeServicesBatching(t *testing.T) {
	var arns []string
	services := map[string]ecstypes.Service{}
	for i := range 23 {
		arn := "arn:aws:ecs:eu-west-1:111122223333:service/prod/svc-" + string(rune('a'+i))
		arns = append(arns, arn)
		services[arn] = ecstypes.Service{
			ServiceArn: new(arn), ServiceName: new("svc"), ClusterArn: new(prodCluster),
		}
	}
	f := &fakeECS{
		clusterPages: []*awsecs.ListClustersOutput{{ClusterArns: []string{prodCluster}}},
		clusters: map[string]ecstypes.Cluster{
			prodCluster: {ClusterArn: new(prodCluster), ClusterName: new("prod")},
		},
		servicePages: map[string][]*awsecs.ListServicesOutput{
			prodCluster: {{ServiceArns: arns}},
		},
		services: services,
	}
	_, g := collect(t, f)

	for _, arn := range arns {
		node(t, g, arn)
	}
	if got := len(f.serviceBatches); got != 3 {
		t.Fatalf("DescribeServices called %d times, want 3 batches of at most 10", got)
	}
	for _, batch := range f.serviceBatches {
		if len(batch) > describeServicesBatch {
			t.Errorf("batch of %d exceeds the ECS limit of %d", len(batch), describeServicesBatch)
		}
	}
}

// TestDescribeFailuresBecomeWarnings: ECS reports a missing identifier inline
// rather than as an error, and swallowing it would claim a completeness the
// scan does not have.
func TestDescribeFailuresBecomeWarnings(t *testing.T) {
	f := &fakeECS{
		clusterPages: []*awsecs.ListClustersOutput{{ClusterArns: []string{prodCluster, batchCluster}}},
		clusters: map[string]ecstypes.Cluster{
			prodCluster: {ClusterArn: new(prodCluster), ClusterName: new("prod")},
		},
		clusterFail: []ecstypes.Failure{{
			Arn:    new(batchCluster),
			Reason: new("MISSING"),
			Detail: new("cluster not found"),
		}},
	}
	c, g := collect(t, f)

	if _, ok := g.Node(batchCluster); ok {
		t.Error("a failed cluster must not be invented as a node")
	}
	want := "ecs:DescribeClusters(" + batchCluster + "): MISSING: cluster not found"
	if got := c.Warnings(); !slices.Contains(got, want) {
		t.Errorf("warnings = %v, want one equal to %q", got, want)
	}
}

// TestCollectTotalFailure: an error is reserved for a pass that produced
// nothing at all. Anything narrower would discard good data.
func TestCollectTotalFailure(t *testing.T) {
	t.Run("nil graph", func(t *testing.T) {
		c := &Collector{ECS: &fakeECS{}}
		if err := c.Collect(context.Background(), nil); err == nil {
			t.Fatal("want an error for a nil graph")
		}
	})
	t.Run("no client", func(t *testing.T) {
		c := &Collector{}
		if err := c.Collect(context.Background(), graph.New()); err == nil {
			t.Fatal("want an error for a missing client")
		}
	})
	t.Run("both enumerations refused", func(t *testing.T) {
		c := &Collector{ECS: &fakeECS{listClusters: boom("list"), listDefs: boom("list")}}
		err := c.Collect(context.Background(), graph.New())
		if err == nil {
			t.Fatal("want an error when nothing could be enumerated")
		}
		if !strings.Contains(err.Error(), "ecs:ListClusters") {
			t.Errorf("error %q should name the failed operations", err)
		}
	})
	t.Run("one enumeration survives", func(t *testing.T) {
		f := &fakeECS{
			listClusters: boom("list"),
			defPages:     []*awsecs.ListTaskDefinitionsOutput{{TaskDefinitionArns: []string{apiTaskDef}}},
			defs: map[string]ecstypes.TaskDefinition{
				apiTaskDef: taskDef(apiTaskDef, "api", 7, container("api", apiImage)),
			},
		}
		c := &Collector{ECS: f, Region: "eu-west-1"}
		g := graph.New()
		if err := c.Collect(context.Background(), g); err != nil {
			t.Fatalf("a partial result must not be an error: %v", err)
		}
		if got := attr(t, g, apiTaskDef, "image"); got != apiImage {
			t.Errorf("image = %q, want %q", got, apiImage)
		}
		if len(c.Warnings()) == 0 {
			t.Error("the cluster failure must be reported as a warning")
		}
	})
}

// TestPaginationStopsOnRepeatedToken guards the loop against a client that
// never clears its cursor.
func TestPaginationStopsOnRepeatedToken(t *testing.T) {
	stuck := &awsecs.ListTaskDefinitionsOutput{
		TaskDefinitionArns: []string{apiTaskDef},
		NextToken:          new("same"),
	}
	f := &fakeECS{
		defPages: []*awsecs.ListTaskDefinitionsOutput{stuck, stuck, stuck},
		defs: map[string]ecstypes.TaskDefinition{
			apiTaskDef: taskDef(apiTaskDef, "api", 7, container("api", apiImage)),
		},
	}
	_, g := collect(t, f)

	if got := f.calls["ListTaskDefinitions"]; got != 2 {
		t.Errorf("ListTaskDefinitions called %d times, want 2 before the repeated token stops the loop", got)
	}
	node(t, g, apiTaskDef)
}
