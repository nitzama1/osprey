package ecs

import (
	"context"
	"fmt"

	awsecs "github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

// fakeECS is the whole test transport for this package: every AWS interaction
// in these tests goes through it, so no test can reach the network or ask for
// credentials. It is a set of canned pages plus optional per-call errors, and
// it records what it was asked for so pagination and batching can be asserted.
type fakeECS struct {
	clusterPages []*awsecs.ListClustersOutput
	clusters     map[string]ecstypes.Cluster
	clusterFail  []ecstypes.Failure
	listClusters error

	// servicePages is keyed by cluster ARN.
	servicePages map[string][]*awsecs.ListServicesOutput
	services     map[string]ecstypes.Service
	listServices error

	taskPages map[string][]*awsecs.ListTasksOutput
	tasks     map[string]ecstypes.Task

	defPages []*awsecs.ListTaskDefinitionsOutput
	defs     map[string]ecstypes.TaskDefinition
	defErr   map[string]error
	listDefs error

	// call counters, indexed by operation, and the describe batches observed.
	calls          map[string]int
	describedDefs  []string
	serviceBatches [][]string
}

func (f *fakeECS) count(op string) int {
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[op]++
	return f.calls[op] - 1
}

func page[T any](pages []*T, i int) *T {
	if i >= len(pages) {
		var zero T
		return &zero
	}
	return pages[i]
}

func (f *fakeECS) ListClusters(_ context.Context, _ *awsecs.ListClustersInput, _ ...func(*awsecs.Options)) (*awsecs.ListClustersOutput, error) {
	i := f.count("ListClusters")
	if f.listClusters != nil {
		return nil, f.listClusters
	}
	return page(f.clusterPages, i), nil
}

func (f *fakeECS) DescribeClusters(_ context.Context, in *awsecs.DescribeClustersInput, _ ...func(*awsecs.Options)) (*awsecs.DescribeClustersOutput, error) {
	f.count("DescribeClusters")
	out := &awsecs.DescribeClustersOutput{Failures: f.clusterFail}
	for _, arn := range in.Clusters {
		if cl, ok := f.clusters[arn]; ok {
			out.Clusters = append(out.Clusters, cl)
		}
	}
	return out, nil
}

func (f *fakeECS) ListServices(_ context.Context, in *awsecs.ListServicesInput, _ ...func(*awsecs.Options)) (*awsecs.ListServicesOutput, error) {
	cluster := deref(in.Cluster)
	i := f.count("ListServices:" + cluster)
	if f.listServices != nil {
		return nil, f.listServices
	}
	return page(f.servicePages[cluster], i), nil
}

func (f *fakeECS) DescribeServices(_ context.Context, in *awsecs.DescribeServicesInput, _ ...func(*awsecs.Options)) (*awsecs.DescribeServicesOutput, error) {
	f.count("DescribeServices")
	f.serviceBatches = append(f.serviceBatches, in.Services)
	out := &awsecs.DescribeServicesOutput{}
	for _, arn := range in.Services {
		if svc, ok := f.services[arn]; ok {
			out.Services = append(out.Services, svc)
		}
	}
	return out, nil
}

func (f *fakeECS) ListTasks(_ context.Context, in *awsecs.ListTasksInput, _ ...func(*awsecs.Options)) (*awsecs.ListTasksOutput, error) {
	cluster := deref(in.Cluster)
	i := f.count("ListTasks:" + cluster)
	return page(f.taskPages[cluster], i), nil
}

func (f *fakeECS) DescribeTasks(_ context.Context, in *awsecs.DescribeTasksInput, _ ...func(*awsecs.Options)) (*awsecs.DescribeTasksOutput, error) {
	f.count("DescribeTasks")
	out := &awsecs.DescribeTasksOutput{}
	for _, arn := range in.Tasks {
		if t, ok := f.tasks[arn]; ok {
			out.Tasks = append(out.Tasks, t)
		}
	}
	return out, nil
}

func (f *fakeECS) ListTaskDefinitions(_ context.Context, _ *awsecs.ListTaskDefinitionsInput, _ ...func(*awsecs.Options)) (*awsecs.ListTaskDefinitionsOutput, error) {
	i := f.count("ListTaskDefinitions")
	if f.listDefs != nil {
		return nil, f.listDefs
	}
	return page(f.defPages, i), nil
}

func (f *fakeECS) DescribeTaskDefinition(_ context.Context, in *awsecs.DescribeTaskDefinitionInput, _ ...func(*awsecs.Options)) (*awsecs.DescribeTaskDefinitionOutput, error) {
	arn := deref(in.TaskDefinition)
	f.count("DescribeTaskDefinition")
	f.describedDefs = append(f.describedDefs, arn)
	if err := f.defErr[arn]; err != nil {
		return nil, err
	}
	td, ok := f.defs[arn]
	if !ok {
		return nil, fmt.Errorf("no such task definition %q", arn)
	}
	return &awsecs.DescribeTaskDefinitionOutput{TaskDefinition: &td}, nil
}

// boom is a transport-shaped failure with no service error code.
func boom(what string) error { return fmt.Errorf("%s exploded", what) }
