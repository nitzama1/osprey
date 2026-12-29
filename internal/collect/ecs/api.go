package ecs

import (
	"context"

	awsecs "github.com/aws/aws-sdk-go-v2/service/ecs"
)

// API is the complete ECS surface this collector touches: one method per call
// it actually makes, and nothing else. It exists so the collector can be driven
// by hand-written fakes in tests — no credentials, no network, no recorded HTTP
// fixtures — and so a reader can audit the collector's entire AWS footprint by
// reading this file alone.
//
// Every method is a read of the ECS control plane. Nothing here creates,
// mutates or deletes a cloud resource, nothing enters a container, and nothing
// touches block storage (docs/04-legal-guardrails.md §1). Container image
// contents are Trivy's job over the registry API, in a separate slice; this
// collector only learns the image *reference* a task definition names. Adding a
// method to this interface is the moment to re-check that rule.
type API interface {
	ListClusters(ctx context.Context, in *awsecs.ListClustersInput, opts ...func(*awsecs.Options)) (*awsecs.ListClustersOutput, error)
	DescribeClusters(ctx context.Context, in *awsecs.DescribeClustersInput, opts ...func(*awsecs.Options)) (*awsecs.DescribeClustersOutput, error)
	ListServices(ctx context.Context, in *awsecs.ListServicesInput, opts ...func(*awsecs.Options)) (*awsecs.ListServicesOutput, error)
	DescribeServices(ctx context.Context, in *awsecs.DescribeServicesInput, opts ...func(*awsecs.Options)) (*awsecs.DescribeServicesOutput, error)
	ListTasks(ctx context.Context, in *awsecs.ListTasksInput, opts ...func(*awsecs.Options)) (*awsecs.ListTasksOutput, error)
	DescribeTasks(ctx context.Context, in *awsecs.DescribeTasksInput, opts ...func(*awsecs.Options)) (*awsecs.DescribeTasksOutput, error)
	ListTaskDefinitions(ctx context.Context, in *awsecs.ListTaskDefinitionsInput, opts ...func(*awsecs.Options)) (*awsecs.ListTaskDefinitionsOutput, error)
	DescribeTaskDefinition(ctx context.Context, in *awsecs.DescribeTaskDefinitionInput, opts ...func(*awsecs.Options)) (*awsecs.DescribeTaskDefinitionOutput, error)
}
