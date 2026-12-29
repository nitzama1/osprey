// Package exposure collects the configuration-plane facts that decide whether
// a compute resource is reachable from the public internet, and writes them
// into the identity property graph as exposes edges.
//
// Every call this package makes is a read-only describe/list/get. Nothing here
// creates, modifies or deletes a cloud resource, and nothing reads a data plane
// or block storage: reachability is derived from security groups, network ACLs,
// route tables, load balancer listeners, distribution configs and API configs
// only. See docs/04-legal-guardrails.md §1.
//
// The collector never claims exposure it cannot justify. Every exposes edge to
// graph.Internet carries the evidence that produced it — which security group,
// which protocol, which port range, which CIDR — because a bare boolean nobody
// can audit is worse than no finding at all.
package exposure

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
)

// EC2API is the read-only slice of the EC2 API the collector needs. The
// interface is deliberately narrow so tests inject a hand-written fake and the
// audit role needs no permission beyond these five describes.
type EC2API interface {
	DescribeInstances(ctx context.Context, in *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
	DescribeSecurityGroups(ctx context.Context, in *ec2.DescribeSecurityGroupsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error)
	DescribeNetworkAcls(ctx context.Context, in *ec2.DescribeNetworkAclsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeNetworkAclsOutput, error)
	DescribeSubnets(ctx context.Context, in *ec2.DescribeSubnetsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error)
	DescribeRouteTables(ctx context.Context, in *ec2.DescribeRouteTablesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error)
}

// ELBv2API is the read-only slice of the Elastic Load Balancing v2 API.
type ELBv2API interface {
	DescribeLoadBalancers(ctx context.Context, in *elasticloadbalancingv2.DescribeLoadBalancersInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeLoadBalancersOutput, error)
	DescribeListeners(ctx context.Context, in *elasticloadbalancingv2.DescribeListenersInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeListenersOutput, error)
	DescribeTargetGroups(ctx context.Context, in *elasticloadbalancingv2.DescribeTargetGroupsInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeTargetGroupsOutput, error)
	DescribeTargetHealth(ctx context.Context, in *elasticloadbalancingv2.DescribeTargetHealthInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeTargetHealthOutput, error)
}

// CloudFrontAPI is the read-only slice of the CloudFront API.
type CloudFrontAPI interface {
	ListDistributions(ctx context.Context, in *cloudfront.ListDistributionsInput, optFns ...func(*cloudfront.Options)) (*cloudfront.ListDistributionsOutput, error)
}

// APIGatewayV2API is the read-only slice of the API Gateway v2 API. Routes are
// needed because authorization is a per-route property: an API is only
// unauthenticated if some route has no authorizer.
type APIGatewayV2API interface {
	GetApis(ctx context.Context, in *apigatewayv2.GetApisInput, optFns ...func(*apigatewayv2.Options)) (*apigatewayv2.GetApisOutput, error)
	GetRoutes(ctx context.Context, in *apigatewayv2.GetRoutesInput, optFns ...func(*apigatewayv2.Options)) (*apigatewayv2.GetRoutesOutput, error)
}

// InstanceProfileAPI resolves an instance profile to the roles it carries.
// DescribeInstances reports only the profile ARN, and
// GetAccountAuthorizationDetails does not include instance profiles, so the
// instance -> role can-assume edge cannot be built without this one IAM read.
type InstanceProfileAPI interface {
	GetInstanceProfile(ctx context.Context, in *iam.GetInstanceProfileInput, optFns ...func(*iam.Options)) (*iam.GetInstanceProfileOutput, error)
}
