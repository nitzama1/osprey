package exposure

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	apitypes "github.com/aws/aws-sdk-go-v2/service/apigatewayv2/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
)

// maxPages bounds every paginated read. A service that keeps handing back the
// same token, or an account large enough to need more than this, stops the loop
// instead of spinning forever; the same-token guard below catches the common
// case of a client that never clears its token.
const maxPages = 500

// apiRec is one API Gateway v2 API with its route-derived authorization
// summary. routesKnown separates "no route has an authorizer" from "the route
// call failed".
type apiRec struct {
	api             apitypes.Api
	authorization   string
	routes          int
	unauthenticated int
	routesKnown     bool
}

func getInstanceProfileInput(name string) *iam.GetInstanceProfileInput {
	return &iam.GetInstanceProfileInput{InstanceProfileName: new(name)}
}

// loadInstances reads every instance. A mid-pagination failure returns the
// pages that did arrive alongside the error, so one bad page does not erase the
// instances already collected.
func (c *Collector) loadInstances(ctx context.Context) ([]instanceRec, error) {
	var recs []instanceRec
	var token *string
	for range maxPages {
		out, err := c.EC2.DescribeInstances(ctx, &ec2.DescribeInstancesInput{NextToken: token})
		if err != nil {
			return recs, err
		}
		if out == nil {
			return recs, nil
		}
		for _, reservation := range out.Reservations {
			owner := deref(reservation.OwnerId)
			for _, inst := range reservation.Instances {
				recs = append(recs, instanceRec{inst: inst, ownerID: owner})
			}
		}
		if !advance(&token, out.NextToken) {
			break
		}
	}
	return recs, nil
}

// loadNetwork reads the VPC context reachability is derived from. Each read is
// independent: a denied DescribeRouteTables downgrades the routing verdict to
// unknown rather than aborting the collection.
func (c *Collector) loadNetwork(ctx context.Context, net *vpcNetwork) {
	var token *string
	failed := false
	for range maxPages {
		out, err := c.EC2.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{NextToken: token})
		if err != nil {
			c.warnf("ec2:DescribeSecurityGroups: %v", err)
			failed = true
			break
		}
		if out == nil {
			break
		}
		net.addSecurityGroups(out.SecurityGroups)
		if !advance(&token, out.NextToken) {
			break
		}
	}
	net.sgsKnown = !failed || len(net.sgs) > 0

	token, failed = nil, false
	for range maxPages {
		out, err := c.EC2.DescribeNetworkAcls(ctx, &ec2.DescribeNetworkAclsInput{NextToken: token})
		if err != nil {
			c.warnf("ec2:DescribeNetworkAcls: %v", err)
			failed = true
			break
		}
		if out == nil {
			break
		}
		net.addNetworkACLs(out.NetworkAcls)
		if !advance(&token, out.NextToken) {
			break
		}
	}
	net.aclsKnown = !failed

	token = nil
	for range maxPages {
		out, err := c.EC2.DescribeSubnets(ctx, &ec2.DescribeSubnetsInput{NextToken: token})
		if err != nil {
			// Subnet records only help resolve a subnet's VPC; a failure here
			// degrades the route-table and ACL lookups to unknown, which never
			// removes exposure.
			c.warnf("ec2:DescribeSubnets: %v", err)
			break
		}
		if out == nil {
			break
		}
		net.addSubnets(out.Subnets)
		if !advance(&token, out.NextToken) {
			break
		}
	}

	token, failed = nil, false
	for range maxPages {
		out, err := c.EC2.DescribeRouteTables(ctx, &ec2.DescribeRouteTablesInput{NextToken: token})
		if err != nil {
			c.warnf("ec2:DescribeRouteTables: %v", err)
			failed = true
			break
		}
		if out == nil {
			break
		}
		net.addRouteTables(out.RouteTables)
		if !advance(&token, out.NextToken) {
			break
		}
	}
	net.rtsKnown = !failed && len(net.routeTables) > 0
}

// loadLoadBalancers reads the balancers with the listener and target facts each
// one needs. Per-balancer failures are warnings against that balancer's ARN.
func (c *Collector) loadLoadBalancers(ctx context.Context) ([]lbRec, error) {
	var recs []lbRec
	var marker *string
	for range maxPages {
		out, err := c.ELB.DescribeLoadBalancers(ctx, &elasticloadbalancingv2.DescribeLoadBalancersInput{Marker: marker})
		if err != nil {
			return recs, err
		}
		if out == nil {
			break
		}
		for _, lb := range out.LoadBalancers {
			recs = append(recs, c.loadLoadBalancer(ctx, lb))
		}
		if !advance(&marker, out.NextMarker) {
			break
		}
	}
	return recs, nil
}

func (c *Collector) loadLoadBalancer(ctx context.Context, lb elbtypes.LoadBalancer) lbRec {
	rec := lbRec{lb: lb}
	arn := deref(lb.LoadBalancerArn)
	if arn == "" {
		return rec
	}

	rec.listenersKnown = true
	var marker *string
	for range maxPages {
		out, err := c.ELB.DescribeListeners(ctx, &elasticloadbalancingv2.DescribeListenersInput{
			LoadBalancerArn: &arn,
			Marker:          marker,
		})
		if err != nil {
			c.warnf("elasticloadbalancing:DescribeListeners: %s: %v", arn, err)
			rec.listenersKnown = false
			break
		}
		if out == nil {
			break
		}
		rec.listeners = append(rec.listeners, out.Listeners...)
		if !advance(&marker, out.NextMarker) {
			break
		}
	}

	var groups []elbtypes.TargetGroup
	marker = nil
	for range maxPages {
		out, err := c.ELB.DescribeTargetGroups(ctx, &elasticloadbalancingv2.DescribeTargetGroupsInput{
			LoadBalancerArn: &arn,
			Marker:          marker,
		})
		if err != nil {
			c.warnf("elasticloadbalancing:DescribeTargetGroups: %s: %v", arn, err)
			break
		}
		if out == nil {
			break
		}
		groups = append(groups, out.TargetGroups...)
		if !advance(&marker, out.NextMarker) {
			break
		}
	}

	for _, group := range groups {
		groupARN := deref(group.TargetGroupArn)
		if groupARN == "" {
			continue
		}
		out, err := c.ELB.DescribeTargetHealth(ctx, &elasticloadbalancingv2.DescribeTargetHealthInput{
			TargetGroupArn: &groupARN,
		})
		if err != nil {
			c.warnf("elasticloadbalancing:DescribeTargetHealth: %s: %v", groupARN, err)
			continue
		}
		if out == nil {
			continue
		}
		for _, desc := range out.TargetHealthDescriptions {
			if desc.Target == nil {
				continue
			}
			target := targetRec{group: group, id: deref(desc.Target.Id)}
			if desc.Target.Port != nil {
				target.port = *desc.Target.Port
			} else if group.Port != nil {
				target.port = *group.Port
			}
			if desc.TargetHealth != nil {
				target.health = string(desc.TargetHealth.State)
			}
			rec.targets = append(rec.targets, target)
		}
	}
	return rec
}

// loadDistributions reads every CloudFront distribution summary.
func (c *Collector) loadDistributions(ctx context.Context) ([]cftypes.DistributionSummary, error) {
	var dists []cftypes.DistributionSummary
	var marker *string
	for range maxPages {
		out, err := c.CloudFront.ListDistributions(ctx, &cloudfront.ListDistributionsInput{Marker: marker})
		if err != nil {
			return dists, err
		}
		if out == nil || out.DistributionList == nil {
			break
		}
		dists = append(dists, out.DistributionList.Items...)
		truncated := out.DistributionList.IsTruncated != nil && *out.DistributionList.IsTruncated
		if !truncated || !advance(&marker, out.DistributionList.NextMarker) {
			break
		}
	}
	return dists, nil
}

// loadAPIs reads every API and summarizes its route authorization.
func (c *Collector) loadAPIs(ctx context.Context) ([]apiRec, error) {
	var recs []apiRec
	var token *string
	for range maxPages {
		out, err := c.APIGateway.GetApis(ctx, &apigatewayv2.GetApisInput{NextToken: token})
		if err != nil {
			return recs, err
		}
		if out == nil {
			break
		}
		for _, api := range out.Items {
			recs = append(recs, c.loadAPI(ctx, api))
		}
		if !advance(&token, out.NextToken) {
			break
		}
	}
	return recs, nil
}

func (c *Collector) loadAPI(ctx context.Context, api apitypes.Api) apiRec {
	rec := apiRec{api: api, authorization: "unknown"}
	id := deref(api.ApiId)
	if id == "" {
		return rec
	}
	var routes []apitypes.Route
	var token *string
	known := true
	for range maxPages {
		out, err := c.APIGateway.GetRoutes(ctx, &apigatewayv2.GetRoutesInput{ApiId: &id, NextToken: token})
		if err != nil {
			c.warnf("apigateway:GetRoutes: %s: %v", id, err)
			known = false
			break
		}
		if out == nil {
			break
		}
		routes = append(routes, out.Items...)
		if !advance(&token, out.NextToken) {
			break
		}
	}
	if !known {
		return rec
	}
	rec.routesKnown = true
	rec.routes = len(routes)
	rec.unauthenticated = countUnauthenticated(routes)
	rec.authorization = summarizeAuthorization(routes)
	return rec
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
