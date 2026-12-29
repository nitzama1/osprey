package exposure

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	apitypes "github.com/aws/aws-sdk-go-v2/service/apigatewayv2/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// The fakes below are the only AWS implementations these tests ever see. No
// test in this package constructs a real client or loads credentials.

const (
	testAccount = "111122223333"
	testRegion  = "us-east-1"
)

func instanceARNOf(id string) string {
	return "arn:aws:ec2:" + testRegion + ":" + testAccount + ":instance/" + id
}

type fakeEC2 struct {
	reservations []ec2types.Reservation
	// pages, when set, overrides reservations and is served one page per call
	// so the pagination contract can be exercised.
	pages [][]ec2types.Reservation

	securityGroups []ec2types.SecurityGroup
	networkACLs    []ec2types.NetworkAcl
	subnets        []ec2types.Subnet
	routeTables    []ec2types.RouteTable

	errInstances error
	errSGs       error
	errACLs      error
	errSubnets   error
	errRTs       error

	calls map[string]int
}

func (f *fakeEC2) record(name string) {
	if f.calls == nil {
		f.calls = make(map[string]int)
	}
	f.calls[name]++
}

func (f *fakeEC2) DescribeInstances(ctx context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	f.record("DescribeInstances")
	if in == nil {
		return nil, errors.New("nil input")
	}
	if f.errInstances != nil {
		return nil, f.errInstances
	}
	if len(f.pages) == 0 {
		return &ec2.DescribeInstancesOutput{Reservations: f.reservations}, nil
	}
	idx := 0
	if in.NextToken != nil {
		for i := range f.pages {
			if *in.NextToken == pageToken(i) {
				idx = i
				break
			}
		}
	}
	out := &ec2.DescribeInstancesOutput{Reservations: f.pages[idx]}
	if idx+1 < len(f.pages) {
		out.NextToken = new(pageToken(idx + 1))
	}
	return out, nil
}

func pageToken(i int) string { return "page-" + string(rune('a'+i)) }

func (f *fakeEC2) DescribeSecurityGroups(_ context.Context, in *ec2.DescribeSecurityGroupsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	f.record("DescribeSecurityGroups")
	if in == nil {
		return nil, errors.New("nil input")
	}
	if f.errSGs != nil {
		return nil, f.errSGs
	}
	return &ec2.DescribeSecurityGroupsOutput{SecurityGroups: f.securityGroups}, nil
}

func (f *fakeEC2) DescribeNetworkAcls(_ context.Context, in *ec2.DescribeNetworkAclsInput, _ ...func(*ec2.Options)) (*ec2.DescribeNetworkAclsOutput, error) {
	f.record("DescribeNetworkAcls")
	if in == nil {
		return nil, errors.New("nil input")
	}
	if f.errACLs != nil {
		return nil, f.errACLs
	}
	return &ec2.DescribeNetworkAclsOutput{NetworkAcls: f.networkACLs}, nil
}

func (f *fakeEC2) DescribeSubnets(_ context.Context, in *ec2.DescribeSubnetsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	f.record("DescribeSubnets")
	if in == nil {
		return nil, errors.New("nil input")
	}
	if f.errSubnets != nil {
		return nil, f.errSubnets
	}
	return &ec2.DescribeSubnetsOutput{Subnets: f.subnets}, nil
}

func (f *fakeEC2) DescribeRouteTables(_ context.Context, in *ec2.DescribeRouteTablesInput, _ ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error) {
	f.record("DescribeRouteTables")
	if in == nil {
		return nil, errors.New("nil input")
	}
	if f.errRTs != nil {
		return nil, f.errRTs
	}
	return &ec2.DescribeRouteTablesOutput{RouteTables: f.routeTables}, nil
}

type fakeELB struct {
	loadBalancers []elbtypes.LoadBalancer
	listeners     map[string][]elbtypes.Listener
	targetGroups  map[string][]elbtypes.TargetGroup
	health        map[string][]elbtypes.TargetHealthDescription

	errLBs       error
	errListeners error
	errGroups    error
	errHealth    error
}

func (f *fakeELB) DescribeLoadBalancers(_ context.Context, in *elasticloadbalancingv2.DescribeLoadBalancersInput, _ ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeLoadBalancersOutput, error) {
	if in == nil {
		return nil, errors.New("nil input")
	}
	if f.errLBs != nil {
		return nil, f.errLBs
	}
	return &elasticloadbalancingv2.DescribeLoadBalancersOutput{LoadBalancers: f.loadBalancers}, nil
}

func (f *fakeELB) DescribeListeners(_ context.Context, in *elasticloadbalancingv2.DescribeListenersInput, _ ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeListenersOutput, error) {
	if in == nil || in.LoadBalancerArn == nil {
		return nil, errors.New("missing load balancer arn")
	}
	if f.errListeners != nil {
		return nil, f.errListeners
	}
	return &elasticloadbalancingv2.DescribeListenersOutput{Listeners: f.listeners[*in.LoadBalancerArn]}, nil
}

func (f *fakeELB) DescribeTargetGroups(_ context.Context, in *elasticloadbalancingv2.DescribeTargetGroupsInput, _ ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeTargetGroupsOutput, error) {
	if in == nil || in.LoadBalancerArn == nil {
		return nil, errors.New("missing load balancer arn")
	}
	if f.errGroups != nil {
		return nil, f.errGroups
	}
	return &elasticloadbalancingv2.DescribeTargetGroupsOutput{TargetGroups: f.targetGroups[*in.LoadBalancerArn]}, nil
}

func (f *fakeELB) DescribeTargetHealth(_ context.Context, in *elasticloadbalancingv2.DescribeTargetHealthInput, _ ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeTargetHealthOutput, error) {
	if in == nil || in.TargetGroupArn == nil {
		return nil, errors.New("missing target group arn")
	}
	if f.errHealth != nil {
		return nil, f.errHealth
	}
	return &elasticloadbalancingv2.DescribeTargetHealthOutput{TargetHealthDescriptions: f.health[*in.TargetGroupArn]}, nil
}

type fakeCloudFront struct {
	distributions []cftypes.DistributionSummary
	err           error
}

func (f *fakeCloudFront) ListDistributions(_ context.Context, in *cloudfront.ListDistributionsInput, _ ...func(*cloudfront.Options)) (*cloudfront.ListDistributionsOutput, error) {
	if in == nil {
		return nil, errors.New("nil input")
	}
	if f.err != nil {
		return nil, f.err
	}
	return &cloudfront.ListDistributionsOutput{
		DistributionList: &cftypes.DistributionList{Items: f.distributions, IsTruncated: new(false)},
	}, nil
}

type fakeAPIGateway struct {
	apis      []apitypes.Api
	routes    map[string][]apitypes.Route
	err       error
	errRoutes error
}

func (f *fakeAPIGateway) GetApis(_ context.Context, in *apigatewayv2.GetApisInput, _ ...func(*apigatewayv2.Options)) (*apigatewayv2.GetApisOutput, error) {
	if in == nil {
		return nil, errors.New("nil input")
	}
	if f.err != nil {
		return nil, f.err
	}
	return &apigatewayv2.GetApisOutput{Items: f.apis}, nil
}

func (f *fakeAPIGateway) GetRoutes(_ context.Context, in *apigatewayv2.GetRoutesInput, _ ...func(*apigatewayv2.Options)) (*apigatewayv2.GetRoutesOutput, error) {
	if in == nil || in.ApiId == nil {
		return nil, errors.New("missing api id")
	}
	if f.errRoutes != nil {
		return nil, f.errRoutes
	}
	return &apigatewayv2.GetRoutesOutput{Items: f.routes[*in.ApiId]}, nil
}

type fakeIAM struct {
	roles map[string][]string // instance profile name -> role ARNs
	err   error
	calls int
}

func (f *fakeIAM) GetInstanceProfile(_ context.Context, in *iam.GetInstanceProfileInput, _ ...func(*iam.Options)) (*iam.GetInstanceProfileOutput, error) {
	f.calls++
	if in == nil || in.InstanceProfileName == nil {
		return nil, errors.New("missing instance profile name")
	}
	if f.err != nil {
		return nil, f.err
	}
	arns, ok := f.roles[*in.InstanceProfileName]
	if !ok {
		return nil, errors.New("NoSuchEntity")
	}
	profile := &iamtypes.InstanceProfile{InstanceProfileName: in.InstanceProfileName}
	for _, arn := range arns {
		profile.Roles = append(profile.Roles, iamtypes.Role{Arn: new(arn)})
	}
	return &iam.GetInstanceProfileOutput{InstanceProfile: profile}, nil
}

// --- fixture builders -------------------------------------------------------

type instanceSpec struct {
	id         string
	name       string
	publicIP   string
	privateIP  string
	ipv6       string
	state      ec2types.InstanceStateName
	sgs        []string
	subnet     string
	vpc        string
	ami        string
	profileARN string
}

func (s instanceSpec) build() ec2types.Instance {
	if s.id == "" {
		s.id = "i-1"
	}
	if s.state == "" {
		s.state = ec2types.InstanceStateNameRunning
	}
	if s.subnet == "" {
		s.subnet = "subnet-1"
	}
	if s.vpc == "" {
		s.vpc = "vpc-1"
	}
	inst := ec2types.Instance{
		InstanceId:   new(s.id),
		InstanceType: ec2types.InstanceTypeT3Micro,
		State:        &ec2types.InstanceState{Name: s.state},
		SubnetId:     new(s.subnet),
		VpcId:        new(s.vpc),
		Placement:    &ec2types.Placement{AvailabilityZone: new(testRegion + "a")},
	}
	if s.name != "" {
		inst.Tags = []ec2types.Tag{{Key: new("Name"), Value: new(s.name)}}
	}
	if s.publicIP != "" {
		inst.PublicIpAddress = new(s.publicIP)
	}
	if s.privateIP != "" {
		inst.PrivateIpAddress = new(s.privateIP)
	}
	if s.ipv6 != "" {
		inst.Ipv6Address = new(s.ipv6)
	}
	if s.ami != "" {
		inst.ImageId = new(s.ami)
	}
	if s.profileARN != "" {
		inst.IamInstanceProfile = &ec2types.IamInstanceProfile{Arn: new(s.profileARN)}
	}
	for _, id := range s.sgs {
		inst.SecurityGroups = append(inst.SecurityGroups, ec2types.GroupIdentifier{GroupId: new(id)})
	}
	return inst
}

func reservation(instances ...ec2types.Instance) ec2types.Reservation {
	return ec2types.Reservation{OwnerId: new(testAccount), Instances: instances}
}

// perm builds an ingress permission. A negative port bound leaves the port
// fields nil, which is how AWS reports an all-protocols rule.
func perm(proto string, from, to int32, cidrs ...string) ec2types.IpPermission {
	p := ec2types.IpPermission{IpProtocol: new(proto)}
	if from >= 0 && to >= 0 {
		p.FromPort = new(from)
		p.ToPort = new(to)
	}
	for _, cidr := range cidrs {
		if strings.Contains(cidr, ":") {
			p.Ipv6Ranges = append(p.Ipv6Ranges, ec2types.Ipv6Range{CidrIpv6: new(cidr)})
		} else {
			p.IpRanges = append(p.IpRanges, ec2types.IpRange{CidrIp: new(cidr)})
		}
	}
	return p
}

func securityGroup(id, name string, perms ...ec2types.IpPermission) ec2types.SecurityGroup {
	return ec2types.SecurityGroup{
		GroupId:       new(id),
		GroupName:     new(name),
		OwnerId:       new(testAccount),
		VpcId:         new("vpc-1"),
		IpPermissions: perms,
	}
}

func aclEntry(rule int32, proto string, action ec2types.RuleAction, cidr string, from, to int32) ec2types.NetworkAclEntry {
	e := ec2types.NetworkAclEntry{
		RuleNumber: new(rule),
		Protocol:   new(proto),
		RuleAction: action,
		Egress:     new(false),
	}
	if strings.Contains(cidr, ":") {
		e.Ipv6CidrBlock = new(cidr)
	} else {
		e.CidrBlock = new(cidr)
	}
	if from >= 0 && to >= 0 {
		e.PortRange = &ec2types.PortRange{From: new(from), To: new(to)}
	}
	return e
}

func networkACL(id, subnet string, entries ...ec2types.NetworkAclEntry) ec2types.NetworkAcl {
	return ec2types.NetworkAcl{
		NetworkAclId: new(id),
		VpcId:        new("vpc-1"),
		Associations: []ec2types.NetworkAclAssociation{{SubnetId: new(subnet), NetworkAclId: new(id)}},
		Entries:      entries,
	}
}

// routeTable associates a subnet with a route table that either has a default
// route to an internet gateway or does not.
func routeTable(id, subnet string, viaIGW bool) ec2types.RouteTable {
	rt := ec2types.RouteTable{
		RouteTableId: new(id),
		VpcId:        new("vpc-1"),
		Associations: []ec2types.RouteTableAssociation{{SubnetId: new(subnet), RouteTableId: new(id)}},
		Routes: []ec2types.Route{
			{DestinationCidrBlock: new("10.0.0.0/16"), GatewayId: new("local")},
		},
	}
	if viaIGW {
		rt.Routes = append(rt.Routes,
			ec2types.Route{DestinationCidrBlock: new("0.0.0.0/0"), GatewayId: new("igw-1")},
			ec2types.Route{DestinationIpv6CidrBlock: new("::/0"), GatewayId: new("igw-1")},
		)
	} else {
		rt.Routes = append(rt.Routes, ec2types.Route{DestinationCidrBlock: new("0.0.0.0/0"), NatGatewayId: new("nat-1")})
	}
	return rt
}

func loadBalancer(arn, name string, scheme elbtypes.LoadBalancerSchemeEnum, lbType elbtypes.LoadBalancerTypeEnum, sgs ...string) elbtypes.LoadBalancer {
	return elbtypes.LoadBalancer{
		LoadBalancerArn:   new(arn),
		LoadBalancerName:  new(name),
		DNSName:           new(name + "-1234.us-east-1.elb.amazonaws.com"),
		Scheme:            scheme,
		Type:              lbType,
		VpcId:             new("vpc-1"),
		SecurityGroups:    sgs,
		AvailabilityZones: []elbtypes.AvailabilityZone{{SubnetId: new("subnet-1"), ZoneName: new(testRegion + "a")}},
		State:             &elbtypes.LoadBalancerState{Code: elbtypes.LoadBalancerStateEnumActive},
	}
}

func listener(port int32, proto elbtypes.ProtocolEnum) elbtypes.Listener {
	return elbtypes.Listener{Port: new(port), Protocol: proto}
}

func targetGroup(arn, name string, targetType elbtypes.TargetTypeEnum, port int32) elbtypes.TargetGroup {
	return elbtypes.TargetGroup{
		TargetGroupArn:  new(arn),
		TargetGroupName: new(name),
		TargetType:      targetType,
		Port:            new(port),
	}
}

func targetHealth(id string, port int32, state elbtypes.TargetHealthStateEnum) elbtypes.TargetHealthDescription {
	return elbtypes.TargetHealthDescription{
		Target:       &elbtypes.TargetDescription{Id: new(id), Port: new(port)},
		TargetHealth: &elbtypes.TargetHealth{State: state},
	}
}

// --- assertion helpers ------------------------------------------------------

func requireNoWarnings(t *testing.T, c *Collector) {
	t.Helper()
	if w := c.Warnings(); len(w) != 0 {
		t.Fatalf("unexpected warnings: %v", w)
	}
}
