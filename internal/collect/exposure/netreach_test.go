package exposure

import (
	"testing"

	apitypes "github.com/aws/aws-sdk-go-v2/service/apigatewayv2/types"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

func TestIsInternetCIDR(t *testing.T) {
	tests := []struct {
		cidr string
		want bool
	}{
		{"0.0.0.0/0", true},
		{"::/0", true},
		{" 0.0.0.0/0 ", true},
		{"10.0.0.0/8", false},
		{"203.0.113.0/24", false},
		{"128.0.0.0/1", false},
		{"2001:db8::/32", false},
		{"0.0.0.0", false},
		{"", false},
		{"not-a-cidr", false},
	}
	for _, tc := range tests {
		if got := isInternetCIDR(tc.cidr); got != tc.want {
			t.Errorf("isInternetCIDR(%q) = %v, want %v", tc.cidr, got, tc.want)
		}
	}
}

func TestNormalizeProtocolAndPorts(t *testing.T) {
	tests := []struct {
		raw    string
		want   protocol
		ported bool
	}{
		{"-1", protoAll, true},
		{"", protoAll, true},
		{"tcp", protoTCP, true},
		{"6", protoTCP, true},
		{"UDP", protoUDP, true},
		{"17", protoUDP, true},
		{"icmp", protoICMP, false},
		{"58", protoICMPv6, false},
		{"47", protocol("47"), false},
	}
	for _, tc := range tests {
		got := normalizeProtocol(tc.raw)
		if got != tc.want {
			t.Errorf("normalizeProtocol(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		if got.carriesPorts() != tc.ported {
			t.Errorf("%q carriesPorts = %v, want %v", tc.raw, got.carriesPorts(), tc.ported)
		}
	}
}

func TestPortRangeString(t *testing.T) {
	tests := []struct {
		in   portRange
		want string
	}{
		{allPorts, "0-65535"},
		{portRange{443, 443}, "443"},
		{portRange{8000, 8080}, "8000-8080"},
	}
	for _, tc := range tests {
		if got := tc.in.String(); got != tc.want {
			t.Errorf("%v.String() = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSubtractRange(t *testing.T) {
	tests := []struct {
		name string
		set  []portRange
		cut  portRange
		want []portRange
	}{
		{"exact", []portRange{{443, 443}}, portRange{443, 443}, nil},
		{"middle splits", []portRange{{440, 450}}, portRange{443, 443}, []portRange{{440, 442}, {444, 450}}},
		{"head", []portRange{{440, 450}}, portRange{430, 442}, []portRange{{443, 450}}},
		{"tail", []portRange{{440, 450}}, portRange{445, 460}, []portRange{{440, 444}}},
		{"disjoint", []portRange{{440, 450}}, portRange{80, 80}, []portRange{{440, 450}}},
		{"covers everything", []portRange{{440, 450}}, allPorts, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := subtractRange(tc.set, tc.cut)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got %v, want %v", got, tc.want)
				}
			}
		})
	}
}

// TestInternetIngress checks which security group shapes count as world-open.
func TestInternetIngress(t *testing.T) {
	tests := []struct {
		name  string
		group ec2types.SecurityGroup
		want  []openRule
	}{
		{
			name:  "tcp 443 to the world",
			group: securityGroup("sg-1", "web", perm("tcp", 443, 443, "0.0.0.0/0")),
			want:  []openRule{{groupID: "sg-1", groupName: "web", proto: protoTCP, ports: portRange{443, 443}, cidr: "0.0.0.0/0"}},
		},
		{
			name:  "all protocols ignores the port fields",
			group: securityGroup("sg-1", "web", perm("-1", 443, 443, "0.0.0.0/0")),
			want:  []openRule{{groupID: "sg-1", groupName: "web", proto: protoAll, ports: allPorts, cidr: "0.0.0.0/0"}},
		},
		{
			name:  "missing port bounds mean every port",
			group: securityGroup("sg-1", "web", perm("tcp", -1, -1, "0.0.0.0/0")),
			want:  []openRule{{groupID: "sg-1", groupName: "web", proto: protoTCP, ports: allPorts, cidr: "0.0.0.0/0"}},
		},
		{
			name:  "both families produce one rule each, v4 first",
			group: securityGroup("sg-1", "web", perm("tcp", 443, 443, "0.0.0.0/0", "::/0")),
			want: []openRule{
				{groupID: "sg-1", groupName: "web", proto: protoTCP, ports: portRange{443, 443}, cidr: "0.0.0.0/0"},
				{groupID: "sg-1", groupName: "web", proto: protoTCP, ports: portRange{443, 443}, cidr: "::/0"},
			},
		},
		{
			name:  "narrow cidrs are not internet-open",
			group: securityGroup("sg-1", "web", perm("tcp", 443, 443, "203.0.113.0/24")),
			want:  nil,
		},
		{
			name:  "icmp is not a service port",
			group: securityGroup("sg-1", "web", perm("icmp", -1, -1, "0.0.0.0/0")),
			want:  nil,
		},
		{
			name: "peer group references are not internet-open",
			group: ec2types.SecurityGroup{
				GroupId:   new("sg-1"),
				GroupName: new("web"),
				IpPermissions: []ec2types.IpPermission{{
					IpProtocol:       new("tcp"),
					FromPort:         new(int32(443)),
					ToPort:           new(int32(443)),
					UserIdGroupPairs: []ec2types.UserIdGroupPair{{GroupId: new("sg-2")}},
					PrefixListIds:    []ec2types.PrefixListId{{PrefixListId: new("pl-1")}},
				}},
			},
			want: nil,
		},
		{
			name: "egress rules are irrelevant",
			group: ec2types.SecurityGroup{
				GroupId:             new("sg-1"),
				GroupName:           new("web"),
				IpPermissionsEgress: []ec2types.IpPermission{perm("-1", -1, -1, "0.0.0.0/0")},
			},
			want: nil,
		},
		{
			name:  "reversed port bounds are normalized",
			group: securityGroup("sg-1", "web", perm("tcp", 450, 440, "0.0.0.0/0")),
			want:  []openRule{{groupID: "sg-1", groupName: "web", proto: protoTCP, ports: portRange{440, 450}, cidr: "0.0.0.0/0"}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := internetIngress(tc.group)
			if len(got) != len(tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("rule %d = %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

// TestNACLPermits pins the first-match-wins walk, including the cases where the
// check must refuse to remove exposure.
func TestNACLPermits(t *testing.T) {
	tests := []struct {
		name    string
		entries []ec2types.NetworkAclEntry
		src     string
		proto   protocol
		ports   portRange
		want    bool
	}{
		{
			name:    "aws default acl allows everything",
			entries: []ec2types.NetworkAclEntry{aclEntry(100, "-1", ec2types.RuleActionAllow, "0.0.0.0/0", -1, -1)},
			src:     "0.0.0.0/0", proto: protoTCP, ports: portRange{443, 443}, want: true,
		},
		{
			name: "lower-numbered deny wins over a later allow",
			entries: []ec2types.NetworkAclEntry{
				aclEntry(200, "-1", ec2types.RuleActionAllow, "0.0.0.0/0", -1, -1),
				aclEntry(100, "6", ec2types.RuleActionDeny, "0.0.0.0/0", 443, 443),
			},
			src: "0.0.0.0/0", proto: protoTCP, ports: portRange{443, 443}, want: false,
		},
		{
			name: "lower-numbered allow wins over a later deny",
			entries: []ec2types.NetworkAclEntry{
				aclEntry(100, "6", ec2types.RuleActionAllow, "0.0.0.0/0", 443, 443),
				aclEntry(200, "-1", ec2types.RuleActionDeny, "0.0.0.0/0", -1, -1),
			},
			src: "0.0.0.0/0", proto: protoTCP, ports: portRange{443, 443}, want: true,
		},
		{
			name: "denying one port inside a wider open range leaves the rest",
			entries: []ec2types.NetworkAclEntry{
				aclEntry(100, "6", ec2types.RuleActionDeny, "0.0.0.0/0", 443, 443),
				aclEntry(200, "-1", ec2types.RuleActionAllow, "0.0.0.0/0", -1, -1),
			},
			src: "0.0.0.0/0", proto: protoTCP, ports: portRange{440, 450}, want: true,
		},
		{
			name: "a single-port deny cannot close an all-ports rule",
			entries: []ec2types.NetworkAclEntry{
				aclEntry(100, "6", ec2types.RuleActionDeny, "0.0.0.0/0", 443, 443),
				aclEntry(200, "-1", ec2types.RuleActionAllow, "0.0.0.0/0", -1, -1),
			},
			src: "0.0.0.0/0", proto: protoAll, ports: allPorts, want: true,
		},
		{
			name: "deny of a narrower source cannot decide the whole internet",
			entries: []ec2types.NetworkAclEntry{
				aclEntry(100, "6", ec2types.RuleActionDeny, "203.0.113.0/24", 443, 443),
				aclEntry(200, "-1", ec2types.RuleActionAllow, "0.0.0.0/0", -1, -1),
			},
			src: "0.0.0.0/0", proto: protoTCP, ports: portRange{443, 443}, want: true,
		},
		{
			name: "entries for the other protocol do not decide",
			entries: []ec2types.NetworkAclEntry{
				aclEntry(100, "17", ec2types.RuleActionAllow, "0.0.0.0/0", 443, 443),
			},
			src: "0.0.0.0/0", proto: protoTCP, ports: portRange{443, 443}, want: false,
		},
		{
			name: "entries for the other family do not decide",
			entries: []ec2types.NetworkAclEntry{
				aclEntry(100, "-1", ec2types.RuleActionAllow, "0.0.0.0/0", -1, -1),
			},
			src: "::/0", proto: protoTCP, ports: portRange{443, 443}, want: false,
		},
		{
			name: "ipv6 entries decide ipv6 sources",
			entries: []ec2types.NetworkAclEntry{
				aclEntry(100, "-1", ec2types.RuleActionAllow, "::/0", -1, -1),
			},
			src: "::/0", proto: protoTCP, ports: portRange{443, 443}, want: true,
		},
		{
			name: "no matching entry falls through to the implicit deny",
			entries: []ec2types.NetworkAclEntry{
				aclEntry(100, "6", ec2types.RuleActionAllow, "0.0.0.0/0", 80, 80),
			},
			src: "0.0.0.0/0", proto: protoTCP, ports: portRange{443, 443}, want: false,
		},
		{
			name:    "an empty acl denies",
			entries: nil,
			src:     "0.0.0.0/0", proto: protoTCP, ports: portRange{443, 443}, want: false,
		},
		{
			name: "egress entries are ignored",
			entries: []ec2types.NetworkAclEntry{
				func() ec2types.NetworkAclEntry {
					e := aclEntry(100, "-1", ec2types.RuleActionAllow, "0.0.0.0/0", -1, -1)
					e.Egress = new(true)
					return e
				}(),
			},
			src: "0.0.0.0/0", proto: protoTCP, ports: portRange{443, 443}, want: false,
		},
		{
			name:    "an unparseable source is never used to remove exposure",
			entries: nil,
			src:     "garbage", proto: protoTCP, ports: portRange{443, 443}, want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			acl := ec2types.NetworkAcl{NetworkAclId: new("acl-1"), Entries: tc.entries}
			if got := naclPermits(acl, tc.src, tc.proto, tc.ports); got != tc.want {
				t.Errorf("naclPermits = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSubnetReach(t *testing.T) {
	tests := []struct {
		name   string
		tables []ec2types.RouteTable
		known  bool
		subnet string
		want   reach
	}{
		{name: "no data is unknown", known: false, subnet: "subnet-1", want: reachUnknown},
		{
			name:   "igw default route is internet",
			tables: []ec2types.RouteTable{routeTable("rtb-1", "subnet-1", true)},
			known:  true, subnet: "subnet-1", want: reachInternet,
		},
		{
			name:   "nat default route is isolated",
			tables: []ec2types.RouteTable{routeTable("rtb-1", "subnet-1", false)},
			known:  true, subnet: "subnet-1", want: reachIsolated,
		},
		{
			name:   "unassociated subnet falls back to the main table",
			tables: []ec2types.RouteTable{mainRouteTable("rtb-main", true)},
			known:  true, subnet: "subnet-9", want: reachInternet,
		},
		{
			name:   "blackholed igw route does not count",
			tables: []ec2types.RouteTable{blackholedRouteTable("rtb-1", "subnet-1")},
			known:  true, subnet: "subnet-1", want: reachIsolated,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			net := newVPCNetwork()
			net.addRouteTables(tc.tables)
			net.addSubnets([]ec2types.Subnet{{SubnetId: new("subnet-9"), VpcId: new("vpc-1")}})
			net.rtsKnown = tc.known
			if got := net.subnetReach(tc.subnet, "", true); got != tc.want {
				t.Errorf("subnetReach = %v, want %v", got.label(), tc.want.label())
			}
		})
	}
}

func mainRouteTable(id string, viaIGW bool) ec2types.RouteTable {
	rt := routeTable(id, "subnet-1", viaIGW)
	rt.Associations = []ec2types.RouteTableAssociation{{Main: new(true), RouteTableId: new(id)}}
	return rt
}

func blackholedRouteTable(id, subnet string) ec2types.RouteTable {
	rt := routeTable(id, subnet, false)
	rt.Routes = append(rt.Routes, ec2types.Route{
		DestinationCidrBlock: new("0.0.0.0/0"),
		GatewayId:            new("igw-1"),
		State:                ec2types.RouteStateBlackhole,
	})
	return rt
}

func TestSummarizeAuthorization(t *testing.T) {
	tests := []struct {
		name   string
		routes []apitypes.Route
		want   string
		unauth int
	}{
		{name: "no routes is unauthenticated", routes: nil, want: "none"},
		{
			name:   "an empty authorization type is unauthenticated",
			routes: []apitypes.Route{{}},
			want:   "none", unauth: 1,
		},
		{
			name:   "one open route makes the api unauthenticated",
			routes: []apitypes.Route{{AuthorizationType: apitypes.AuthorizationTypeJwt}, {AuthorizationType: apitypes.AuthorizationTypeNone}},
			want:   "none", unauth: 1,
		},
		{
			name:   "uniform authorizers report themselves",
			routes: []apitypes.Route{{AuthorizationType: apitypes.AuthorizationTypeAwsIam}, {AuthorizationType: apitypes.AuthorizationTypeAwsIam}},
			want:   "aws_iam",
		},
		{
			name:   "mixed authorizers are joined deterministically",
			routes: []apitypes.Route{{AuthorizationType: apitypes.AuthorizationTypeJwt}, {AuthorizationType: apitypes.AuthorizationTypeAwsIam}},
			want:   "aws_iam+jwt",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := summarizeAuthorization(tc.routes); got != tc.want {
				t.Errorf("summarizeAuthorization = %q, want %q", got, tc.want)
			}
			if got := countUnauthenticated(tc.routes); got != tc.unauth {
				t.Errorf("countUnauthenticated = %d, want %d", got, tc.unauth)
			}
		})
	}
}

func TestS3BucketFromDomain(t *testing.T) {
	tests := []struct {
		domain string
		want   string
	}{
		{"assets.s3.amazonaws.com", "assets"},
		{"assets.s3.us-east-1.amazonaws.com", "assets"},
		{"assets.s3-website-us-east-1.amazonaws.com", "assets"},
		{"web-1234.us-east-1.elb.amazonaws.com", ""},
		{"origin.example.net", ""},
		{"s3.amazonaws.com", ""},
	}
	for _, tc := range tests {
		if got := s3BucketFromDomain(tc.domain); got != tc.want {
			t.Errorf("s3BucketFromDomain(%q) = %q, want %q", tc.domain, got, tc.want)
		}
	}
}

func TestInstanceProfileName(t *testing.T) {
	tests := []struct {
		arn  string
		want string
	}{
		{"arn:aws:iam::111122223333:instance-profile/app-server", "app-server"},
		{"arn:aws:iam::111122223333:instance-profile/team/app-server", "app-server"},
		{"arn:aws:iam::111122223333:role/app-server", ""},
		{"", ""},
	}
	for _, tc := range tests {
		if got := instanceProfileName(tc.arn); got != tc.want {
			t.Errorf("instanceProfileName(%q) = %q, want %q", tc.arn, got, tc.want)
		}
	}
}

func TestPartitionAndARNs(t *testing.T) {
	tests := []struct {
		region    string
		partition string
		wantARN   string
	}{
		{region: "us-east-1", wantARN: "arn:aws:ec2:us-east-1:1:instance/i-1"},
		{region: "us-gov-west-1", wantARN: "arn:aws-us-gov:ec2:us-gov-west-1:1:instance/i-1"},
		{region: "cn-north-1", wantARN: "arn:aws-cn:ec2:cn-north-1:1:instance/i-1"},
		{region: "us-east-1", partition: "aws-iso", wantARN: "arn:aws-iso:ec2:us-east-1:1:instance/i-1"},
	}
	for _, tc := range tests {
		c := &Collector{Region: tc.region, Partition: tc.partition}
		if got := c.instanceARN("1", tc.region, "i-1"); got != tc.wantARN {
			t.Errorf("instanceARN = %q, want %q", got, tc.wantARN)
		}
	}

	c := &Collector{Region: "eu-west-1"}
	if got := c.apiARN("a1"); got != "arn:aws:apigateway:eu-west-1::/apis/a1" {
		t.Errorf("apiARN = %q", got)
	}
}
