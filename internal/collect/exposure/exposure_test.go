package exposure

import (
	"context"
	"errors"
	"strings"
	"testing"

	apitypes "github.com/aws/aws-sdk-go-v2/service/apigatewayv2/types"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"

	"github.com/nitzama1/osprey/internal/graph"
)

const (
	lbARN          = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/web/abc"
	nlbARN         = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/net/edge/def"
	targetGroupARN = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/web/abc"
	roleARN        = "arn:aws:iam::111122223333:role/app-server"
	profileARN     = "arn:aws:iam::111122223333:instance-profile/app-server"
)

// internetEvidence returns the exposes edge from id to the Internet sentinel.
func internetEvidence(t *testing.T, g *graph.Graph, id string) (graph.Edge, bool) {
	t.Helper()
	for e := range g.OutKind(id, graph.EdgeExposes) {
		if e.To == graph.Internet {
			return e, true
		}
	}
	return graph.Edge{}, false
}

func fronting(t *testing.T, g *graph.Graph, from, to string) (graph.Edge, bool) {
	t.Helper()
	for e := range g.OutKind(from, graph.EdgeExposes) {
		if e.To == to {
			return e, true
		}
	}
	return graph.Edge{}, false
}

func assertAttrs(t *testing.T, e graph.Edge, want map[string]string) {
	t.Helper()
	for key, value := range want {
		got, ok := e.Attrs[key]
		if !ok {
			t.Errorf("edge %s->%s: missing attr %q (have %v)", e.From, e.To, key, e.Attrs)
			continue
		}
		if got != value {
			t.Errorf("edge %s->%s: attr %q = %q, want %q", e.From, e.To, key, got, value)
		}
	}
}

// TestInstanceInternetExposure is the core contract: a security group open to
// the world is necessary but never sufficient, and every claim of exposure
// carries auditable evidence.
func TestInstanceInternetExposure(t *testing.T) {
	openHTTPS := securityGroup("sg-web", "web", perm("tcp", 443, 443, "0.0.0.0/0"))

	tests := []struct {
		name        string
		inst        instanceSpec
		sgs         []ec2types.SecurityGroup
		acls        []ec2types.NetworkAcl
		routeTables []ec2types.RouteTable
		wantExposed bool
		wantAttrs   map[string]string
	}{
		{
			name:        "public ip and world-open https is exposed",
			inst:        instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-web"}, ami: "ami-1"},
			sgs:         []ec2types.SecurityGroup{openHTTPS},
			wantExposed: true,
			wantAttrs: map[string]string{
				"reason":              reasonPublicIPSecurityGroup,
				"security_group":      "sg-web",
				"security_group_name": "web",
				"protocol":            "tcp",
				"port_range":          "443",
				"cidr":                "0.0.0.0/0",
				"public_ip":           "198.51.100.10",
				"subnet_id":           "subnet-1",
				"subnet_route":        "unknown",
				"open_rules":          "1",
			},
		},
		{
			name:        "same instance without a public ip is not exposed",
			inst:        instanceSpec{id: "i-1", privateIP: "10.0.0.5", sgs: []string{"sg-web"}},
			sgs:         []ec2types.SecurityGroup{openHTTPS},
			wantExposed: false,
		},
		{
			name:        "world-open group but corporate-only rule is not exposed",
			inst:        instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-corp"}},
			sgs:         []ec2types.SecurityGroup{securityGroup("sg-corp", "corp", perm("tcp", 443, 443, "203.0.113.0/24", "10.0.0.0/8"))},
			wantExposed: false,
		},
		{
			name:        "all-protocols rule exposes every port",
			inst:        instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-all"}},
			sgs:         []ec2types.SecurityGroup{securityGroup("sg-all", "all", perm("-1", -1, -1, "0.0.0.0/0"))},
			wantExposed: true,
			wantAttrs: map[string]string{
				"reason":     reasonPublicIPSecurityGroup,
				"protocol":   "all",
				"port_range": "0-65535",
				"cidr":       "0.0.0.0/0",
			},
		},
		{
			name:        "ipv6 world-open rule with an ipv6 address is exposed",
			inst:        instanceSpec{id: "i-1", ipv6: "2001:db8::5", sgs: []string{"sg-v6"}},
			sgs:         []ec2types.SecurityGroup{securityGroup("sg-v6", "v6", perm("tcp", 22, 22, "::/0"))},
			wantExposed: true,
			wantAttrs: map[string]string{
				"reason":     reasonPublicIPSecurityGroup,
				"cidr":       "::/0",
				"port_range": "22",
			},
		},
		{
			name:        "ipv6 world-open rule without an ipv6 address is not exposed",
			inst:        instanceSpec{id: "i-1", privateIP: "10.0.0.5", sgs: []string{"sg-v6"}},
			sgs:         []ec2types.SecurityGroup{securityGroup("sg-v6", "v6", perm("tcp", 22, 22, "::/0"))},
			wantExposed: false,
		},
		{
			name: "udp port range is exposed and reported as a range",
			inst: instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-udp"}},
			sgs: []ec2types.SecurityGroup{securityGroup("sg-udp", "udp",
				perm("udp", 5000, 5100, "0.0.0.0/0"))},
			wantExposed: true,
			wantAttrs: map[string]string{
				"protocol":   "udp",
				"port_range": "5000-5100",
			},
		},
		{
			name:        "icmp-only openness is reachability, not exposure",
			inst:        instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-icmp"}},
			sgs:         []ec2types.SecurityGroup{securityGroup("sg-icmp", "icmp", perm("icmp", -1, -1, "0.0.0.0/0"))},
			wantExposed: false,
		},
		{
			name: "network acl denying the port removes exposure",
			inst: instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-web"}},
			sgs:  []ec2types.SecurityGroup{openHTTPS},
			acls: []ec2types.NetworkAcl{networkACL("acl-1", "subnet-1",
				aclEntry(100, "6", ec2types.RuleActionDeny, "0.0.0.0/0", 443, 443),
				aclEntry(200, "-1", ec2types.RuleActionAllow, "0.0.0.0/0", -1, -1),
			)},
			wantExposed: false,
		},
		{
			name: "network acl allowing the port keeps exposure and is named as evidence",
			inst: instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-web"}},
			sgs:  []ec2types.SecurityGroup{openHTTPS},
			acls: []ec2types.NetworkAcl{networkACL("acl-1", "subnet-1",
				aclEntry(100, "-1", ec2types.RuleActionAllow, "0.0.0.0/0", -1, -1),
			)},
			wantExposed: true,
			wantAttrs:   map[string]string{"network_acl": "acl-1"},
		},
		{
			name: "network acl denying a narrower source cannot remove exposure",
			inst: instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-web"}},
			sgs:  []ec2types.SecurityGroup{openHTTPS},
			acls: []ec2types.NetworkAcl{networkACL("acl-1", "subnet-1",
				aclEntry(100, "6", ec2types.RuleActionDeny, "203.0.113.0/24", 443, 443),
				aclEntry(200, "-1", ec2types.RuleActionAllow, "0.0.0.0/0", -1, -1),
			)},
			wantExposed: true,
		},
		{
			name: "network acl with no matching entry falls through to the implicit deny",
			inst: instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-web"}},
			sgs:  []ec2types.SecurityGroup{openHTTPS},
			acls: []ec2types.NetworkAcl{networkACL("acl-1", "subnet-1",
				aclEntry(100, "6", ec2types.RuleActionAllow, "0.0.0.0/0", 80, 80),
			)},
			wantExposed: false,
		},
		{
			name:        "private subnet without an internet gateway route is not exposed",
			inst:        instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-web"}},
			sgs:         []ec2types.SecurityGroup{openHTTPS},
			routeTables: []ec2types.RouteTable{routeTable("rtb-1", "subnet-1", false)},
			wantExposed: false,
		},
		{
			name:        "public subnet route is recorded as evidence",
			inst:        instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-web"}},
			sgs:         []ec2types.SecurityGroup{openHTTPS},
			routeTables: []ec2types.RouteTable{routeTable("rtb-1", "subnet-1", true)},
			wantExposed: true,
			wantAttrs:   map[string]string{"subnet_route": "internet-gateway"},
		},
		{
			name:        "stopped instance is not exposed",
			inst:        instanceSpec{id: "i-1", publicIP: "198.51.100.10", state: ec2types.InstanceStateNameStopped, sgs: []string{"sg-web"}},
			sgs:         []ec2types.SecurityGroup{openHTTPS},
			wantExposed: false,
		},
		{
			name: "several world-open rules are counted",
			inst: instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-web", "sg-ssh"}},
			sgs: []ec2types.SecurityGroup{
				openHTTPS,
				securityGroup("sg-ssh", "ssh", perm("tcp", 22, 22, "0.0.0.0/0")),
			},
			wantExposed: true,
			wantAttrs: map[string]string{
				"security_group": "sg-web",
				"port_range":     "443",
				"open_rules":     "2",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec2Fake := &fakeEC2{
				reservations:   []ec2types.Reservation{reservation(tc.inst.build())},
				securityGroups: tc.sgs,
				networkACLs:    tc.acls,
				routeTables:    tc.routeTables,
			}
			c := &Collector{EC2: ec2Fake, Account: testAccount, Region: testRegion}
			g := graph.New()
			if err := c.Collect(context.Background(), g); err != nil {
				t.Fatalf("Collect: %v", err)
			}
			requireNoWarnings(t, c)

			arn := instanceARNOf(tc.inst.id)
			node, ok := g.Node(arn)
			if !ok {
				t.Fatalf("no node for %s", arn)
			}
			if node.Type != typeInstance {
				t.Errorf("node type = %q, want %q", node.Type, typeInstance)
			}
			if node.Kind != graph.NodeResource {
				t.Errorf("node kind = %q, want %q", node.Kind, graph.NodeResource)
			}

			edge, exposed := internetEvidence(t, g, arn)
			if exposed != tc.wantExposed {
				t.Fatalf("internet exposed = %v, want %v (edge attrs %v)", exposed, tc.wantExposed, edge.Attrs)
			}
			if g.IsInternetExposed(arn) != tc.wantExposed {
				t.Errorf("graph.IsInternetExposed disagrees with the emitted edge")
			}
			if tc.wantExposed {
				assertAttrs(t, edge, tc.wantAttrs)
			}
		})
	}
}

// TestInstanceNodeAttributes pins the facts the rule engine reads off an
// instance node.
func TestInstanceNodeAttributes(t *testing.T) {
	spec := instanceSpec{
		id:         "i-abc",
		name:       "api-1",
		publicIP:   "198.51.100.10",
		privateIP:  "10.0.0.5",
		ami:        "ami-0123",
		sgs:        []string{"sg-web"},
		profileARN: profileARN,
	}
	ec2Fake := &fakeEC2{reservations: []ec2types.Reservation{reservation(spec.build())}}
	c := &Collector{EC2: ec2Fake, Account: testAccount, Region: testRegion}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	node, ok := g.Node(instanceARNOf("i-abc"))
	if !ok {
		t.Fatal("instance node missing")
	}
	if node.Name != "api-1" {
		t.Errorf("Name = %q, want api-1", node.Name)
	}
	if node.Region != testRegion {
		t.Errorf("Region = %q, want %q", node.Region, testRegion)
	}
	want := map[string]string{
		"instance_id":          "i-abc",
		"public_ip":            "true",
		"public_ip_address":    "198.51.100.10",
		"private_ip":           "10.0.0.5",
		"ami":                  "ami-0123",
		"state":                "running",
		"subnet_id":            "subnet-1",
		"vpc_id":               "vpc-1",
		"instance_profile_arn": profileARN,
		"security_groups":      "sg-web",
	}
	for key, value := range want {
		if got := node.Attrs[key]; got != value {
			t.Errorf("attr %q = %q, want %q", key, got, value)
		}
	}
	// The container-image link belongs to the ECS/ECR collector; synthesizing
	// it here would fabricate a correlation.
	if _, ok := node.Attrs["image"]; ok {
		t.Error("collector must not stamp the image attr")
	}
}

// TestInstanceProfileCanAssume covers the edge the flagship rule depends on:
// compute reaching identity.
func TestInstanceProfileCanAssume(t *testing.T) {
	spec := instanceSpec{id: "i-1", sgs: []string{"sg-web"}, profileARN: profileARN}

	t.Run("emits can-assume to the profile role", func(t *testing.T) {
		iamFake := &fakeIAM{roles: map[string][]string{"app-server": {roleARN}}}
		c := &Collector{
			EC2:     &fakeEC2{reservations: []ec2types.Reservation{reservation(spec.build())}},
			IAM:     iamFake,
			Account: testAccount,
			Region:  testRegion,
		}
		g := graph.New()
		if err := c.Collect(context.Background(), g); err != nil {
			t.Fatalf("Collect: %v", err)
		}
		requireNoWarnings(t, c)

		arn := instanceARNOf("i-1")
		if !g.HasEdge(arn, roleARN, graph.EdgeCanAssume) {
			t.Fatalf("no can-assume edge from %s to %s", arn, roleARN)
		}
		var edge graph.Edge
		for e := range g.OutKind(arn, graph.EdgeCanAssume) {
			edge = e
		}
		assertAttrs(t, edge, map[string]string{
			"source":           "instance-profile",
			"instance_profile": profileARN,
		})
	})

	t.Run("profile is resolved once for many instances", func(t *testing.T) {
		iamFake := &fakeIAM{roles: map[string][]string{"app-server": {roleARN}}}
		second := instanceSpec{id: "i-2", sgs: []string{"sg-web"}, profileARN: profileARN}
		c := &Collector{
			EC2:     &fakeEC2{reservations: []ec2types.Reservation{reservation(spec.build(), second.build())}},
			IAM:     iamFake,
			Account: testAccount,
			Region:  testRegion,
		}
		if err := c.Collect(context.Background(), graph.New()); err != nil {
			t.Fatalf("Collect: %v", err)
		}
		if iamFake.calls != 1 {
			t.Errorf("GetInstanceProfile calls = %d, want 1", iamFake.calls)
		}
	})

	t.Run("unreadable profile is a warning, not a missing instance", func(t *testing.T) {
		c := &Collector{
			EC2:     &fakeEC2{reservations: []ec2types.Reservation{reservation(spec.build())}},
			IAM:     &fakeIAM{err: errors.New("AccessDenied")},
			Account: testAccount,
			Region:  testRegion,
		}
		g := graph.New()
		if err := c.Collect(context.Background(), g); err != nil {
			t.Fatalf("Collect: %v", err)
		}
		arn := instanceARNOf("i-1")
		if _, ok := g.Node(arn); !ok {
			t.Fatal("instance node missing")
		}
		if g.HasEdge(arn, roleARN, graph.EdgeCanAssume) {
			t.Error("can-assume edge claimed without a resolvable role")
		}
		if warnings := c.Warnings(); len(warnings) != 1 || !strings.HasPrefix(warnings[0], "iam:GetInstanceProfile: ") {
			t.Fatalf("warnings = %v, want one iam:GetInstanceProfile warning", warnings)
		}
	})

	t.Run("without an iam client the profile arn is still recorded", func(t *testing.T) {
		c := &Collector{
			EC2:     &fakeEC2{reservations: []ec2types.Reservation{reservation(spec.build())}},
			Account: testAccount,
			Region:  testRegion,
		}
		g := graph.New()
		if err := c.Collect(context.Background(), g); err != nil {
			t.Fatalf("Collect: %v", err)
		}
		node, ok := g.Node(instanceARNOf("i-1"))
		if !ok {
			t.Fatal("instance node missing")
		}
		if node.Attrs["instance_profile_arn"] != profileARN {
			t.Errorf("instance_profile_arn = %q, want %q", node.Attrs["instance_profile_arn"], profileARN)
		}
		if g.EdgeCount() != 0 {
			t.Errorf("edge count = %d, want 0", g.EdgeCount())
		}
	})
}

// TestLoadBalancerFronting covers the fronting relationship: a target is
// reachable when the balancer in front of it is, and only then.
func TestLoadBalancerFronting(t *testing.T) {
	// The instance has no public address and its group admits only the load
	// balancer's group, so every verdict below comes from the balancer.
	instance := instanceSpec{id: "i-1", privateIP: "10.0.0.5", sgs: []string{"sg-app"}}
	appGroup := ec2types.SecurityGroup{
		GroupId:   new("sg-app"),
		GroupName: new("app"),
		VpcId:     new("vpc-1"),
		IpPermissions: []ec2types.IpPermission{{
			IpProtocol:       new("tcp"),
			FromPort:         new(int32(8080)),
			ToPort:           new(int32(8080)),
			UserIdGroupPairs: []ec2types.UserIdGroupPair{{GroupId: new("sg-lb")}},
		}},
	}
	openLBGroup := securityGroup("sg-lb", "lb", perm("tcp", 443, 443, "0.0.0.0/0"))
	corpLBGroup := securityGroup("sg-lb", "lb", perm("tcp", 443, 443, "203.0.113.0/24"))

	tests := []struct {
		name             string
		lb               elbtypes.LoadBalancer
		listeners        []elbtypes.Listener
		sgs              []ec2types.SecurityGroup
		acls             []ec2types.NetworkAcl
		wantLBExposed    bool
		wantInstExposed  bool
		wantInstAttrs    map[string]string
		wantFrontingLink bool
	}{
		{
			name:             "internet-facing alb exposes its target",
			lb:               loadBalancer(lbARN, "web", elbtypes.LoadBalancerSchemeEnumInternetFacing, elbtypes.LoadBalancerTypeEnumApplication, "sg-lb"),
			listeners:        []elbtypes.Listener{listener(443, elbtypes.ProtocolEnumHttps)},
			sgs:              []ec2types.SecurityGroup{appGroup, openLBGroup},
			wantLBExposed:    true,
			wantInstExposed:  true,
			wantFrontingLink: true,
			wantInstAttrs: map[string]string{
				"reason":        reasonViaLoadBalancer,
				"load_balancer": lbARN,
				"scheme":        "internet-facing",
				"listener_port": "443",
				"target_port":   "8080",
				"target_group":  targetGroupARN,
			},
		},
		{
			name:             "internal alb exposes nothing",
			lb:               loadBalancer(lbARN, "web", elbtypes.LoadBalancerSchemeEnumInternal, elbtypes.LoadBalancerTypeEnumApplication, "sg-lb"),
			listeners:        []elbtypes.Listener{listener(443, elbtypes.ProtocolEnumHttps)},
			sgs:              []ec2types.SecurityGroup{appGroup, openLBGroup},
			wantLBExposed:    false,
			wantInstExposed:  false,
			wantFrontingLink: true,
		},
		{
			name:             "internet-facing alb with a corporate-only group exposes nothing",
			lb:               loadBalancer(lbARN, "web", elbtypes.LoadBalancerSchemeEnumInternetFacing, elbtypes.LoadBalancerTypeEnumApplication, "sg-lb"),
			listeners:        []elbtypes.Listener{listener(443, elbtypes.ProtocolEnumHttps)},
			sgs:              []ec2types.SecurityGroup{appGroup, corpLBGroup},
			wantLBExposed:    false,
			wantInstExposed:  false,
			wantFrontingLink: true,
		},
		{
			name:             "internet-facing alb whose group misses the listener port exposes nothing",
			lb:               loadBalancer(lbARN, "web", elbtypes.LoadBalancerSchemeEnumInternetFacing, elbtypes.LoadBalancerTypeEnumApplication, "sg-lb"),
			listeners:        []elbtypes.Listener{listener(8443, elbtypes.ProtocolEnumHttps)},
			sgs:              []ec2types.SecurityGroup{appGroup, openLBGroup},
			wantLBExposed:    false,
			wantInstExposed:  false,
			wantFrontingLink: true,
		},
		{
			name:             "internet-facing alb with no listener exposes nothing",
			lb:               loadBalancer(lbARN, "web", elbtypes.LoadBalancerSchemeEnumInternetFacing, elbtypes.LoadBalancerTypeEnumApplication, "sg-lb"),
			listeners:        nil,
			sgs:              []ec2types.SecurityGroup{appGroup, openLBGroup},
			wantLBExposed:    false,
			wantInstExposed:  false,
			wantFrontingLink: true,
		},
		{
			name:             "internet-facing nlb without a security group is exposed",
			lb:               loadBalancer(nlbARN, "edge", elbtypes.LoadBalancerSchemeEnumInternetFacing, elbtypes.LoadBalancerTypeEnumNetwork),
			listeners:        []elbtypes.Listener{listener(443, elbtypes.ProtocolEnumTcp)},
			sgs:              []ec2types.SecurityGroup{appGroup},
			wantLBExposed:    true,
			wantInstExposed:  true,
			wantFrontingLink: true,
			wantInstAttrs: map[string]string{
				"reason":        reasonViaLoadBalancer,
				"load_balancer": nlbARN,
				"listener_port": "443",
			},
		},
		{
			name:      "network acl on the balancer subnet removes exposure",
			lb:        loadBalancer(lbARN, "web", elbtypes.LoadBalancerSchemeEnumInternetFacing, elbtypes.LoadBalancerTypeEnumApplication, "sg-lb"),
			listeners: []elbtypes.Listener{listener(443, elbtypes.ProtocolEnumHttps)},
			sgs:       []ec2types.SecurityGroup{appGroup, openLBGroup},
			acls: []ec2types.NetworkAcl{networkACL("acl-1", "subnet-1",
				aclEntry(100, "6", ec2types.RuleActionDeny, "0.0.0.0/0", 443, 443),
				aclEntry(200, "-1", ec2types.RuleActionAllow, "0.0.0.0/0", -1, -1),
			)},
			wantLBExposed:    false,
			wantInstExposed:  false,
			wantFrontingLink: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			arn := *tc.lb.LoadBalancerArn
			elb := &fakeELB{
				loadBalancers: []elbtypes.LoadBalancer{tc.lb},
				listeners:     map[string][]elbtypes.Listener{arn: tc.listeners},
				targetGroups: map[string][]elbtypes.TargetGroup{
					arn: {targetGroup(targetGroupARN, "web", elbtypes.TargetTypeEnumInstance, 8080)},
				},
				health: map[string][]elbtypes.TargetHealthDescription{
					targetGroupARN: {targetHealth("i-1", 8080, elbtypes.TargetHealthStateEnumHealthy)},
				},
			}
			c := &Collector{
				EC2: &fakeEC2{
					reservations:   []ec2types.Reservation{reservation(instance.build())},
					securityGroups: tc.sgs,
					networkACLs:    tc.acls,
				},
				ELB:     elb,
				Account: testAccount,
				Region:  testRegion,
			}
			g := graph.New()
			if err := c.Collect(context.Background(), g); err != nil {
				t.Fatalf("Collect: %v", err)
			}
			requireNoWarnings(t, c)

			node, ok := g.Node(arn)
			if !ok {
				t.Fatalf("no load balancer node for %s", arn)
			}
			if node.Type != typeLoadBalancer {
				t.Errorf("node type = %q, want %q", node.Type, typeLoadBalancer)
			}
			if got := node.Attrs["scheme"]; got != string(tc.lb.Scheme) {
				t.Errorf("scheme attr = %q, want %q", got, tc.lb.Scheme)
			}

			if got := g.IsInternetExposed(arn); got != tc.wantLBExposed {
				t.Errorf("load balancer exposed = %v, want %v", got, tc.wantLBExposed)
			}

			instARN := instanceARNOf("i-1")
			if got := g.IsInternetExposed(instARN); got != tc.wantInstExposed {
				t.Errorf("instance exposed = %v, want %v", got, tc.wantInstExposed)
			}
			if tc.wantInstExposed {
				edge, ok := internetEvidence(t, g, instARN)
				if !ok {
					t.Fatal("instance internet edge missing")
				}
				assertAttrs(t, edge, tc.wantInstAttrs)
			}

			edge, ok := fronting(t, g, arn, instARN)
			if ok != tc.wantFrontingLink {
				t.Fatalf("fronting edge present = %v, want %v", ok, tc.wantFrontingLink)
			}
			if tc.wantFrontingLink {
				assertAttrs(t, edge, map[string]string{
					"reason":            reasonLBTarget,
					"target_group":      targetGroupARN,
					"target_group_name": "web",
					"target_type":       string(elbtypes.TargetTypeEnumInstance),
					"target_port":       "8080",
					"target_health":     "healthy",
				})
			}
		})
	}
}

// TestLoadBalancerTargetKinds covers the target identifiers other than an
// instance id.
func TestLoadBalancerTargetKinds(t *testing.T) {
	const lambdaARN = "arn:aws:lambda:us-east-1:111122223333:function:render"
	const ipGroupARN = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/ip/1"
	const lambdaGroupARN = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/fn/1"

	lb := loadBalancer(lbARN, "web", elbtypes.LoadBalancerSchemeEnumInternetFacing, elbtypes.LoadBalancerTypeEnumApplication)
	elb := &fakeELB{
		loadBalancers: []elbtypes.LoadBalancer{lb},
		listeners:     map[string][]elbtypes.Listener{lbARN: {listener(443, elbtypes.ProtocolEnumHttps)}},
		targetGroups: map[string][]elbtypes.TargetGroup{lbARN: {
			targetGroup(ipGroupARN, "ip", elbtypes.TargetTypeEnumIp, 8080),
			targetGroup(lambdaGroupARN, "fn", elbtypes.TargetTypeEnumLambda, 0),
		}},
		health: map[string][]elbtypes.TargetHealthDescription{
			ipGroupARN:     {targetHealth("10.0.0.5", 8080, elbtypes.TargetHealthStateEnumHealthy)},
			lambdaGroupARN: {targetHealth(lambdaARN, 0, elbtypes.TargetHealthStateEnumHealthy)},
		},
	}
	instance := instanceSpec{id: "i-1", privateIP: "10.0.0.5"}
	c := &Collector{
		EC2:     &fakeEC2{reservations: []ec2types.Reservation{reservation(instance.build())}},
		ELB:     elb,
		Account: testAccount,
		Region:  testRegion,
	}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	requireNoWarnings(t, c)

	instARN := instanceARNOf("i-1")
	if !g.HasEdge(lbARN, instARN, graph.EdgeExposes) {
		t.Error("ip target was not resolved to the instance holding that private address")
	}
	if !g.IsInternetExposed(instARN) {
		t.Error("ip target of an internet-facing balancer is not exposed")
	}
	if !g.HasEdge(lbARN, lambdaARN, graph.EdgeExposes) {
		t.Error("lambda target has no fronting edge")
	}
	if !g.IsInternetExposed(lambdaARN) {
		t.Error("lambda target of an internet-facing balancer is not exposed")
	}
}

// TestDirectAndFrontedExposureCoexist checks that inheriting exposure from a
// balancer never overwrites the target's own, more direct evidence.
func TestDirectAndFrontedExposureCoexist(t *testing.T) {
	instance := instanceSpec{id: "i-1", publicIP: "198.51.100.10", privateIP: "10.0.0.5", sgs: []string{"sg-web"}}
	lb := loadBalancer(lbARN, "web", elbtypes.LoadBalancerSchemeEnumInternetFacing, elbtypes.LoadBalancerTypeEnumNetwork)
	c := &Collector{
		EC2: &fakeEC2{
			reservations:   []ec2types.Reservation{reservation(instance.build())},
			securityGroups: []ec2types.SecurityGroup{securityGroup("sg-web", "web", perm("tcp", 443, 443, "0.0.0.0/0"))},
		},
		ELB: &fakeELB{
			loadBalancers: []elbtypes.LoadBalancer{lb},
			listeners:     map[string][]elbtypes.Listener{lbARN: {listener(443, elbtypes.ProtocolEnumTcp)}},
			targetGroups: map[string][]elbtypes.TargetGroup{lbARN: {
				targetGroup(targetGroupARN, "web", elbtypes.TargetTypeEnumInstance, 8080),
			}},
			health: map[string][]elbtypes.TargetHealthDescription{
				targetGroupARN: {targetHealth("i-1", 8080, elbtypes.TargetHealthStateEnumHealthy)},
			},
		},
		Account: testAccount,
		Region:  testRegion,
	}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	edge, ok := internetEvidence(t, g, instanceARNOf("i-1"))
	if !ok {
		t.Fatal("instance internet edge missing")
	}
	assertAttrs(t, edge, map[string]string{
		"reason":            reasonPublicIPSecurityGroup,
		"security_group":    "sg-web",
		"via_load_balancer": lbARN,
	})
}

func TestCloudFrontDistributions(t *testing.T) {
	const distARN = "arn:aws:cloudfront::111122223333:distribution/E123"
	const disabledARN = "arn:aws:cloudfront::111122223333:distribution/E999"

	lb := loadBalancer(lbARN, "web", elbtypes.LoadBalancerSchemeEnumInternal, elbtypes.LoadBalancerTypeEnumApplication)
	dists := []cftypes.DistributionSummary{
		{
			ARN:        new(distARN),
			Id:         new("E123"),
			DomainName: new("d111.cloudfront.net"),
			Enabled:    new(true),
			Status:     new("Deployed"),
			Aliases:    &cftypes.Aliases{Items: []string{"www.example.com"}},
			Origins: &cftypes.Origins{Items: []cftypes.Origin{
				{Id: new("alb"), DomainName: lb.DNSName},
				{Id: new("assets"), DomainName: new("assets-bucket.s3.us-east-1.amazonaws.com")},
				{Id: new("other"), DomainName: new("origin.example.net")},
			}},
		},
		{
			ARN:        new(disabledARN),
			Id:         new("E999"),
			DomainName: new("d999.cloudfront.net"),
			Enabled:    new(false),
		},
	}

	c := &Collector{
		CloudFront: &fakeCloudFront{distributions: dists},
		ELB:        &fakeELB{loadBalancers: []elbtypes.LoadBalancer{lb}},
		Account:    testAccount,
		Region:     testRegion,
	}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	requireNoWarnings(t, c)

	node, ok := g.Node(distARN)
	if !ok {
		t.Fatal("distribution node missing")
	}
	if node.Type != typeDistribution {
		t.Errorf("node type = %q, want %q", node.Type, typeDistribution)
	}
	if node.Region != "global" {
		t.Errorf("Region = %q, want global", node.Region)
	}
	if node.Attrs["enabled"] != "true" || node.Attrs["web_acl"] != "none" {
		t.Errorf("attrs = %v", node.Attrs)
	}

	edge, ok := internetEvidence(t, g, distARN)
	if !ok {
		t.Fatal("enabled distribution is not internet exposed")
	}
	assertAttrs(t, edge, map[string]string{
		"reason":      reasonDistribution,
		"domain_name": "d111.cloudfront.net",
		"aliases":     "www.example.com",
	})

	if !g.HasEdge(distARN, lbARN, graph.EdgeExposes) {
		t.Error("no fronting edge from the distribution to its load balancer origin")
	}
	if !g.HasEdge(distARN, "arn:aws:s3:::assets-bucket", graph.EdgeExposes) {
		t.Error("no fronting edge from the distribution to its S3 origin")
	}
	// An unrecognized origin host must not become an invented node.
	if _, ok := g.Node("origin.example.net"); ok {
		t.Error("unresolvable origin was turned into a node")
	}
	// Fronting an internal balancer does not make that balancer internet-facing.
	if g.IsInternetExposed(lbARN) {
		t.Error("internal balancer marked exposed because a distribution fronts it")
	}
	if g.IsInternetExposed(disabledARN) {
		t.Error("disabled distribution marked exposed")
	}
	if _, ok := g.Node(disabledARN); !ok {
		t.Error("disabled distribution has no node")
	}
}

func TestAPIGatewayAPIs(t *testing.T) {
	apis := []apitypes.Api{
		{ApiId: new("a1"), Name: new("public-http"), ProtocolType: apitypes.ProtocolTypeHttp, ApiEndpoint: new("https://a1.execute-api.us-east-1.amazonaws.com")},
		{ApiId: new("a2"), Name: new("jwt-http"), ProtocolType: apitypes.ProtocolTypeHttp},
		{ApiId: new("a3"), Name: new("private-endpoint"), ProtocolType: apitypes.ProtocolTypeHttp, DisableExecuteApiEndpoint: new(true)},
	}
	routes := map[string][]apitypes.Route{
		"a1": {
			{RouteKey: new("GET /health"), AuthorizationType: apitypes.AuthorizationTypeJwt},
			{RouteKey: new("POST /admin"), AuthorizationType: apitypes.AuthorizationTypeNone},
		},
		"a2": {
			{RouteKey: new("GET /me"), AuthorizationType: apitypes.AuthorizationTypeJwt},
		},
		"a3": {
			{RouteKey: new("GET /internal"), AuthorizationType: apitypes.AuthorizationTypeNone},
		},
	}

	c := &Collector{APIGateway: &fakeAPIGateway{apis: apis, routes: routes}, Account: testAccount, Region: testRegion}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	requireNoWarnings(t, c)

	unauth := "arn:aws:apigateway:us-east-1::/apis/a1"
	node, ok := g.Node(unauth)
	if !ok {
		t.Fatalf("no node for %s", unauth)
	}
	if node.Type != typeAPI {
		t.Errorf("node type = %q, want %q", node.Type, typeAPI)
	}
	// "none" is what toxic/unauthenticated-api-gateway-passrole anchors on: one
	// route without an authorizer makes the whole API unauthenticated.
	if node.Attrs["authorization"] != "none" {
		t.Errorf("authorization = %q, want none", node.Attrs["authorization"])
	}
	if node.Attrs["unauthenticated_routes"] != "1" || node.Attrs["routes"] != "2" {
		t.Errorf("route attrs = %v", node.Attrs)
	}
	if !g.IsInternetExposed(unauth) {
		t.Error("api with a live execute-api endpoint is not exposed")
	}

	authed := "arn:aws:apigateway:us-east-1::/apis/a2"
	node, ok = g.Node(authed)
	if !ok {
		t.Fatalf("no node for %s", authed)
	}
	if node.Attrs["authorization"] != "jwt" {
		t.Errorf("authorization = %q, want jwt", node.Attrs["authorization"])
	}
	if !g.IsInternetExposed(authed) {
		t.Error("authenticated api is still network-reachable and must be exposed")
	}

	disabled := "arn:aws:apigateway:us-east-1::/apis/a3"
	if g.IsInternetExposed(disabled) {
		t.Error("api with a disabled execute-api endpoint marked exposed")
	}
	if node, ok := g.Node(disabled); !ok || node.Attrs["execute_api_endpoint"] != "disabled" {
		t.Errorf("disabled api node = %v", node)
	}
}

func TestAPIGatewayRouteFailureIsHonest(t *testing.T) {
	c := &Collector{
		APIGateway: &fakeAPIGateway{
			apis:      []apitypes.Api{{ApiId: new("a1"), ProtocolType: apitypes.ProtocolTypeHttp}},
			errRoutes: errors.New("AccessDenied"),
		},
		Region: testRegion,
	}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	node, ok := g.Node("arn:aws:apigateway:us-east-1::/apis/a1")
	if !ok {
		t.Fatal("api node missing")
	}
	// Unknown must never read as "none": that would fabricate a critical rule hit.
	if node.Attrs["authorization"] != "unknown" {
		t.Errorf("authorization = %q, want unknown", node.Attrs["authorization"])
	}
	if _, ok := node.Attrs["routes"]; ok {
		t.Error("route counts stamped despite the failed read")
	}
	if warnings := c.Warnings(); len(warnings) != 1 || !strings.HasPrefix(warnings[0], "apigateway:GetRoutes: a1: ") {
		t.Fatalf("warnings = %v", warnings)
	}
}

// TestFailureHandling pins the partial-collection contract: per-service
// failures are warnings, and only a total failure is an error.
func TestFailureHandling(t *testing.T) {
	t.Run("one failing service does not abort the others", func(t *testing.T) {
		c := &Collector{
			EC2:        &fakeEC2{errInstances: errors.New("UnauthorizedOperation")},
			CloudFront: &fakeCloudFront{err: errors.New("AccessDenied")},
			APIGateway: &fakeAPIGateway{
				apis:   []apitypes.Api{{ApiId: new("a1"), ProtocolType: apitypes.ProtocolTypeHttp}},
				routes: map[string][]apitypes.Route{"a1": {{AuthorizationType: apitypes.AuthorizationTypeNone}}},
			},
			Region: testRegion,
		}
		g := graph.New()
		if err := c.Collect(context.Background(), g); err != nil {
			t.Fatalf("Collect: %v", err)
		}
		if !g.IsInternetExposed("arn:aws:apigateway:us-east-1::/apis/a1") {
			t.Error("the service that worked produced no exposure")
		}
		warnings := c.Warnings()
		var sawEC2, sawCF bool
		for _, w := range warnings {
			sawEC2 = sawEC2 || strings.HasPrefix(w, "ec2:DescribeInstances: ")
			sawCF = sawCF || strings.HasPrefix(w, "cloudfront:ListDistributions: ")
		}
		if !sawEC2 || !sawCF {
			t.Fatalf("warnings = %v, want ec2 and cloudfront failures recorded", warnings)
		}
	})

	t.Run("route table failure degrades the verdict to unknown without dropping exposure", func(t *testing.T) {
		c := &Collector{
			EC2: &fakeEC2{
				reservations:   []ec2types.Reservation{reservation(instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-web"}}.build())},
				securityGroups: []ec2types.SecurityGroup{securityGroup("sg-web", "web", perm("tcp", 443, 443, "0.0.0.0/0"))},
				errRTs:         errors.New("AccessDenied"),
			},
			Account: testAccount,
			Region:  testRegion,
		}
		g := graph.New()
		if err := c.Collect(context.Background(), g); err != nil {
			t.Fatalf("Collect: %v", err)
		}
		edge, ok := internetEvidence(t, g, instanceARNOf("i-1"))
		if !ok {
			t.Fatal("exposure dropped because a read failed")
		}
		assertAttrs(t, edge, map[string]string{"subnet_route": "unknown"})
	})

	t.Run("security group failure means no exposure is claimed", func(t *testing.T) {
		c := &Collector{
			EC2: &fakeEC2{
				reservations: []ec2types.Reservation{reservation(instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-web"}}.build())},
				errSGs:       errors.New("AccessDenied"),
			},
			Account: testAccount,
			Region:  testRegion,
		}
		g := graph.New()
		if err := c.Collect(context.Background(), g); err != nil {
			t.Fatalf("Collect: %v", err)
		}
		if g.IsInternetExposed(instanceARNOf("i-1")) {
			t.Error("exposure claimed with no security group evidence")
		}
		if warnings := c.Warnings(); len(warnings) != 1 || !strings.HasPrefix(warnings[0], "ec2:DescribeSecurityGroups: ") {
			t.Fatalf("warnings = %v", warnings)
		}
	})

	t.Run("every configured service failing is an error", func(t *testing.T) {
		c := &Collector{
			EC2:        &fakeEC2{errInstances: errors.New("UnauthorizedOperation")},
			CloudFront: &fakeCloudFront{err: errors.New("AccessDenied")},
			Region:     testRegion,
		}
		err := c.Collect(context.Background(), graph.New())
		if err == nil {
			t.Fatal("want an error when nothing could be read")
		}
		if !strings.Contains(err.Error(), "every configured service failed") {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("no clients is an error", func(t *testing.T) {
		c := &Collector{Region: testRegion}
		if err := c.Collect(context.Background(), graph.New()); err == nil {
			t.Fatal("want an error with no clients configured")
		}
	})

	t.Run("nil graph is an error", func(t *testing.T) {
		c := &Collector{EC2: &fakeEC2{}}
		if err := c.Collect(context.Background(), nil); err == nil {
			t.Fatal("want an error for a nil graph")
		}
	})

	t.Run("warnings reset between collections", func(t *testing.T) {
		fake := &fakeEC2{errSGs: errors.New("AccessDenied")}
		c := &Collector{EC2: fake, Account: testAccount, Region: testRegion}
		if err := c.Collect(context.Background(), graph.New()); err != nil {
			t.Fatalf("Collect: %v", err)
		}
		fake.errSGs = nil
		if err := c.Collect(context.Background(), graph.New()); err != nil {
			t.Fatalf("Collect: %v", err)
		}
		if w := c.Warnings(); len(w) != 0 {
			t.Fatalf("warnings = %v, want none after a clean run", w)
		}
	})
}

func TestInstancePaginationAndAccountFallback(t *testing.T) {
	first := instanceSpec{id: "i-1", publicIP: "198.51.100.10", sgs: []string{"sg-web"}}
	second := instanceSpec{id: "i-2", privateIP: "10.0.0.9"}
	fake := &fakeEC2{
		pages: [][]ec2types.Reservation{
			{reservation(first.build())},
			{reservation(second.build())},
		},
		securityGroups: []ec2types.SecurityGroup{securityGroup("sg-web", "web", perm("tcp", 443, 443, "0.0.0.0/0"))},
	}
	// No Account configured: the reservation owner must supply it.
	c := &Collector{EC2: fake, Region: testRegion}
	g := graph.New()
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	requireNoWarnings(t, c)

	if fake.calls["DescribeInstances"] != 2 {
		t.Errorf("DescribeInstances calls = %d, want 2", fake.calls["DescribeInstances"])
	}
	for _, id := range []string{"i-1", "i-2"} {
		if _, ok := g.Node(instanceARNOf(id)); !ok {
			t.Errorf("no node for %s", id)
		}
	}
	if !g.IsInternetExposed(instanceARNOf("i-1")) {
		t.Error("first page instance lost its exposure")
	}
	if g.IsInternetExposed(instanceARNOf("i-2")) {
		t.Error("second page instance exposed without a public address")
	}
}

// TestLoadBalancerPartialEvidence covers the reads that fail around a load
// balancer: the exposure verdict degrades to the scheme, the missing evidence
// is named on the edge, and the fronting edges simply do not appear.
func TestLoadBalancerPartialEvidence(t *testing.T) {
	lb := loadBalancer(lbARN, "web", elbtypes.LoadBalancerSchemeEnumInternetFacing, elbtypes.LoadBalancerTypeEnumApplication, "sg-lb")

	t.Run("listener read failure keeps the scheme verdict and flags the gap", func(t *testing.T) {
		c := &Collector{
			ELB: &fakeELB{
				loadBalancers: []elbtypes.LoadBalancer{lb},
				errListeners:  errors.New("AccessDenied"),
			},
			Account: testAccount,
			Region:  testRegion,
		}
		g := graph.New()
		if err := c.Collect(context.Background(), g); err != nil {
			t.Fatalf("Collect: %v", err)
		}
		edge, ok := internetEvidence(t, g, lbARN)
		if !ok {
			t.Fatal("internet-facing balancer lost its exposure because a read failed")
		}
		assertAttrs(t, edge, map[string]string{
			"reason":                     reasonInternetFacingLB,
			"listener_port":              "unknown",
			"security_groups_unreadable": "true",
		})
		node, ok := g.Node(lbARN)
		if !ok {
			t.Fatal("load balancer node missing")
		}
		if node.Attrs["listener_ports"] != "unknown" {
			t.Errorf("listener_ports = %q, want unknown", node.Attrs["listener_ports"])
		}
		warnings := c.Warnings()
		if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "elasticloadbalancing:DescribeListeners: "+lbARN+": ") {
			t.Fatalf("warnings = %v", warnings)
		}
	})

	t.Run("target group read failure drops only the fronting edges", func(t *testing.T) {
		instance := instanceSpec{id: "i-1", privateIP: "10.0.0.5"}
		c := &Collector{
			EC2: &fakeEC2{reservations: []ec2types.Reservation{reservation(instance.build())}},
			ELB: &fakeELB{
				loadBalancers: []elbtypes.LoadBalancer{lb},
				listeners:     map[string][]elbtypes.Listener{lbARN: {listener(443, elbtypes.ProtocolEnumHttps)}},
				errGroups:     errors.New("AccessDenied"),
			},
			Account: testAccount,
			Region:  testRegion,
		}
		g := graph.New()
		if err := c.Collect(context.Background(), g); err != nil {
			t.Fatalf("Collect: %v", err)
		}
		if !g.IsInternetExposed(lbARN) {
			t.Error("balancer exposure dropped")
		}
		if g.HasEdge(lbARN, instanceARNOf("i-1"), graph.EdgeExposes) {
			t.Error("fronting edge invented without target data")
		}
		if g.IsInternetExposed(instanceARNOf("i-1")) {
			t.Error("instance exposure inherited without target data")
		}
		warnings := c.Warnings()
		if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "elasticloadbalancing:DescribeTargetGroups: ") {
			t.Fatalf("warnings = %v", warnings)
		}
	})
}
