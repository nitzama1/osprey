package exposure

import (
	"strings"

	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
)

// instanceRec pairs an instance with the reservation owner, which is the only
// place DescribeInstances reports the account id an instance ARN needs.
type instanceRec struct {
	inst    ec2types.Instance
	ownerID string
}

// lbRec is one load balancer with the listener and target facts that decide
// what it exposes. listenersKnown and targetsKnown distinguish "no listeners"
// from "the listener call failed": the first removes exposure, the second must
// not.
type lbRec struct {
	lb             elbtypes.LoadBalancer
	listeners      []elbtypes.Listener
	listenersKnown bool
	targets        []targetRec
}

// targetRec is one registered target of one target group.
type targetRec struct {
	group  elbtypes.TargetGroup
	id     string
	port   int32
	health string
}

// reach is the verdict on whether a subnet has a path to an internet gateway.
type reach int

const (
	// reachUnknown means the route tables were not readable. Unknown never
	// removes exposure — a missing read is not evidence of safety.
	reachUnknown reach = iota
	reachInternet
	reachIsolated
)

func (r reach) label() string {
	switch r {
	case reachInternet:
		return "internet-gateway"
	case reachIsolated:
		return "no-internet-gateway"
	default:
		return "unknown"
	}
}

// vpcNetwork is the VPC configuration context reachability is derived from.
// Each *Known flag records whether the corresponding describe succeeded, so
// every decision can distinguish absence of a rule from absence of data.
type vpcNetwork struct {
	sgs      map[string]ec2types.SecurityGroup
	sgsKnown bool

	acls        []ec2types.NetworkAcl
	aclBySubnet map[string]int
	aclByVPC    map[string]int
	aclsKnown   bool

	subnets map[string]ec2types.Subnet

	routeTables []ec2types.RouteTable
	rtBySubnet  map[string]int
	rtMainByVPC map[string]int
	rtsKnown    bool
}

func newVPCNetwork() *vpcNetwork {
	return &vpcNetwork{
		sgs:         make(map[string]ec2types.SecurityGroup),
		aclBySubnet: make(map[string]int),
		aclByVPC:    make(map[string]int),
		subnets:     make(map[string]ec2types.Subnet),
		rtBySubnet:  make(map[string]int),
		rtMainByVPC: make(map[string]int),
	}
}

func (n *vpcNetwork) addSecurityGroups(groups []ec2types.SecurityGroup) {
	for _, g := range groups {
		if id := deref(g.GroupId); id != "" {
			n.sgs[id] = g
		}
	}
}

// addNetworkACLs indexes ACLs by explicitly associated subnet and, for the
// VPC default ACL, by VPC — a subnet with no explicit association inherits it.
func (n *vpcNetwork) addNetworkACLs(acls []ec2types.NetworkAcl) {
	for _, acl := range acls {
		idx := len(n.acls)
		n.acls = append(n.acls, acl)
		for _, assoc := range acl.Associations {
			if id := deref(assoc.SubnetId); id != "" {
				n.aclBySubnet[id] = idx
			}
		}
		if acl.IsDefault != nil && *acl.IsDefault {
			if vpc := deref(acl.VpcId); vpc != "" {
				n.aclByVPC[vpc] = idx
			}
		}
	}
}

func (n *vpcNetwork) addSubnets(subnets []ec2types.Subnet) {
	for _, s := range subnets {
		if id := deref(s.SubnetId); id != "" {
			n.subnets[id] = s
		}
	}
}

func (n *vpcNetwork) addRouteTables(tables []ec2types.RouteTable) {
	for _, rt := range tables {
		idx := len(n.routeTables)
		n.routeTables = append(n.routeTables, rt)
		for _, assoc := range rt.Associations {
			if id := deref(assoc.SubnetId); id != "" {
				n.rtBySubnet[id] = idx
			}
			if assoc.Main != nil && *assoc.Main {
				if vpc := deref(rt.VpcId); vpc != "" {
					n.rtMainByVPC[vpc] = idx
				}
			}
		}
	}
}

// vpcOf resolves the VPC of a subnet, preferring the caller's value and
// falling back to the subnet record.
func (n *vpcNetwork) vpcOf(subnetID, vpcID string) string {
	if vpcID != "" {
		return vpcID
	}
	if s, ok := n.subnets[subnetID]; ok {
		return deref(s.VpcId)
	}
	return ""
}

// subnetReach reports whether the subnet has a default route to an internet
// gateway for the given address family. An egress-only gateway is deliberately
// not accepted: it carries no inbound traffic.
func (n *vpcNetwork) subnetReach(subnetID, vpcID string, is4 bool) reach {
	if !n.rtsKnown || subnetID == "" {
		return reachUnknown
	}
	idx, ok := n.rtBySubnet[subnetID]
	if !ok {
		vpc := n.vpcOf(subnetID, vpcID)
		if vpc == "" {
			return reachUnknown
		}
		idx, ok = n.rtMainByVPC[vpc]
		if !ok {
			return reachUnknown
		}
	}
	for _, route := range n.routeTables[idx].Routes {
		if route.State == ec2types.RouteStateBlackhole {
			continue
		}
		if !strings.HasPrefix(deref(route.GatewayId), "igw-") {
			continue
		}
		dest := deref(route.DestinationCidrBlock)
		if !is4 {
			dest = deref(route.DestinationIpv6CidrBlock)
		}
		if isInternetCIDR(dest) {
			return reachInternet
		}
	}
	return reachIsolated
}

// aclFor resolves the network ACL governing a subnet: the explicit association
// first, then the VPC default ACL.
func (n *vpcNetwork) aclFor(subnetID, vpcID string) (ec2types.NetworkAcl, bool) {
	if !n.aclsKnown || subnetID == "" {
		return ec2types.NetworkAcl{}, false
	}
	if idx, ok := n.aclBySubnet[subnetID]; ok {
		return n.acls[idx], true
	}
	if vpc := n.vpcOf(subnetID, vpcID); vpc != "" {
		if idx, ok := n.aclByVPC[vpc]; ok {
			return n.acls[idx], true
		}
	}
	return ec2types.NetworkAcl{}, false
}

// subnetPermits applies the ACL of one subnet. It returns the ACL id it
// consulted so the decision is auditable, and reports permitted=true whenever
// no ACL is known: this check exists only to remove exposure.
func (n *vpcNetwork) subnetPermits(subnetID, vpcID, src string, proto protocol, ports portRange) (permitted bool, aclID string) {
	acl, ok := n.aclFor(subnetID, vpcID)
	if !ok {
		return true, ""
	}
	return naclPermits(acl, src, proto, ports), deref(acl.NetworkAclId)
}

// anySubnetPermits is subnetPermits over a set of subnets — a load balancer
// spans one subnet per availability zone and is reachable if any of them
// admits the traffic.
func (n *vpcNetwork) anySubnetPermits(subnetIDs []string, vpcID, src string, proto protocol, ports portRange) (permitted bool, aclID string) {
	if len(subnetIDs) == 0 {
		return true, ""
	}
	var lastACL string
	for _, id := range subnetIDs {
		ok, acl := n.subnetPermits(id, vpcID, src, proto, ports)
		if ok {
			return true, acl
		}
		if acl != "" {
			lastACL = acl
		}
	}
	return false, lastACL
}
