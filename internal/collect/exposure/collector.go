package exposure

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	apitypes "github.com/aws/aws-sdk-go-v2/service/apigatewayv2/types"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"

	"github.com/nitzama1/osprey/internal/graph"
)

// CloudFormation-style node types, matching the strings the rule files match on.
const (
	typeInstance     = "AWS::EC2::Instance"
	typeLoadBalancer = "AWS::ElasticLoadBalancingV2::LoadBalancer"
	typeDistribution = "AWS::CloudFront::Distribution"
	typeAPI          = "AWS::ApiGatewayV2::Api"
)

// Exposure reasons stamped on exposes edges. They are stable strings: reports
// and rule files may match on them.
const (
	reasonPublicIPSecurityGroup = "public-ip-security-group"
	reasonInternetFacingLB      = "internet-facing-load-balancer"
	reasonLBTarget              = "load-balancer-target"
	reasonViaLoadBalancer       = "via-load-balancer"
	reasonDistribution          = "cloudfront-distribution"
	reasonDistributionOrigin    = "cloudfront-origin"
	reasonPublicAPIEndpoint     = "public-api-endpoint"
)

// Collector turns read-only network configuration into graph nodes and exposes
// edges. Every client is an interface field so tests inject fakes; a nil client
// means "this service was not collected", which is never reported as exposure.
//
// The zero value is not usable: at least one client must be set.
type Collector struct {
	EC2        EC2API
	ELB        ELBv2API
	CloudFront CloudFrontAPI
	APIGateway APIGatewayV2API
	// IAM resolves instance profiles to roles. Without it the collector still
	// records the profile ARN on the instance but emits no can-assume edge,
	// because it cannot know the role ARN.
	IAM InstanceProfileAPI

	// Account is the 12-digit account id used to build ARNs for objects whose
	// describe does not return one (EC2 instances). Empty means "derive it from
	// the responses".
	Account string
	// Region labels the nodes and appears in synthesized ARNs.
	Region string
	// Partition overrides the ARN partition. Empty derives it from Region.
	Partition string

	warnings []string
	profiles map[string][]string
}

// Collect writes the exposure view of the account into g.
//
// The returned error is reserved for total failure — no clients configured, or
// every configured service refusing its first call. A single service or object
// that cannot be read is a warning: throwing away an otherwise complete account
// scan because one describe was denied is worse than reporting the gap.
func (c *Collector) Collect(ctx context.Context, g *graph.Graph) error {
	if g == nil {
		return errors.New("exposure: nil graph")
	}
	if c.EC2 == nil && c.ELB == nil && c.CloudFront == nil && c.APIGateway == nil {
		return errors.New("exposure: no service clients configured")
	}
	c.warnings = nil
	c.profiles = make(map[string][]string)

	var attempted, failed int
	net := newVPCNetwork()

	var instances []instanceRec
	if c.EC2 != nil {
		attempted++
		var err error
		instances, err = c.loadInstances(ctx)
		if err != nil {
			c.warnf("ec2:DescribeInstances: %v", err)
			if len(instances) == 0 {
				failed++
			}
		}
		c.loadNetwork(ctx, net)
	}

	var lbs []lbRec
	if c.ELB != nil {
		attempted++
		var err error
		lbs, err = c.loadLoadBalancers(ctx)
		if err != nil {
			c.warnf("elasticloadbalancing:DescribeLoadBalancers: %v", err)
			if len(lbs) == 0 {
				failed++
			}
		}
	}

	var dists []cftypes.DistributionSummary
	if c.CloudFront != nil {
		attempted++
		var err error
		dists, err = c.loadDistributions(ctx)
		if err != nil {
			c.warnf("cloudfront:ListDistributions: %v", err)
			if len(dists) == 0 {
				failed++
			}
		}
	}

	var apis []apiRec
	if c.APIGateway != nil {
		attempted++
		var err error
		apis, err = c.loadAPIs(ctx)
		if err != nil {
			c.warnf("apigateway:GetApis: %v", err)
			if len(apis) == 0 {
				failed++
			}
		}
	}

	if attempted > 0 && failed == attempted {
		return fmt.Errorf("exposure: every configured service failed: %s", strings.Join(c.warnings, "; "))
	}

	account := c.resolveAccount(instances, net, lbs)
	index := c.emitInstances(ctx, g, instances, net, account)
	c.emitLoadBalancers(g, lbs, net, index, account)
	c.emitDistributions(g, dists, lbs)
	c.emitAPIs(g, apis)
	return nil
}

// Warnings returns the per-service and per-object failures of the last Collect,
// each prefixed with the API that failed. The caller maps these onto the
// partial-scan record.
func (c *Collector) Warnings() []string {
	if len(c.warnings) == 0 {
		return nil
	}
	out := make([]string, len(c.warnings))
	copy(out, c.warnings)
	return out
}

func (c *Collector) warnf(format string, args ...any) {
	c.warnings = append(c.warnings, fmt.Sprintf(format, args...))
}

// instanceIndex maps the identifiers a load balancer target can carry onto the
// instance ARNs already in the graph.
type instanceIndex struct {
	byID        map[string]string
	byPrivateIP map[string]string
}

func newInstanceIndex() *instanceIndex {
	return &instanceIndex{
		byID:        make(map[string]string),
		byPrivateIP: make(map[string]string),
	}
}

// emitInstances adds an instance node per running-or-otherwise instance, the
// can-assume edge to its instance-profile role, and the direct internet path
// when the whole path permits it.
func (c *Collector) emitInstances(ctx context.Context, g *graph.Graph, recs []instanceRec, net *vpcNetwork, account string) *instanceIndex {
	index := newInstanceIndex()
	missingAccount := false
	for _, rec := range recs {
		inst := rec.inst
		id := deref(inst.InstanceId)
		if id == "" {
			continue
		}
		owner := rec.ownerID
		if owner == "" {
			owner = account
		}
		if owner == "" {
			missingAccount = true
			continue
		}
		region := c.regionOf(inst)
		arn := c.instanceARN(owner, region, id)
		subnetID := deref(inst.SubnetId)
		vpcID := deref(inst.VpcId)

		publicIP := instancePublicIPv4(inst)
		attrs := map[string]string{
			"instance_id": id,
			"public_ip":   strconv.FormatBool(publicIP != ""),
			"state":       instanceState(inst),
		}
		if publicIP != "" {
			attrs["public_ip_address"] = publicIP
		}
		if v := deref(inst.PrivateIpAddress); v != "" {
			attrs["private_ip"] = v
		}
		if v := deref(inst.ImageId); v != "" {
			attrs["ami"] = v
		}
		if subnetID != "" {
			attrs["subnet_id"] = subnetID
		}
		if vpcID != "" {
			attrs["vpc_id"] = vpcID
		}
		if inst.InstanceType != "" {
			attrs["instance_type"] = string(inst.InstanceType)
		}
		if sgs := instanceSecurityGroups(inst); len(sgs) > 0 {
			attrs["security_groups"] = strings.Join(sgs, ",")
		}
		if instanceHasIPv6(inst) {
			attrs["ipv6"] = "true"
		}
		profileARN := ""
		if inst.IamInstanceProfile != nil {
			profileARN = deref(inst.IamInstanceProfile.Arn)
		}
		if profileARN != "" {
			attrs["instance_profile_arn"] = profileARN
		}

		g.AddNode(graph.Node{
			ID:     arn,
			Kind:   graph.NodeResource,
			Type:   typeInstance,
			Name:   instanceName(inst, id),
			Region: region,
			Attrs:  attrs,
		})

		index.byID[id] = arn
		for _, ip := range instancePrivateIPs(inst) {
			index.byPrivateIP[ip] = arn
		}

		// The edge that connects compute to identity: whoever controls the
		// instance can call the metadata service and act as the role.
		for _, roleARN := range c.rolesForProfile(ctx, profileARN) {
			g.AddEdge(graph.Edge{
				From: arn,
				To:   roleARN,
				Kind: graph.EdgeCanAssume,
				Attrs: map[string]string{
					"source":           "instance-profile",
					"instance_profile": profileARN,
				},
			})
		}

		if evidence, ok := c.instanceExposure(inst, net); ok {
			g.AddEdge(graph.Edge{From: arn, To: graph.Internet, Kind: graph.EdgeExposes, Attrs: evidence})
		}
	}
	if missingAccount {
		c.warnf("ec2:DescribeInstances: cannot determine the account id for instance ARNs; set Collector.Account")
	}
	return index
}

// instanceExposure decides whether an instance is reachable from the internet
// directly, and returns the evidence for the edge.
//
// All four conditions must hold. A security group rule opening a port to the
// whole internet is necessary but never sufficient: an instance with no public
// address, or in a subnet with no route to an internet gateway, or behind a
// network ACL that denies the range, is not reachable no matter what the group
// says.
func (c *Collector) instanceExposure(inst ec2types.Instance, net *vpcNetwork) (map[string]string, bool) {
	if !instanceLive(inst) {
		return nil, false
	}
	if !net.sgsKnown {
		// No security group data means no evidence. Exposure is only ever
		// claimed from a rule we actually read.
		return nil, false
	}

	publicIP := instancePublicIPv4(inst)
	hasIPv6 := instanceHasIPv6(inst)
	subnetID := deref(inst.SubnetId)
	vpcID := deref(inst.VpcId)

	var rules []openRule
	for _, sgID := range instanceSecurityGroups(inst) {
		if group, ok := net.sgs[sgID]; ok {
			rules = append(rules, internetIngress(group)...)
		}
	}

	var primary *openRule
	var primaryReach reach
	var primaryACL string
	surviving := 0
	for i := range rules {
		rule := rules[i]
		is4, ok := cidrIs4(rule.cidr)
		if !ok {
			continue
		}
		// Necessary: an address of that family the internet can address.
		if is4 && publicIP == "" {
			continue
		}
		if !is4 && !hasIPv6 {
			continue
		}
		// Necessary: the subnet must route inbound traffic from a gateway.
		routing := net.subnetReach(subnetID, vpcID, is4)
		if routing == reachIsolated {
			continue
		}
		// May only remove: a network ACL denying the range.
		permitted, aclID := net.subnetPermits(subnetID, vpcID, rule.cidr, rule.proto, rule.ports)
		if !permitted {
			continue
		}
		surviving++
		if primary == nil {
			primary = &rules[i]
			primaryReach = routing
			primaryACL = aclID
		}
	}
	if primary == nil {
		return nil, false
	}

	attrs := map[string]string{
		"reason":         reasonPublicIPSecurityGroup,
		"security_group": primary.groupID,
		"protocol":       string(primary.proto),
		"port_range":     primary.ports.String(),
		"cidr":           primary.cidr,
		"open_rules":     strconv.Itoa(surviving),
		"subnet_route":   primaryReach.label(),
	}
	if primary.groupName != "" {
		attrs["security_group_name"] = primary.groupName
	}
	if publicIP != "" {
		attrs["public_ip"] = publicIP
	}
	if subnetID != "" {
		attrs["subnet_id"] = subnetID
	}
	if primaryACL != "" {
		attrs["network_acl"] = primaryACL
	}
	return attrs, true
}

// rolesForProfile resolves an instance profile ARN to its role ARNs, caching
// per profile because many instances share one profile.
func (c *Collector) rolesForProfile(ctx context.Context, profileARN string) []string {
	if profileARN == "" || c.IAM == nil {
		return nil
	}
	if roles, ok := c.profiles[profileARN]; ok {
		return roles
	}
	name := instanceProfileName(profileARN)
	if name == "" {
		c.profiles[profileARN] = nil
		c.warnf("iam:GetInstanceProfile: %s: cannot parse the profile name from the ARN", profileARN)
		return nil
	}
	out, err := c.IAM.GetInstanceProfile(ctx, getInstanceProfileInput(name))
	if err != nil {
		c.profiles[profileARN] = nil
		c.warnf("iam:GetInstanceProfile: %s: %v", name, err)
		return nil
	}
	var roles []string
	if out != nil && out.InstanceProfile != nil {
		for _, role := range out.InstanceProfile.Roles {
			if arn := deref(role.Arn); arn != "" {
				roles = append(roles, arn)
			}
		}
	}
	c.profiles[profileARN] = roles
	return roles
}

// emitLoadBalancers adds load balancer nodes, their internet exposure, the
// fronting edges to their targets, and the inherited exposure a target gets
// from an internet-facing balancer.
func (c *Collector) emitLoadBalancers(g *graph.Graph, recs []lbRec, net *vpcNetwork, index *instanceIndex, account string) {
	for _, rec := range recs {
		lb := rec.lb
		arn := deref(lb.LoadBalancerArn)
		if arn == "" {
			continue
		}
		ports := listenerPorts(rec)
		attrs := map[string]string{
			"scheme":  string(lb.Scheme),
			"lb_type": string(lb.Type),
		}
		if v := deref(lb.DNSName); v != "" {
			attrs["dns_name"] = v
		}
		if v := deref(lb.VpcId); v != "" {
			attrs["vpc_id"] = v
		}
		if lb.State != nil && lb.State.Code != "" {
			attrs["state"] = string(lb.State.Code)
		}
		if lb.IpAddressType != "" {
			attrs["ip_address_type"] = string(lb.IpAddressType)
		}
		if len(lb.SecurityGroups) > 0 {
			attrs["security_groups"] = strings.Join(lb.SecurityGroups, ",")
		}
		if rec.listenersKnown {
			attrs["listener_ports"] = formatPorts(ports)
		} else {
			attrs["listener_ports"] = "unknown"
		}

		g.AddNode(graph.Node{
			ID:     arn,
			Kind:   graph.NodeResource,
			Type:   typeLoadBalancer,
			Name:   deref(lb.LoadBalancerName),
			Region: c.regionFromARN(arn),
			Attrs:  attrs,
		})

		evidence, exposed := c.lbExposure(rec, net)
		if exposed {
			g.AddEdge(graph.Edge{From: arn, To: graph.Internet, Kind: graph.EdgeExposes, Attrs: evidence})
		}

		for _, target := range rec.targets {
			targetID := c.resolveTarget(target, index, account)
			if targetID == "" || targetID == arn {
				continue
			}
			g.AddEdge(graph.Edge{
				From:  arn,
				To:    targetID,
				Kind:  graph.EdgeExposes,
				Attrs: targetEvidence(lb, target),
			})
			if !exposed {
				continue
			}
			// The balancer accepts internet traffic and forwards it here, so
			// the target is reachable from the internet even though nothing
			// about the target itself says so.
			if g.IsInternetExposed(targetID) {
				// Keep the target's own, more direct evidence intact and
				// record the additional path alongside it.
				g.AddEdge(graph.Edge{
					From:  targetID,
					To:    graph.Internet,
					Kind:  graph.EdgeExposes,
					Attrs: map[string]string{"via_load_balancer": arn},
				})
				continue
			}
			inherited := map[string]string{
				"reason":        reasonViaLoadBalancer,
				"load_balancer": arn,
				"scheme":        string(lb.Scheme),
			}
			for k, v := range targetEvidence(lb, target) {
				if k == "reason" {
					continue
				}
				inherited[k] = v
			}
			for _, k := range []string{"listener_port", "protocol", "port_range", "cidr", "security_group"} {
				if v, ok := evidence[k]; ok {
					inherited[k] = v
				}
			}
			g.AddEdge(graph.Edge{From: targetID, To: graph.Internet, Kind: graph.EdgeExposes, Attrs: inherited})
		}
	}
}

// lbExposure decides whether a load balancer accepts internet traffic.
//
// An internal-scheme balancer never does, whatever its security groups say. An
// internet-facing balancer does when it has a listener that the internet can
// reach: for an application load balancer that also requires a security group
// admitting the listener port from the whole internet, and for any balancer the
// subnet ACLs must not deny it.
func (c *Collector) lbExposure(rec lbRec, net *vpcNetwork) (map[string]string, bool) {
	lb := rec.lb
	if lb.Scheme != elbtypes.LoadBalancerSchemeEnumInternetFacing {
		return nil, false
	}
	if rec.listenersKnown && len(rec.listeners) == 0 {
		// Nothing is listening, so nothing is reachable.
		return nil, false
	}
	subnets := lbSubnets(lb)
	vpcID := deref(lb.VpcId)

	groups := make([]ec2types.SecurityGroup, 0, len(lb.SecurityGroups))
	if net.sgsKnown {
		for _, id := range lb.SecurityGroups {
			if group, ok := net.sgs[id]; ok {
				groups = append(groups, group)
			}
		}
	}

	// No readable security group: the balancer's own scheme and listeners are
	// the evidence. Network load balancers legitimately have no groups at all;
	// a balancer that lists groups we could not read is a different case, and
	// the edge says so rather than implying the groups were checked.
	if len(groups) == 0 {
		unreadable := len(lb.SecurityGroups) > 0
		for _, listener := range rec.listeners {
			port := int32(0)
			if listener.Port != nil {
				port = *listener.Port
			}
			proto := listenerProtocol(listener)
			for _, src := range []string{"0.0.0.0/0", "::/0"} {
				if !lbAcceptsFamily(lb, src) {
					continue
				}
				permitted, aclID := net.anySubnetPermits(subnets, vpcID, src, proto, portRange{from: port, to: port})
				if !permitted {
					continue
				}
				attrs := map[string]string{
					"reason":        reasonInternetFacingLB,
					"scheme":        string(lb.Scheme),
					"listener_port": strconv.Itoa(int(port)),
					"protocol":      string(proto),
					"cidr":          src,
				}
				if unreadable {
					attrs["security_groups_unreadable"] = "true"
				}
				if aclID != "" {
					attrs["network_acl"] = aclID
				}
				if dns := deref(lb.DNSName); dns != "" {
					attrs["dns_name"] = dns
				}
				return attrs, true
			}
		}
		if !rec.listenersKnown {
			// The listener call failed; the scheme alone is all we have and it
			// says internet-facing. Say so, and say the evidence is partial.
			attrs := map[string]string{
				"reason":        reasonInternetFacingLB,
				"scheme":        string(lb.Scheme),
				"listener_port": "unknown",
			}
			if unreadable {
				attrs["security_groups_unreadable"] = "true"
			}
			return attrs, true
		}
		return nil, false
	}

	for _, listener := range rec.listeners {
		if listener.Port == nil {
			continue
		}
		port := *listener.Port
		listenerProto := listenerProtocol(listener)
		for _, group := range groups {
			for _, rule := range internetIngress(group) {
				if !rule.ports.contains(port) || !rule.proto.overlaps(listenerProto) {
					continue
				}
				if !lbAcceptsFamily(lb, rule.cidr) {
					continue
				}
				permitted, aclID := net.anySubnetPermits(subnets, vpcID, rule.cidr, rule.proto, portRange{from: port, to: port})
				if !permitted {
					continue
				}
				attrs := map[string]string{
					"reason":         reasonInternetFacingLB,
					"scheme":         string(lb.Scheme),
					"listener_port":  strconv.Itoa(int(port)),
					"protocol":       string(rule.proto),
					"port_range":     rule.ports.String(),
					"cidr":           rule.cidr,
					"security_group": rule.groupID,
				}
				if rule.groupName != "" {
					attrs["security_group_name"] = rule.groupName
				}
				if aclID != "" {
					attrs["network_acl"] = aclID
				}
				if dns := deref(lb.DNSName); dns != "" {
					attrs["dns_name"] = dns
				}
				return attrs, true
			}
		}
	}
	return nil, false
}

// resolveTarget maps a registered target onto a graph node id.
func (c *Collector) resolveTarget(target targetRec, index *instanceIndex, account string) string {
	switch target.group.TargetType {
	case elbtypes.TargetTypeEnumInstance:
		if arn, ok := index.byID[target.id]; ok {
			return arn
		}
		if account == "" || target.id == "" {
			return ""
		}
		return c.instanceARN(account, c.Region, target.id)
	case elbtypes.TargetTypeEnumIp:
		return index.byPrivateIP[target.id]
	case elbtypes.TargetTypeEnumLambda, elbtypes.TargetTypeEnumAlb:
		// Both carry an ARN, which is already the node id.
		if strings.HasPrefix(target.id, "arn:") {
			return target.id
		}
	}
	return ""
}

func targetEvidence(lb elbtypes.LoadBalancer, target targetRec) map[string]string {
	attrs := map[string]string{
		"reason": reasonLBTarget,
		"scheme": string(lb.Scheme),
	}
	if arn := deref(target.group.TargetGroupArn); arn != "" {
		attrs["target_group"] = arn
	}
	if name := deref(target.group.TargetGroupName); name != "" {
		attrs["target_group_name"] = name
	}
	if target.group.TargetType != "" {
		attrs["target_type"] = string(target.group.TargetType)
	}
	if target.port > 0 {
		attrs["target_port"] = strconv.Itoa(int(target.port))
	}
	if target.health != "" {
		attrs["target_health"] = target.health
	}
	return attrs
}

// emitDistributions adds distribution nodes, their internet exposure, and the
// fronting edge to each origin that resolves to a resource we can name.
func (c *Collector) emitDistributions(g *graph.Graph, dists []cftypes.DistributionSummary, lbs []lbRec) {
	if len(dists) == 0 {
		return
	}
	lbByDNS := make(map[string]string, len(lbs))
	for _, rec := range lbs {
		if dns := strings.ToLower(deref(rec.lb.DNSName)); dns != "" {
			lbByDNS[dns] = deref(rec.lb.LoadBalancerArn)
		}
	}

	for _, dist := range dists {
		arn := deref(dist.ARN)
		if arn == "" {
			continue
		}
		enabled := dist.Enabled == nil || *dist.Enabled
		origins := originDomains(dist)
		attrs := map[string]string{
			"enabled":     strconv.FormatBool(enabled),
			"domain_name": deref(dist.DomainName),
		}
		if id := deref(dist.Id); id != "" {
			attrs["distribution_id"] = id
		}
		if status := deref(dist.Status); status != "" {
			attrs["status"] = status
		}
		if len(origins) > 0 {
			attrs["origin_domains"] = strings.Join(origins, ",")
		}
		if aliases := distributionAliases(dist); len(aliases) > 0 {
			attrs["aliases"] = strings.Join(aliases, ",")
		}
		if acl := deref(dist.WebACLId); acl != "" {
			attrs["web_acl"] = acl
		} else {
			attrs["web_acl"] = "none"
		}

		g.AddNode(graph.Node{
			ID:     arn,
			Kind:   graph.NodeResource,
			Type:   typeDistribution,
			Name:   deref(dist.Id),
			Region: "global",
			Attrs:  attrs,
		})

		if enabled {
			edgeAttrs := map[string]string{
				"reason":      reasonDistribution,
				"domain_name": deref(dist.DomainName),
			}
			if v, ok := attrs["aliases"]; ok {
				edgeAttrs["aliases"] = v
			}
			g.AddEdge(graph.Edge{From: arn, To: graph.Internet, Kind: graph.EdgeExposes, Attrs: edgeAttrs})
		}

		for _, domain := range origins {
			originID := resolveOrigin(domain, lbByDNS)
			if originID == "" || originID == arn {
				continue
			}
			g.AddEdge(graph.Edge{
				From: arn,
				To:   originID,
				Kind: graph.EdgeExposes,
				Attrs: map[string]string{
					"reason":        reasonDistributionOrigin,
					"origin_domain": domain,
				},
			})
		}
	}
}

// resolveOrigin maps an origin domain onto a node id: a load balancer we
// collected, or an S3 bucket ARN. Anything else stays a domain string on the
// distribution node — inventing a node id for an unknown host would create a
// resource that does not exist.
func resolveOrigin(domain string, lbByDNS map[string]string) string {
	lower := strings.ToLower(strings.TrimSuffix(domain, "."))
	if arn, ok := lbByDNS[lower]; ok {
		return arn
	}
	if bucket := s3BucketFromDomain(lower); bucket != "" {
		return "arn:aws:s3:::" + bucket
	}
	return ""
}

// s3BucketFromDomain extracts the bucket from an S3 website or REST endpoint
// hostname, covering the regional (bucket.s3.eu-west-1.amazonaws.com) and
// legacy (bucket.s3.amazonaws.com) spellings.
func s3BucketFromDomain(domain string) string {
	if !strings.HasSuffix(domain, ".amazonaws.com") {
		return ""
	}
	trimmed := strings.TrimSuffix(domain, ".amazonaws.com")
	idx := strings.Index(trimmed, ".s3")
	if idx <= 0 {
		return ""
	}
	rest := trimmed[idx+1:]
	// rest is s3, s3-website-<region>, s3.<region> or s3-<region>.
	if rest != "s3" && !strings.HasPrefix(rest, "s3.") && !strings.HasPrefix(rest, "s3-") {
		return ""
	}
	return trimmed[:idx]
}

// emitAPIs adds API Gateway v2 nodes. A regional API's execute-api endpoint is
// public by construction, so the only thing that removes exposure is the
// account explicitly disabling that endpoint.
func (c *Collector) emitAPIs(g *graph.Graph, apis []apiRec) {
	for _, rec := range apis {
		api := rec.api
		id := deref(api.ApiId)
		if id == "" {
			continue
		}
		arn := c.apiARN(id)
		attrs := map[string]string{
			"api_id":        id,
			"protocol":      strings.ToLower(string(api.ProtocolType)),
			"authorization": rec.authorization,
		}
		if endpoint := deref(api.ApiEndpoint); endpoint != "" {
			attrs["endpoint"] = endpoint
		}
		disabled := api.DisableExecuteApiEndpoint != nil && *api.DisableExecuteApiEndpoint
		if disabled {
			attrs["execute_api_endpoint"] = "disabled"
		} else {
			attrs["execute_api_endpoint"] = "enabled"
		}
		if rec.routesKnown {
			attrs["routes"] = strconv.Itoa(rec.routes)
			attrs["unauthenticated_routes"] = strconv.Itoa(rec.unauthenticated)
		}

		g.AddNode(graph.Node{
			ID:     arn,
			Kind:   graph.NodeResource,
			Type:   typeAPI,
			Name:   deref(api.Name),
			Region: c.Region,
			Attrs:  attrs,
		})

		if disabled {
			continue
		}
		edgeAttrs := map[string]string{
			"reason":        reasonPublicAPIEndpoint,
			"protocol":      strings.ToLower(string(api.ProtocolType)),
			"authorization": rec.authorization,
		}
		if endpoint := deref(api.ApiEndpoint); endpoint != "" {
			edgeAttrs["endpoint"] = endpoint
		}
		g.AddEdge(graph.Edge{From: arn, To: graph.Internet, Kind: graph.EdgeExposes, Attrs: edgeAttrs})
	}
}

// resolveAccount finds the account id instance ARNs need: the configured value,
// then a reservation owner, then a security group owner, then a load balancer
// ARN.
func (c *Collector) resolveAccount(instances []instanceRec, net *vpcNetwork, lbs []lbRec) string {
	if c.Account != "" {
		return c.Account
	}
	for _, rec := range instances {
		if rec.ownerID != "" {
			return rec.ownerID
		}
	}
	for _, group := range net.sgs {
		if owner := deref(group.OwnerId); owner != "" {
			return owner
		}
	}
	for _, rec := range lbs {
		if account := accountFromARN(deref(rec.lb.LoadBalancerArn)); account != "" {
			return account
		}
	}
	return ""
}

func (c *Collector) partition() string {
	if c.Partition != "" {
		return c.Partition
	}
	switch {
	case strings.HasPrefix(c.Region, "us-gov-"):
		return "aws-us-gov"
	case strings.HasPrefix(c.Region, "cn-"):
		return "aws-cn"
	default:
		return "aws"
	}
}

func (c *Collector) instanceARN(account, region, id string) string {
	if region == "" {
		region = c.Region
	}
	return "arn:" + c.partition() + ":ec2:" + region + ":" + account + ":instance/" + id
}

// apiARN builds the management ARN of an API Gateway v2 API, which GetApis does
// not return.
func (c *Collector) apiARN(id string) string {
	return "arn:" + c.partition() + ":apigateway:" + c.Region + "::/apis/" + id
}

// regionOf prefers the configured region and falls back to trimming the
// availability zone suffix.
func (c *Collector) regionOf(inst ec2types.Instance) string {
	if c.Region != "" {
		return c.Region
	}
	if inst.Placement == nil {
		return ""
	}
	az := deref(inst.Placement.AvailabilityZone)
	if len(az) < 2 {
		return ""
	}
	return az[:len(az)-1]
}

func (c *Collector) regionFromARN(arn string) string {
	parts := strings.SplitN(arn, ":", 5)
	if len(parts) >= 4 && parts[3] != "" {
		return parts[3]
	}
	return c.Region
}

func accountFromARN(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) >= 5 {
		return parts[4]
	}
	return ""
}

// instanceProfileName takes the name out of an instance profile ARN, which may
// carry a path: arn:aws:iam::1:instance-profile/team/app.
func instanceProfileName(arn string) string {
	idx := strings.Index(arn, ":instance-profile/")
	if idx < 0 {
		return ""
	}
	path := arn[idx+len(":instance-profile/"):]
	if slash := strings.LastIndex(path, "/"); slash >= 0 {
		path = path[slash+1:]
	}
	return path
}

func instanceName(inst ec2types.Instance, fallback string) string {
	for _, tag := range inst.Tags {
		if strings.EqualFold(deref(tag.Key), "Name") {
			if v := deref(tag.Value); v != "" {
				return v
			}
		}
	}
	return fallback
}

func instanceState(inst ec2types.Instance) string {
	if inst.State == nil {
		return ""
	}
	return string(inst.State.Name)
}

// instanceLive reports whether the instance can serve traffic at all. A missing
// state is treated as live: absent data never removes exposure.
func instanceLive(inst ec2types.Instance) bool {
	switch instanceState(inst) {
	case "", string(ec2types.InstanceStateNameRunning), string(ec2types.InstanceStateNamePending):
		return true
	default:
		return false
	}
}

// instancePublicIPv4 returns the first public IPv4 address the instance holds,
// on the instance itself or on any of its network interfaces.
func instancePublicIPv4(inst ec2types.Instance) string {
	if ip := deref(inst.PublicIpAddress); ip != "" {
		return ip
	}
	for _, eni := range inst.NetworkInterfaces {
		if eni.Association == nil {
			continue
		}
		if ip := deref(eni.Association.PublicIp); ip != "" {
			return ip
		}
	}
	return ""
}

func instanceHasIPv6(inst ec2types.Instance) bool {
	if deref(inst.Ipv6Address) != "" {
		return true
	}
	for _, eni := range inst.NetworkInterfaces {
		if len(eni.Ipv6Addresses) > 0 {
			return true
		}
	}
	return false
}

func instancePrivateIPs(inst ec2types.Instance) []string {
	var ips []string
	if ip := deref(inst.PrivateIpAddress); ip != "" {
		ips = append(ips, ip)
	}
	for _, eni := range inst.NetworkInterfaces {
		if ip := deref(eni.PrivateIpAddress); ip != "" && !contains(ips, ip) {
			ips = append(ips, ip)
		}
		for _, addr := range eni.PrivateIpAddresses {
			if ip := deref(addr.PrivateIpAddress); ip != "" && !contains(ips, ip) {
				ips = append(ips, ip)
			}
		}
	}
	return ips
}

// instanceSecurityGroups returns the group ids attached to the instance and its
// interfaces, deduplicated, in API order.
func instanceSecurityGroups(inst ec2types.Instance) []string {
	var ids []string
	for _, g := range inst.SecurityGroups {
		if id := deref(g.GroupId); id != "" && !contains(ids, id) {
			ids = append(ids, id)
		}
	}
	for _, eni := range inst.NetworkInterfaces {
		for _, g := range eni.Groups {
			if id := deref(g.GroupId); id != "" && !contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

func lbSubnets(lb elbtypes.LoadBalancer) []string {
	var ids []string
	for _, az := range lb.AvailabilityZones {
		if id := deref(az.SubnetId); id != "" && !contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// lbAcceptsFamily reports whether the balancer can answer on the address family
// of a CIDR. A dualstack balancer answers on both; an ipv4 balancer has no IPv6
// address, so an ::/0 rule on its security group opens nothing.
func lbAcceptsFamily(lb elbtypes.LoadBalancer, cidr string) bool {
	is4, ok := cidrIs4(cidr)
	if !ok {
		return false
	}
	if is4 {
		return lb.IpAddressType != "ipv6"
	}
	return strings.Contains(string(lb.IpAddressType), "dualstack") || lb.IpAddressType == "ipv6"
}

// listenerProtocol maps a listener protocol onto the IP protocol its security
// group rule must cover.
func listenerProtocol(listener elbtypes.Listener) protocol {
	switch listener.Protocol {
	case elbtypes.ProtocolEnumUdp:
		return protoUDP
	case elbtypes.ProtocolEnumTcpUdp:
		return protoAll
	default:
		return protoTCP
	}
}

func listenerPorts(rec lbRec) []int32 {
	var ports []int32
	for _, listener := range rec.listeners {
		if listener.Port != nil {
			ports = append(ports, *listener.Port)
		}
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	return ports
}

func formatPorts(ports []int32) string {
	if len(ports) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(int(p)))
	}
	return strings.Join(parts, ",")
}

func originDomains(dist cftypes.DistributionSummary) []string {
	if dist.Origins == nil {
		return nil
	}
	var domains []string
	for _, origin := range dist.Origins.Items {
		if domain := deref(origin.DomainName); domain != "" && !contains(domains, domain) {
			domains = append(domains, domain)
		}
	}
	return domains
}

func distributionAliases(dist cftypes.DistributionSummary) []string {
	if dist.Aliases == nil {
		return nil
	}
	var out []string
	for _, alias := range dist.Aliases.Items {
		if alias != "" {
			out = append(out, alias)
		}
	}
	return out
}

// summarizeAuthorization folds per-route authorizers into the single value the
// rule files match on. Any route without an authorizer makes the whole API
// unauthenticated, because that route is the one an attacker will call.
func summarizeAuthorization(routes []apitypes.Route) string {
	if len(routes) == 0 {
		return "none"
	}
	kinds := make([]string, 0, 4)
	for _, route := range routes {
		kind := strings.ToLower(string(route.AuthorizationType))
		if kind == "" || kind == "none" {
			return "none"
		}
		if !contains(kinds, kind) {
			kinds = append(kinds, kind)
		}
	}
	if len(kinds) == 1 {
		return kinds[0]
	}
	sort.Strings(kinds)
	return strings.Join(kinds, "+")
}

func countUnauthenticated(routes []apitypes.Route) int {
	n := 0
	for _, route := range routes {
		kind := strings.ToLower(string(route.AuthorizationType))
		if kind == "" || kind == "none" {
			n++
		}
	}
	return n
}

func contains(list []string, want string) bool {
	for _, got := range list {
		if got == want {
			return true
		}
	}
	return false
}
