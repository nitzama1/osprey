package exposure

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"

	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// protocol is a normalized IP protocol selector. Security groups and network
// ACLs spell the same protocol three ways ("-1", "tcp", "6"), so every
// comparison happens after normalization.
type protocol string

const (
	protoAll    protocol = "all"
	protoTCP    protocol = "tcp"
	protoUDP    protocol = "udp"
	protoICMP   protocol = "icmp"
	protoICMPv6 protocol = "icmpv6"
)

// normalizeProtocol folds the numeric and named spellings of the protocols that
// matter. "-1" means every protocol, which also means every port.
func normalizeProtocol(raw string) protocol {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "-1", "all":
		return protoAll
	case "tcp", "6":
		return protoTCP
	case "udp", "17":
		return protoUDP
	case "icmp", "1":
		return protoICMP
	case "icmpv6", "58":
		return protoICMPv6
	default:
		return protocol(strings.ToLower(raw))
	}
}

// carriesPorts reports whether the protocol exposes a listening service on a
// port. ICMP openness is reachability, not attack surface: a pingable host with
// no open service port is not an entry point, so ICMP-only rules never produce
// an exposes edge.
func (p protocol) carriesPorts() bool {
	return p == protoAll || p == protoTCP || p == protoUDP
}

// overlaps reports whether two protocol selectors can describe the same packet.
func (p protocol) overlaps(other protocol) bool {
	return p == protoAll || other == protoAll || p == other
}

// portRange is an inclusive port interval. The zero value is not meaningful;
// use allPorts or permissionPorts.
type portRange struct {
	from, to int32
}

var allPorts = portRange{from: 0, to: 65535}

func (p portRange) empty() bool { return p.from > p.to }

func (p portRange) String() string {
	if p == allPorts {
		return "0-65535"
	}
	if p.from == p.to {
		return strconv.Itoa(int(p.from))
	}
	return strconv.Itoa(int(p.from)) + "-" + strconv.Itoa(int(p.to))
}

func (p portRange) contains(port int32) bool { return port >= p.from && port <= p.to }

// intersect returns the overlap of two ranges and whether it is non-empty.
func (p portRange) intersect(other portRange) (portRange, bool) {
	out := portRange{from: max32(p.from, other.from), to: min32(p.to, other.to)}
	return out, !out.empty()
}

func max32(a, b int32) int32 {
	if a > b {
		return a
	}
	return b
}

func min32(a, b int32) int32 {
	if a < b {
		return a
	}
	return b
}

// subtractRange removes cut from every interval in set. Used by the network ACL
// walk to track which ports are still undecided after a deny rule.
func subtractRange(set []portRange, cut portRange) []portRange {
	out := set[:0:0]
	for _, r := range set {
		overlap, ok := r.intersect(cut)
		if !ok {
			out = append(out, r)
			continue
		}
		if r.from < overlap.from {
			out = append(out, portRange{from: r.from, to: overlap.from - 1})
		}
		if r.to > overlap.to {
			out = append(out, portRange{from: overlap.to + 1, to: r.to})
		}
	}
	return out
}

func intersectsAny(set []portRange, want portRange) bool {
	for _, r := range set {
		if _, ok := r.intersect(want); ok {
			return true
		}
	}
	return false
}

// isInternetCIDR reports whether a CIDR literal covers the entire internet, in
// other words a zero-length prefix: 0.0.0.0/0 or ::/0. Anything narrower is
// not treated as internet-open, including a large corporate allocation — a
// scan that flags a /8 as "public" trains people to ignore the report.
func isInternetCIDR(cidr string) bool {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return false
	}
	return prefix.Bits() == 0
}

// cidrIs4 reports the address family of a CIDR literal.
func cidrIs4(cidr string) (is4, ok bool) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return false, false
	}
	return prefix.Addr().Is4(), true
}

// cidrContains reports whether outer covers every address in inner.
func cidrContains(outer, inner string) bool {
	o, err := netip.ParsePrefix(strings.TrimSpace(outer))
	if err != nil {
		return false
	}
	i, err := netip.ParsePrefix(strings.TrimSpace(inner))
	if err != nil {
		return false
	}
	if o.Addr().Is4() != i.Addr().Is4() {
		return false
	}
	return o.Bits() <= i.Bits() && o.Contains(i.Masked().Addr())
}

// cidrOverlaps reports whether two prefixes share any address.
func cidrOverlaps(a, b string) bool {
	return cidrContains(a, b) || cidrContains(b, a)
}

// openRule is one internet-facing ingress permission. It is the evidence that
// ends up on the exposes edge, so every field is something a reader can go
// verify in the console.
type openRule struct {
	groupID   string
	groupName string
	proto     protocol
	ports     portRange
	cidr      string
}

// internetIngress returns every ingress permission on the group that admits
// the whole internet on a port-carrying protocol, in API order so the evidence
// a report shows is stable across runs.
func internetIngress(group ec2types.SecurityGroup) []openRule {
	var rules []openRule
	id := deref(group.GroupId)
	name := deref(group.GroupName)
	for _, perm := range group.IpPermissions {
		proto := normalizeProtocol(deref(perm.IpProtocol))
		if !proto.carriesPorts() {
			continue
		}
		ports := permissionPorts(perm, proto)
		for _, r := range perm.IpRanges {
			cidr := strings.TrimSpace(deref(r.CidrIp))
			if isInternetCIDR(cidr) {
				rules = append(rules, openRule{groupID: id, groupName: name, proto: proto, ports: ports, cidr: cidr})
			}
		}
		for _, r := range perm.Ipv6Ranges {
			cidr := strings.TrimSpace(deref(r.CidrIpv6))
			if isInternetCIDR(cidr) {
				rules = append(rules, openRule{groupID: id, groupName: name, proto: proto, ports: ports, cidr: cidr})
			}
		}
	}
	return rules
}

// permissionPorts resolves the port interval a permission opens. An "all
// protocols" rule opens every port regardless of the port fields, and a
// missing or negative bound also means every port.
func permissionPorts(perm ec2types.IpPermission, proto protocol) portRange {
	if proto == protoAll || perm.FromPort == nil || perm.ToPort == nil {
		return allPorts
	}
	from, to := *perm.FromPort, *perm.ToPort
	if from < 0 || to < 0 {
		return allPorts
	}
	if from > to {
		from, to = to, from
	}
	return portRange{from: from, to: to}
}

// naclPermits reports whether the network ACL permits inbound traffic from src
// to at least one port in ports for proto.
//
// This check may only ever remove exposure, never add it, so it is called only
// after a security group has already been found to admit the internet, and its
// contract on incomplete data is to return true (permitted). Entries are
// evaluated in rule-number order because ACLs are first-match-wins.
//
// Source CIDRs are handled conservatively. An entry whose CIDR covers the whole
// source range decides those ports for every source address. An entry that only
// partially overlaps the source range can allow (some source is permitted) but
// never deny, because denying a subset of sources says nothing about the rest.
// Falling off the end of the list is the implicit deny AWS applies, and that
// does remove exposure.
func naclPermits(acl ec2types.NetworkAcl, src string, proto protocol, ports portRange) bool {
	srcIs4, ok := cidrIs4(src)
	if !ok {
		return true
	}

	entries := make([]ec2types.NetworkAclEntry, 0, len(acl.Entries))
	for _, e := range acl.Entries {
		if e.Egress != nil && *e.Egress {
			continue
		}
		entries = append(entries, e)
	}
	sort.SliceStable(entries, func(i, j int) bool {
		return ruleNumber(entries[i]) < ruleNumber(entries[j])
	})

	undecided := []portRange{ports}
	for _, e := range entries {
		cidr := entryCIDR(e, srcIs4)
		if cidr == "" || !cidrOverlaps(cidr, src) {
			continue
		}
		if !normalizeProtocol(deref(e.Protocol)).overlaps(proto) {
			continue
		}
		entryPorts := entryPortRange(e)
		if !intersectsAny(undecided, entryPorts) {
			continue
		}
		allow := e.RuleAction == ec2types.RuleActionAllow
		if allow {
			return true
		}
		if !cidrContains(cidr, src) {
			continue
		}
		undecided = subtractRange(undecided, entryPorts)
		if len(undecided) == 0 {
			return false
		}
	}
	return false
}

// ruleNumber orders ACL entries. AWS uses 32767 for the catch-all entry; a
// missing number sorts last so a malformed entry cannot preempt a real one.
func ruleNumber(e ec2types.NetworkAclEntry) int32 {
	if e.RuleNumber == nil {
		return 1 << 30
	}
	return *e.RuleNumber
}

func entryCIDR(e ec2types.NetworkAclEntry, want4 bool) string {
	if want4 {
		return strings.TrimSpace(deref(e.CidrBlock))
	}
	return strings.TrimSpace(deref(e.Ipv6CidrBlock))
}

// entryPortRange resolves an ACL entry's port interval. No port range means
// every port, which is how the default "protocol -1" entries are expressed.
func entryPortRange(e ec2types.NetworkAclEntry) portRange {
	if e.PortRange == nil || e.PortRange.From == nil || e.PortRange.To == nil {
		return allPorts
	}
	from, to := *e.PortRange.From, *e.PortRange.To
	if from < 0 || to < 0 {
		return allPorts
	}
	if from > to {
		from, to = to, from
	}
	return portRange{from: from, to: to}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
