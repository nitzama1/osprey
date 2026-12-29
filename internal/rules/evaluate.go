package rules

import (
	"fmt"
	"iter"
	"slices"
	"strings"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/policy"
)

// Evaluate joins the findings against the identity graph and returns every
// combination that fires, ordered by severity descending, then rule ID, then
// first resource. The ordering is a total order over (rule, anchor) pairs, so
// repeated calls on the same inputs are byte-identical: reports diff cleanly
// and the LLM pre-filter ranks stably.
func (e *Engine) Evaluate(findings []model.Finding, g *graph.Graph) []Match {
	if g == nil || len(e.rules) == 0 {
		return nil
	}
	idx := indexFindings(findings)
	anchors := sortedNodeIDs(g)

	var out []Match
	for i := range e.rules {
		rule := &e.rules[i]
		for _, id := range anchors {
			node, ok := g.Node(id)
			if !ok {
				continue
			}
			if !rule.Match.Anchor.matches(node) {
				continue
			}
			ctx := evalCtx{g: g, idx: idx, anchor: node}
			if !ctx.eval(&rule.Match) {
				continue
			}
			out = append(out, ctx.result(rule))
		}
	}
	slices.SortFunc(out, compareMatches)
	return out
}

func compareMatches(a, b Match) int {
	if a.Severity != b.Severity {
		// Descending: the most urgent combination is read first.
		if a.Severity > b.Severity {
			return -1
		}
		return 1
	}
	if c := strings.Compare(a.RuleID, b.RuleID); c != 0 {
		return c
	}
	return strings.Compare(firstResource(a), firstResource(b))
}

func firstResource(m Match) string {
	if len(m.Resources) == 0 {
		return ""
	}
	return m.Resources[0]
}

// sortedNodeIDs makes anchor iteration independent of the graph's map order.
// The final sort already fixes the output order, since (rule, anchor) is unique
// and the anchor is a match's first resource; sorting here additionally fixes
// the order work is done in, so nothing downstream can inherit map order.
func sortedNodeIDs(g *graph.Graph) []string {
	ids := make([]string, 0, g.NodeCount())
	for n := range g.Nodes() {
		ids = append(ids, n.ID)
	}
	slices.Sort(ids)
	return ids
}

// findingIndex answers "what was reported about this ARN?" without rescanning
// the finding slice per anchor. Node IDs are literal ARNs in the common case,
// so an exact keyed lookup covers it; only patterns fall back to a full scan.
type findingIndex struct {
	byARN map[string][]*model.Finding
	all   []model.Finding
}

func indexFindings(findings []model.Finding) *findingIndex {
	idx := &findingIndex{byARN: make(map[string][]*model.Finding, len(findings)), all: findings}
	for i := range findings {
		key := strings.ToLower(findings[i].ResourceARN)
		idx.byARN[key] = append(idx.byARN[key], &findings[i])
	}
	return idx
}

// each visits the findings reported against target, which may be a glob. The
// callback returns false to stop.
func (idx *findingIndex) each(target string, fn func(*model.Finding) bool) {
	if target == "" {
		return
	}
	if strings.ContainsAny(target, "*?") {
		for i := range idx.all {
			if policy.Match(target, idx.all[i].ResourceARN) && !fn(&idx.all[i]) {
				return
			}
		}
		return
	}
	for _, f := range idx.byARN[strings.ToLower(target)] {
		if !fn(f) {
			return
		}
	}
}

// eachUnder visits findings reported against target AND against sub-resources
// of it ("<target>/<part>"). Container images are the motivating case: Trivy
// reports a CVE against "<image>/<package>" so that two CVEs in two packages
// stay distinct findings, but a rule joining through an image attribute is
// asking about the image as a whole. Exact-matching there would silently never
// fire against real scanner output.
func (idx *findingIndex) eachUnder(target string, fn func(*model.Finding) bool) {
	if target == "" {
		return
	}
	if strings.ContainsAny(target, "*?") {
		idx.each(target, fn)
		return
	}
	for _, f := range idx.byARN[strings.ToLower(target)] {
		if !fn(f) {
			return
		}
	}
	prefix := strings.ToLower(target) + "/"
	for i := range idx.all {
		if strings.HasPrefix(strings.ToLower(idx.all[i].ResourceARN), prefix) && !fn(&idx.all[i]) {
			return
		}
	}
}

// evalCtx carries the per-candidate state: the anchor under test plus the
// evidence and resource list accumulated by the conditions that have passed.
type evalCtx struct {
	g      *graph.Graph
	idx    *findingIndex
	anchor *graph.Node

	evidence  []string
	resources []string
}

func (c *evalCtx) note(format string, args ...any) {
	c.evidence = append(c.evidence, fmt.Sprintf(format, args...))
}

// addResource records a resource a condition matched, for the Resources list an
// operator acts on.
//
// The sentinels are excluded: graph.Internet is a place, not a resource, and
// "*" is how a resource policy spells "anyone" — respolicy names the anonymous
// principal that way, so a public-bucket match listed its resources as
// [<bucket arn>, *] and handed the reader, the report and the LLM prompt an
// identifier nothing can be done to.
func (c *evalCtx) addResource(id string) {
	if id == "" || id == graph.Internet || id == "*" || slices.Contains(c.resources, id) {
		return
	}
	c.resources = append(c.resources, id)
}

func (c *evalCtx) result(rule *Rule) Match {
	resources := make([]string, 0, len(c.resources)+1)
	resources = append(resources, c.anchor.ID)
	for _, id := range c.resources {
		if id != c.anchor.ID {
			resources = append(resources, id)
		}
	}
	// The anchor leads; the supporting cast is sorted so the list is stable
	// regardless of which condition happened to mention a resource first.
	slices.Sort(resources[1:])
	return Match{
		RuleID:      rule.ID,
		Title:       rule.Title,
		Severity:    rule.Severity.Severity(),
		Description: rule.Description,
		Remediation: rule.Remediation,
		Resources:   resources,
		Evidence:    c.evidence,
	}
}

// eval runs the conditions cheapest-first so an expensive finding join is only
// reached by candidates that already satisfy the structural requirements.
func (c *evalCtx) eval(m *MatchSpec) bool {
	if m.InternetExposed != nil && !c.evalExposure(*m.InternetExposed) {
		return false
	}
	for i := range m.Edges {
		if !c.evalEdge(&m.Edges[i]) {
			return false
		}
	}
	for i := range m.Grants {
		if !c.evalGrant(&m.Grants[i]) {
			return false
		}
	}
	if m.AssumeChain != nil && !c.evalChain(m.AssumeChain) {
		return false
	}
	for i := range m.Findings {
		if !c.evalFinding(&m.Findings[i]) {
			return false
		}
	}
	return true
}

func (a *AnchorSpec) matches(n *graph.Node) bool {
	if len(a.Kinds) > 0 && !slices.Contains(a.Kinds, n.Kind) {
		return false
	}
	if len(a.Types) > 0 && !policy.MatchAny(a.Types, n.Type) {
		return false
	}
	if len(a.ARNs) > 0 && !policy.MatchAny(a.ARNs, n.ID) {
		return false
	}
	return matchAttrs(a.Attrs, n.Attrs)
}

// matchAttrs requires every wanted key to be present and to match its glob.
// An absent attr never matches: collectors state posture booleans explicitly
// so a missing collector cannot silently satisfy a rule.
func matchAttrs(want, have map[string]string) bool {
	for key, pattern := range want {
		value, ok := have[key]
		if !ok || !policy.Match(pattern, value) {
			return false
		}
	}
	return true
}

func (c *evalCtx) evalExposure(want bool) bool {
	exposed := c.g.IsInternetExposed(c.anchor.ID)
	if exposed != want {
		return false
	}
	if exposed {
		c.note("exposure: %s has an %s edge to %q", c.anchor.ID, graph.EdgeExposes, graph.Internet)
	} else {
		c.note("exposure: %s is not reachable from the internet", c.anchor.ID)
	}
	return true
}

func (c *evalCtx) evalEdge(spec *EdgeSpec) bool {
	var seq iter.Seq[graph.Edge]
	if spec.Direction == DirectionIn {
		seq = c.g.InKind(c.anchor.ID, spec.Kind)
	} else {
		seq = c.g.OutKind(c.anchor.ID, spec.Kind)
	}
	for e := range seq {
		peer := e.To
		if spec.Direction == DirectionIn {
			peer = e.From
		}
		if len(spec.Peer) > 0 && !policy.MatchAny(spec.Peer, peer) {
			continue
		}
		if len(spec.Actions) > 0 && !policy.MatchAll(e.Actions, spec.Actions) {
			continue
		}
		if !matchAttrs(spec.Attrs, e.Attrs) {
			continue
		}
		if len(e.Actions) > 0 {
			c.note("relationship: %s --%s[%s]--> %s", e.From, e.Kind, strings.Join(e.Actions, " "), e.To)
		} else {
			c.note("relationship: %s --%s--> %s", e.From, e.Kind, e.To)
		}
		c.addResource(peer)
		return true
	}
	return false
}

func (c *evalCtx) evalGrant(spec *GrantSpec) bool {
	hops := c.assumeClosure(spec.MaxAssumeDepth)
	for i := range hops {
		if hops[i].depth < spec.MinAssumeDepth {
			continue
		}
		holder := hops[i].id
		for e := range c.g.OutKind(holder, graph.EdgeGrants) {
			if len(spec.Actions) > 0 && !policy.MatchAll(e.Actions, spec.Actions) {
				continue
			}
			if spec.WildcardResource && !isWildcardGrant(e) {
				continue
			}
			if len(spec.Targets) > 0 && !policy.MatchAny(spec.Targets, e.To) {
				continue
			}
			scope := e.To
			if spec.WildcardResource {
				scope = e.To + " (unrestricted resource)"
			}
			c.note("grant: %s may %s on %s", holder, strings.Join(e.Actions, ", "), scope)
			if hops[i].depth > 0 {
				path := c.assumePath(hops, i)
				c.note("identity path: %s (%d can-assume hop(s))", strings.Join(path, " -> "), hops[i].depth)
				for _, id := range path[1:] {
					c.addResource(id)
				}
			}
			if !policy.IsWildcard(e.To) {
				c.addResource(e.To)
			}
			return true
		}
	}
	return false
}

// isWildcardGrant reports whether a grants edge is unrestricted in its resource
// scope. Collectors put the statement's resource pattern in Edge.To, and use
// the "resource" attr when the edge target is a concrete node but the statement
// itself named "*".
func isWildcardGrant(e graph.Edge) bool {
	return policy.IsWildcard(e.To) || policy.IsWildcard(e.Attrs["resource"])
}

func (c *evalCtx) evalChain(spec *ChainSpec) bool {
	hops := c.assumeClosure(spec.MaxDepth)
	for i := range hops {
		if hops[i].depth < spec.MinDepth {
			continue
		}
		node, ok := c.g.Node(hops[i].id)
		if !ok {
			continue
		}
		if !spec.Target.matches(node) {
			continue
		}
		path := c.assumePath(hops, i)
		c.note("assume-role chain: %s (%d hop(s))", strings.Join(path, " -> "), hops[i].depth)
		for _, id := range path[1:] {
			c.addResource(id)
		}
		return true
	}
	return false
}

func (c *evalCtx) evalFinding(spec *FindingSpec) bool {
	var (
		anchorTarget [1]string
		targets      []string
		via          string
	)
	switch spec.Scope {
	case ScopeRelated:
		value := c.anchor.Attrs[spec.Attr]
		if value == "" {
			return false
		}
		anchorTarget[0] = value
		targets = anchorTarget[:]
		via = fmt.Sprintf(" (joined to %s through its %q attribute)", c.anchor.ID, spec.Attr)
	case ScopeReachable:
		targets = c.reachable(spec.Edges, spec.MaxDepth)
	default:
		anchorTarget[0] = c.anchor.ID
		targets = anchorTarget[:]
	}

	// A related join addresses a container (an image); every other scope
	// addresses an identity, where exact ARN matching is what is meant.
	visit := c.idx.each
	if spec.Scope == ScopeRelated {
		visit = c.idx.eachUnder
	}

	found := 0
	for _, target := range targets {
		if found >= spec.Count {
			break
		}
		note := via
		if spec.Scope == ScopeReachable && target != c.anchor.ID {
			note = fmt.Sprintf(" (reachable from %s)", c.anchor.ID)
		}
		visit(target, func(f *model.Finding) bool {
			if !spec.matchFinding(f) {
				return true
			}
			found++
			c.note("finding: %s/%s %s on %s%s", f.Source, f.RuleID, f.Severity, f.ResourceARN, note)
			c.addResource(f.ResourceARN)
			if target != c.anchor.ID {
				c.addResource(target)
			}
			return found < spec.Count
		})
	}
	return found >= spec.Count
}

func (s *FindingSpec) matchFinding(f *model.Finding) bool {
	if s.RuleID != "" && !policy.Match(s.RuleID, f.RuleID) {
		return false
	}
	if s.Source != "" && !strings.EqualFold(string(s.Source), string(f.Source)) {
		return false
	}
	if min := s.MinSeverity.Severity(); min != model.SeverityUnknown && f.Severity < min {
		return false
	}
	return true
}

// reachable returns the anchor plus the nodes reachable from it within maxDepth
// hops over the given edge kinds (all kinds when none are named). Breadth-first
// so each node is recorded at its shortest depth, and the Internet sentinel is
// never traversed: it is a marker, not a resource.
func (c *evalCtx) reachable(kinds []graph.EdgeKind, maxDepth int) []string {
	ids := []string{c.anchor.ID}
	seen := map[string]struct{}{c.anchor.ID: {}}
	for depth, start := 0, 0; depth < maxDepth; depth++ {
		end := len(ids)
		if start == end {
			break
		}
		for _, id := range ids[start:end] {
			for e := range c.g.Out(id) {
				if len(kinds) > 0 && !slices.Contains(kinds, e.Kind) {
					continue
				}
				if e.To == graph.Internet {
					continue
				}
				if _, dup := seen[e.To]; dup {
					continue
				}
				seen[e.To] = struct{}{}
				ids = append(ids, e.To)
			}
		}
		start = end
	}
	return ids
}

// assumeHop is one node in the can-assume closure, with a back-pointer so the
// chain that reached it can be reconstructed only when a rule actually fires.
type assumeHop struct {
	id     string
	parent int
	depth  int
}

// assumeClosure returns the anchor (depth 0) followed by every role reachable
// within maxDepth can-assume hops, breadth-first. Visiting each node once keeps
// the walk linear in the graph rather than exponential in the path count, and
// breadth-first order guarantees the recorded path is a shortest one.
func (c *evalCtx) assumeClosure(maxDepth int) []assumeHop {
	hops := []assumeHop{{id: c.anchor.ID, parent: -1}}
	if maxDepth == 0 {
		return hops
	}
	seen := map[string]struct{}{c.anchor.ID: {}}
	// The queue is the result slice itself and grows as it is walked, so the
	// bound must be re-read each iteration; a range loop would snapshot it.
	for i := 0; i < len(hops); i++ {
		if hops[i].depth >= maxDepth {
			continue
		}
		for e := range c.g.OutKind(hops[i].id, graph.EdgeCanAssume) {
			if _, dup := seen[e.To]; dup {
				continue
			}
			seen[e.To] = struct{}{}
			hops = append(hops, assumeHop{id: e.To, parent: i, depth: hops[i].depth + 1})
		}
	}
	return hops
}

func (c *evalCtx) assumePath(hops []assumeHop, i int) []string {
	path := make([]string, hops[i].depth+1)
	for at := i; at >= 0; at = hops[at].parent {
		path[hops[at].depth] = hops[at].id
	}
	return path
}
