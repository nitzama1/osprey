// Package rules implements osprey's deterministic toxic-combination engine.
//
// A toxic combination is a set of individually-tolerable facts that together
// form an exploitable path: an internet-reachable resource, an identity with
// too much reach, and a vulnerability or misconfiguration that lets an attacker
// use one to get at the other. Single-purpose scanners report the facts; this
// engine joins them.
//
// The engine is deliberately deterministic and runs before any LLM involvement
// (docs/03-ai-llm-strategy.md §2): it is both the product's baseline answer and
// the pre-filter that decides which resources are worth an LLM token budget.
// Nothing here calls the network, reads a clock, or depends on map iteration
// order — the same findings and graph always produce byte-identical output.
//
// # Rule files
//
// Rules are YAML. A file holds a top-level "rules" list, and a file may contain
// several YAML documents separated by "---". Unknown fields are rejected at
// load time, so a typo in a rule is a load error, never a silently dead rule.
//
//	rules:
//	  - id: string          # stable, unique across all loaded files
//	    title: string       # one line, shown in reports
//	    severity: critical|high|medium|low|info
//	    description: string # why this combination is exploitable
//	    remediation: string # what the operator should change
//	    match:              # all conditions below must hold (AND)
//	      anchor:                 # which node the combination hangs off
//	        kinds: [principal|policy|resource]
//	        types: [glob]         # matched against Node.Type
//	        arns:  [glob]         # matched against Node.ID
//	        attrs: {key: glob}    # attr must be present and match
//	      internet_exposed: bool  # graph.IsInternetExposed(anchor) must equal this
//	      grants:                 # IAM permission requirements
//	        - actions: [action]        # every action must be covered by the
//	                                  # grant edge's action patterns
//	          wildcard_resource: bool  # grant target must be "*"
//	          targets: [glob]          # globs matched against the grant target
//	          max_assume_depth: int    # allow the grant to be held by a role
//	                                  # the anchor can reach in N can-assume hops
//	          min_assume_depth: int    # require that hop distance, excluding the
//	                                  # anchor's own permissions
//	      assume_chain:           # anchor reaches a privileged role by chaining
//	        min_depth: int        # default 1
//	        max_depth: int        # bounded traversal, hard limit 8
//	        target: {anchor selector}
//	      edges:                  # a raw relationship requirement
//	        - kind: can-assume|grants|trusts|exposes
//	          direction: out|in   # default out
//	          peer: [glob]        # globs matched against the other endpoint
//	          actions: [action]   # as in grants.actions
//	          attrs: {key: glob}  # edge attrs
//	      findings:               # scanner evidence requirements
//	        - rule_id: glob       # matched against Finding.RuleID
//	          source: prowler|trivy|native
//	          min_severity: severity
//	          scope: anchor|reachable|related   # default anchor
//	          edges: [kind]       # reachable: edge kinds to walk, default all
//	          max_depth: int      # reachable: hop limit, default 3
//	          attr: string        # related: anchor attr holding the joined ARN
//	          count: int          # findings required, default 1
//
// # Worked example
//
// The flagship combination from docs/01-mvp-scope.md — an internet-exposed EC2
// instance whose instance profile can pass any role, running an image with a
// critical CVE. Any one of the three facts alone is routine; together they are
// a full account takeover:
//
//	rules:
//	  - id: toxic/exposed-ec2-passrole-critical-image-cve
//	    title: Internet-exposed EC2 instance can pass any role and runs a critically vulnerable image
//	    severity: critical
//	    description: |
//	      Remote code execution in the container image yields the instance
//	      profile's credentials, and iam:PassRole on "*" turns those
//	      credentials into any role in the account.
//	    remediation: |
//	      Scope iam:PassRole to the specific roles the workload needs, patch
//	      the image, and remove the public ingress path.
//	    match:
//	      anchor:
//	        kinds: [resource]
//	        types: ["AWS::EC2::Instance"]
//	      internet_exposed: true
//	      grants:
//	        - actions: ["iam:PassRole"]
//	          wildcard_resource: true
//	          max_assume_depth: 1
//	      findings:
//	        - source: trivy
//	          min_severity: critical
//	          scope: related
//	          attr: image
//
// # Collector conventions
//
// Rules match on facts the collectors record, so the vocabulary is part of the
// contract. Node.Type carries the CloudFormation-style resource type
// ("AWS::S3::Bucket"). Node.ID is the ARN wherever the object has one. An
// instance or function reaching its execution role is a can-assume edge from
// the resource to the principal. Grants edges carry the policy's action
// patterns in Edge.Actions and the resource pattern in Edge.To (or, when the
// statement names no concrete resource, the literal "*"). Posture booleans are
// stamped explicitly as node attrs — "encrypted", "mfa", "access_keys",
// "authorization" — because a rule cannot distinguish an absent attr from a
// false one. Container image references live in the "image" attr. A related
// join matches both the image itself and any sub-resource of it, because
// scanners report a vulnerability against "<image>/<package>" so that two CVEs
// in two packages remain distinct findings.
//
// Trust and resource-policy edges carry two attrs a rule cannot otherwise
// derive: "anonymous" is "true" when the policy's principal is unconstrained,
// and "external" is "true" when the peer principal belongs to another account.
// They exist because glob matching cannot express "this value is literally the
// wildcard" — the pattern "*" matches every value, so an unconstrained
// principal must be signalled as a fact, not inferred from a pattern.
package rules

import (
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
)

// Finding scopes.
const (
	ScopeAnchor    = "anchor"
	ScopeReachable = "reachable"
	ScopeRelated   = "related"
)

// Edge directions.
const (
	DirectionOut = "out"
	DirectionIn  = "in"
)

// Traversal bounds. Both the assume-role closure and reachable-finding walks
// are depth-limited so a pathological graph cannot make a scan unbounded.
const (
	maxTraversalDepth       = 8
	defaultFindingMaxDepth  = 3
	defaultAssumeChainDepth = 2
)

// Level is a model.Severity that decodes from its YAML name. model.Severity
// implements encoding.TextUnmarshaler, which yaml.v3 does not honor, so the
// conversion lives here and produces a load error naming the bad value.
type Level model.Severity

// UnmarshalYAML decodes a severity name, rejecting anything unrecognized.
func (l *Level) UnmarshalYAML(node *yaml.Node) error {
	var name string
	if err := node.Decode(&name); err != nil {
		return err
	}
	parsed := model.ParseSeverity(name)
	if parsed == model.SeverityUnknown {
		return fmt.Errorf("unknown severity %q", name)
	}
	*l = Level(parsed)
	return nil
}

// Severity returns the normalized severity.
func (l Level) Severity() model.Severity { return model.Severity(l) }

// Rule is one toxic combination: a match specification plus the operator-facing
// text emitted when it fires.
type Rule struct {
	ID          string    `yaml:"id"`
	Title       string    `yaml:"title"`
	Severity    Level     `yaml:"severity"`
	Description string    `yaml:"description"`
	Remediation string    `yaml:"remediation"`
	Match       MatchSpec `yaml:"match"`
}

// MatchSpec is the conjunction of conditions a candidate must satisfy. Every
// populated field must hold; an empty MatchSpec is a load error rather than a
// rule that fires on everything.
type MatchSpec struct {
	Anchor          AnchorSpec    `yaml:"anchor"`
	InternetExposed *bool         `yaml:"internet_exposed"`
	Grants          []GrantSpec   `yaml:"grants"`
	AssumeChain     *ChainSpec    `yaml:"assume_chain"`
	Edges           []EdgeSpec    `yaml:"edges"`
	Findings        []FindingSpec `yaml:"findings"`
}

// AnchorSpec selects nodes. An empty selector matches every node, which is only
// useful as an assume_chain target.
type AnchorSpec struct {
	Kinds []graph.NodeKind  `yaml:"kinds"`
	Types []string          `yaml:"types"`
	ARNs  []string          `yaml:"arns"`
	Attrs map[string]string `yaml:"attrs"`
}

// GrantSpec is an IAM permission requirement on the anchor or on a role the
// anchor can reach by chaining can-assume edges. MinAssumeDepth excludes the
// anchor's own permissions, which is how "somewhere down this chain sits an
// admin role" is stated without also matching the admin role itself.
type GrantSpec struct {
	Actions          []string `yaml:"actions"`
	WildcardResource bool     `yaml:"wildcard_resource"`
	Targets          []string `yaml:"targets"`
	MinAssumeDepth   int      `yaml:"min_assume_depth"`
	MaxAssumeDepth   int      `yaml:"max_assume_depth"`
}

// ChainSpec requires that the anchor reach a node matching Target by between
// MinDepth and MaxDepth can-assume hops.
type ChainSpec struct {
	MinDepth int        `yaml:"min_depth"`
	MaxDepth int        `yaml:"max_depth"`
	Target   AnchorSpec `yaml:"target"`
}

// EdgeSpec requires a single relationship incident to the anchor. It covers the
// trust-policy and resource-policy patterns that grants and exposure cannot
// express, such as a role that trusts an unconstrained principal.
type EdgeSpec struct {
	Kind      graph.EdgeKind    `yaml:"kind"`
	Direction string            `yaml:"direction"`
	Peer      []string          `yaml:"peer"`
	Actions   []string          `yaml:"actions"`
	Attrs     map[string]string `yaml:"attrs"`
}

// FindingSpec requires scanner evidence on the anchor, on a node reachable from
// it, or on a resource named by one of its attrs.
type FindingSpec struct {
	RuleID      string           `yaml:"rule_id"`
	Source      model.Source     `yaml:"source"`
	MinSeverity Level            `yaml:"min_severity"`
	Scope       string           `yaml:"scope"`
	Edges       []graph.EdgeKind `yaml:"edges"`
	MaxDepth    int              `yaml:"max_depth"`
	Attr        string           `yaml:"attr"`
	Count       int              `yaml:"count"`
}

// Match is one rule firing on one anchor. Evidence explains, in operator-
// readable lines, exactly which facts satisfied the rule; it is what both the
// report and the LLM prompt consume, so it must stand on its own.
type Match struct {
	RuleID      string         `json:"rule_id"`
	Title       string         `json:"title"`
	Severity    model.Severity `json:"severity"`
	Description string         `json:"description"`
	Remediation string         `json:"remediation"`
	Resources   []string       `json:"resources"`
	Evidence    []string       `json:"evidence"`
}

// Engine is an immutable, validated set of rules.
type Engine struct {
	rules []Rule
}

//go:embed builtin/*.yaml
var builtinFS embed.FS

// Builtin loads the rules shipped with osprey.
func Builtin() (*Engine, error) {
	sub, err := fs.Sub(builtinFS, "builtin")
	if err != nil {
		return nil, fmt.Errorf("rules: builtin: %w", err)
	}
	return Load(sub)
}

// Load reads every .yaml/.yml file in fsys, validates the rules and returns an
// engine. Files are walked in lexical order and rules are sorted by ID, so both
// the error reported for a broken rule set and the evaluation order are stable.
func Load(fsys fs.FS) (*Engine, error) {
	paths, err := rulePaths(fsys)
	if err != nil {
		return nil, err
	}
	e := &Engine{}
	definedIn := make(map[string]string, len(paths)*8)
	for _, p := range paths {
		fileRules, err := decodeFile(fsys, p)
		if err != nil {
			return nil, err
		}
		for i := range fileRules {
			r := &fileRules[i]
			if err := r.validate(); err != nil {
				return nil, fmt.Errorf("rules: %s: %w", p, err)
			}
			if prev, dup := definedIn[r.ID]; dup {
				return nil, fmt.Errorf("rules: %s: duplicate rule ID %q, already defined in %s", p, r.ID, prev)
			}
			definedIn[r.ID] = p
			e.rules = append(e.rules, *r)
		}
	}
	if len(e.rules) == 0 {
		return nil, errors.New("rules: no rule files found")
	}
	slices.SortFunc(e.rules, func(a, b Rule) int { return strings.Compare(a.ID, b.ID) })
	return e, nil
}

// Rules returns the loaded rules in ID order. The slice is a copy, so callers
// cannot reshape the engine.
func (e *Engine) Rules() []Rule { return slices.Clone(e.rules) }

func rulePaths(fsys fs.FS) ([]string, error) {
	var paths []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		switch path.Ext(p) {
		case ".yaml", ".yml":
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("rules: walk rule directory: %w", err)
	}
	return paths, nil
}

type ruleFile struct {
	Rules []Rule `yaml:"rules"`
}

func decodeFile(fsys fs.FS, p string) ([]Rule, error) {
	f, err := fsys.Open(p)
	if err != nil {
		return nil, fmt.Errorf("rules: open %s: %w", p, err)
	}
	defer f.Close()

	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	var out []Rule
	for {
		var doc ruleFile
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("rules: %s: %w", p, err)
		}
		out = append(out, doc.Rules...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("rules: %s: file declares no rules", p)
	}
	return out, nil
}

// validate rejects a rule that cannot be evaluated meaningfully and fills in
// defaults. Every error names the rule so a broken file is trivial to fix.
func (r *Rule) validate() error {
	if strings.TrimSpace(r.ID) == "" {
		return errors.New("rule with empty id")
	}
	if strings.ContainsAny(r.ID, " \t\n") {
		return fmt.Errorf("rule %q: id must not contain whitespace", r.ID)
	}
	for _, field := range [...]struct {
		name, value string
	}{
		{"title", r.Title},
		{"description", r.Description},
		{"remediation", r.Remediation},
	} {
		if strings.TrimSpace(field.value) == "" {
			return fmt.Errorf("rule %q: %s is required", r.ID, field.name)
		}
	}
	if !r.Severity.Severity().Valid() {
		return fmt.Errorf("rule %q: severity is required", r.ID)
	}
	if err := r.Match.validate(); err != nil {
		return fmt.Errorf("rule %q: %w", r.ID, err)
	}
	return nil
}

func (m *MatchSpec) validate() error {
	if m.empty() {
		return errors.New("match block is empty: a rule must state at least one condition")
	}
	if err := m.Anchor.validate("anchor"); err != nil {
		return err
	}
	for i := range m.Grants {
		if err := m.Grants[i].validate(i); err != nil {
			return err
		}
	}
	if m.AssumeChain != nil {
		if err := m.AssumeChain.validate(); err != nil {
			return err
		}
	}
	for i := range m.Edges {
		if err := m.Edges[i].validate(i); err != nil {
			return err
		}
	}
	for i := range m.Findings {
		if err := m.Findings[i].validate(i); err != nil {
			return err
		}
	}
	return nil
}

// empty reports whether the match block states no condition at all. An anchor
// selector on its own counts: "every internet-exposed bucket" is a real rule,
// but "every node" is not.
func (m *MatchSpec) empty() bool {
	return m.InternetExposed == nil &&
		len(m.Grants) == 0 &&
		m.AssumeChain == nil &&
		len(m.Edges) == 0 &&
		len(m.Findings) == 0 &&
		m.Anchor.isZero()
}

func (a *AnchorSpec) isZero() bool {
	return len(a.Kinds) == 0 && len(a.Types) == 0 && len(a.ARNs) == 0 && len(a.Attrs) == 0
}

func (a *AnchorSpec) validate(where string) error {
	for _, kind := range a.Kinds {
		switch kind {
		case graph.NodePrincipal, graph.NodePolicy, graph.NodeResource:
		default:
			return fmt.Errorf("%s: unknown node kind %q", where, kind)
		}
	}
	for key, pattern := range a.Attrs {
		if pattern == "" {
			return fmt.Errorf("%s: attr %q has an empty pattern", where, key)
		}
	}
	return nil
}

func (g *GrantSpec) validate(i int) error {
	if len(g.Actions) == 0 && !g.WildcardResource && len(g.Targets) == 0 {
		return fmt.Errorf("grants[%d]: state at least one of actions, wildcard_resource or targets", i)
	}
	if g.MaxAssumeDepth < 0 || g.MaxAssumeDepth > maxTraversalDepth {
		return fmt.Errorf("grants[%d]: max_assume_depth must be between 0 and %d", i, maxTraversalDepth)
	}
	if g.MinAssumeDepth < 0 || g.MinAssumeDepth > g.MaxAssumeDepth {
		return fmt.Errorf("grants[%d]: min_assume_depth must be between 0 and max_assume_depth (%d)", i, g.MaxAssumeDepth)
	}
	return nil
}

func (c *ChainSpec) validate() error {
	if c.MaxDepth == 0 {
		c.MaxDepth = defaultAssumeChainDepth
	}
	if c.MinDepth == 0 {
		c.MinDepth = 1
	}
	if c.MinDepth < 1 {
		return errors.New("assume_chain: min_depth must be at least 1")
	}
	if c.MaxDepth < c.MinDepth || c.MaxDepth > maxTraversalDepth {
		return fmt.Errorf("assume_chain: max_depth must be between min_depth and %d", maxTraversalDepth)
	}
	return c.Target.validate("assume_chain.target")
}

func (e *EdgeSpec) validate(i int) error {
	switch e.Kind {
	case graph.EdgeCanAssume, graph.EdgeGrants, graph.EdgeTrusts, graph.EdgeExposes:
	default:
		return fmt.Errorf("edges[%d]: unknown edge kind %q", i, e.Kind)
	}
	switch e.Direction {
	case "":
		e.Direction = DirectionOut
	case DirectionOut, DirectionIn:
	default:
		return fmt.Errorf("edges[%d]: direction must be %q or %q", i, DirectionOut, DirectionIn)
	}
	return nil
}

func (f *FindingSpec) validate(i int) error {
	switch f.Scope {
	case "":
		f.Scope = ScopeAnchor
	case ScopeAnchor, ScopeReachable, ScopeRelated:
	default:
		return fmt.Errorf("findings[%d]: unknown scope %q", i, f.Scope)
	}
	if f.Scope == ScopeRelated && f.Attr == "" {
		return fmt.Errorf("findings[%d]: scope %q requires attr", i, ScopeRelated)
	}
	if f.Scope != ScopeRelated && f.Attr != "" {
		return fmt.Errorf("findings[%d]: attr is only meaningful with scope %q", i, ScopeRelated)
	}
	if f.Scope != ScopeReachable && (len(f.Edges) > 0 || f.MaxDepth != 0) {
		return fmt.Errorf("findings[%d]: edges and max_depth are only meaningful with scope %q", i, ScopeReachable)
	}
	if f.Scope == ScopeReachable {
		if f.MaxDepth == 0 {
			f.MaxDepth = defaultFindingMaxDepth
		}
		if f.MaxDepth < 1 || f.MaxDepth > maxTraversalDepth {
			return fmt.Errorf("findings[%d]: max_depth must be between 1 and %d", i, maxTraversalDepth)
		}
	}
	for _, kind := range f.Edges {
		switch kind {
		case graph.EdgeCanAssume, graph.EdgeGrants, graph.EdgeTrusts, graph.EdgeExposes:
		default:
			return fmt.Errorf("findings[%d]: unknown edge kind %q", i, kind)
		}
	}
	switch f.Source {
	case "", model.SourceProwler, model.SourceTrivy, model.SourceNative:
	default:
		return fmt.Errorf("findings[%d]: unknown source %q", i, f.Source)
	}
	if f.Count == 0 {
		f.Count = 1
	}
	if f.Count < 1 {
		return fmt.Errorf("findings[%d]: count must be at least 1", i)
	}
	if f.RuleID == "" && f.Source == "" && f.MinSeverity.Severity() == model.SeverityUnknown {
		return fmt.Errorf("findings[%d]: state at least one of rule_id, source or min_severity", i)
	}
	return nil
}
