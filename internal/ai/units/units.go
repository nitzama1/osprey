// Package units builds the attack-surface units osprey's AI layer reasons over.
//
// One scan's deterministic output goes in; a ranked, pseudonymized,
// token-capped slice of JSON documents comes out. Every step of
// docs/03-ai-llm-strategy.md §2 lives here: pre-filter (1), cluster (2),
// serialize (3), rank and budget (4), and the content hash the caller uses as a
// cache key (5).
//
// Two invariants hold for every byte this package emits, and both are load
// bearing.
//
// Nothing identifying crosses the boundary. Resource identifiers become
// pseudonym tokens; free text is rewritten through the same token table before
// it is redacted for account IDs and addresses, because a bucket name inside a
// finding title identifies a customer just as well as its ARN does; node and
// edge attributes are limited to an allowlist of posture booleans. Resource
// *types* stay in the clear: they are vendor vocabulary, not customer data, and
// without them the model cannot tell a public bucket from a public load
// balancer.
//
// Output is a pure function of the input. No clock, no map iteration order, and
// no dependence on the pseudonym salt for anything but the tokens themselves:
// clustering, ranking and truncation all sort on raw identifiers, so two
// installations scanning the same account cut the same units and one
// installation scanning twice produces byte-identical payloads. That is what
// makes the content hash a usable cache key.
package units

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/nitzama1/osprey/internal/engine"
	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/privesc"
	"github.com/nitzama1/osprey/internal/pseudonym"
	"github.com/nitzama1/osprey/internal/rules"
)

// Options tunes selection and budget. Zero fields take the defaults from
// docs/03-ai-llm-strategy.md §2 step 4, which are the contract the cost model
// in that document follows from — a caller that raises them is choosing to pay
// more per scan.
type Options struct {
	MaxUnits         int // default 20
	MaxTokensPerUnit int // default 8000
}

const (
	defaultMaxUnits         = 20
	defaultMaxTokensPerUnit = 8000

	// bytesPerToken converts payload length into the token estimate. Four bytes
	// per token is the usual rule of thumb for JSON and English prose. It is an
	// approximation: the true count depends on the provider's tokenizer, and
	// shipping one tokenizer per provider to make a budget decision would be a
	// bad trade. The error is tolerable in both directions — 8k tokens is a
	// small fraction of every supported model's context window, so a 2x
	// underestimate still fits, and an overestimate only costs a smaller unit.
	bytesPerToken = 4

	// maxHops bounds cluster traversal. Two hops is the whole attack shape the
	// model is asked about: hop one is the entry's own identity and exposure
	// edges (the role it assumes, the internet edge), hop two is what that
	// identity in turn reaches. A third hop adds transitive reach that
	// privesc.Detect has already summarized into the paths the unit carries,
	// at a token cost that grows with the account's fan-out.
	maxHops = 2

	// minLiteralLen is the shortest identifier scrubbed out of free text.
	// Shorter literals cannot be removed from prose without shredding
	// unrelated words — a three-letter bucket name occurs inside ordinary
	// English — and a name that short carries no information about who the
	// customer is. Identifier *fields* are tokenized regardless of length.
	minLiteralLen = 6

	// wildcard is the IAM "all resources" element as it appears as a graph
	// node, mirroring internal/privesc.
	wildcard = "*"
)

// Severity weights form a geometric ladder: each level is worth 32 of the one
// below, so accumulated medium risk can outrank a single high, but no plausible
// pile of low findings displaces a critical. Info and unknown weigh nothing —
// "informational" is by definition not urgent — and reach the score only
// through weightFinding.
//
// weightPath and weightFinding are the tie-breaks docs/03 §2 step 4 asks for,
// in that order: at equal severity, more escalation paths first, then more
// evidence.
const (
	weightCritical = 1 << 20
	weightHigh     = 1 << 15
	weightMedium   = 1 << 10
	weightLow      = 1 << 5
	weightPath     = 1 << 3
	weightFinding  = 1
)

// safeAttrs are the node and edge attributes that may be sent verbatim. They
// are the posture booleans the collectors stamp explicitly, whose vocabulary is
// documented in internal/rules/rules.go — facts a rule cannot derive from
// anything else and the model cannot guess. Everything else is dropped rather
// than pseudonymized: "image" carries a registry account and a repository name,
// and an attribute a collector adds next month would otherwise leak by default.
var safeAttrs = [...]string{
	"access_keys",
	"anonymous",
	"authorization",
	"encrypted",
	"external",
	"mfa",
}

// imageAttr holds a container image reference: the one attribute the collector
// conventions define as an identifier rather than a posture fact.
const imageAttr = "image"

// Unit is one attack-surface unit: everything the model is told about one entry
// resource, plus the bookkeeping the caller needs around it.
type Unit struct {
	// ID is the entry resource's pseudonym token. It is the name the model uses
	// for the unit in its reply, and it is meaningless outside this
	// installation.
	ID string
	// Hash is the SHA-256 of Payload, hex encoded: the cache key from
	// docs/03-ai-llm-strategy.md §2 step 5. A unit whose hash is unchanged
	// since the previous scan describes the same attack surface, so the model
	// call can be skipped and the stored verdict reused.
	Hash string
	// Severity is the worst severity of any finding, rule match or escalation
	// path in the unit.
	Severity model.Severity
	// Score is the deterministic rank, higher being more urgent. It is exported
	// so the ordering that chose the top units stays auditable after the fact.
	Score int
	// Payload is the pseudonymized JSON object sent to the model.
	Payload json.RawMessage
	// EstimatedTokens is len(Payload) / bytesPerToken.
	EstimatedTokens int
}

// Build turns one scan into at most opts.MaxUnits attack-surface units, ranked
// most urgent first.
//
// Only resources that participate in a finding, a rule match or an escalation
// path become candidates; everything else is inventory the model should never
// be charged for. Candidates are then covered greedily, internet-facing
// resources first, so each unit is one entry plus what it reaches and no
// finding is paid for twice.
//
// A nil graph or an empty output yields no units. A nil Mapper also yields no
// units: without it there is no way to emit a payload that honors the privacy
// contract, and emitting raw identifiers "just this once" is exactly the
// failure this package exists to prevent, so it fails closed rather than open.
func Build(out engine.Output, g *graph.Graph, m *pseudonym.Mapper, opts Options) []Unit {
	if m == nil {
		return nil
	}
	if g == nil {
		g = graph.New()
	}
	b := &builder{
		out:        out,
		g:          g,
		m:          m,
		opts:       opts.normalized(),
		candidates: make(map[string]struct{}),
		claimed:    make(map[string]struct{}),
		findingsBy: make(map[string][]int),
		matchesBy:  make(map[string][]int),
		pathsBy:    make(map[string][]int),
		pathDupes:  make(map[string]struct{}),
	}
	b.index()
	if len(b.candidates) == 0 {
		return nil
	}
	b.buildScrubber()

	units := make([]*unit, 0, len(b.candidates))
	for _, entry := range b.entryOrder() {
		if _, done := b.claimed[entry]; done {
			continue
		}
		units = append(units, b.cluster(entry))
	}

	// Rank on the structured data and cut to MaxUnits before rendering: a unit
	// that did not make the cut never pays for serialization, and neither does
	// it pay for the repeated renders the budget ladder may need.
	slices.SortStableFunc(units, func(x, y *unit) int {
		if x.score != y.score {
			return y.score - x.score
		}
		return strings.Compare(x.id, y.id)
	})
	if len(units) > b.opts.MaxUnits {
		units = units[:b.opts.MaxUnits]
	}

	built := make([]Unit, 0, len(units))
	for _, u := range units {
		raw := b.serialize(u)
		sum := sha256.Sum256(raw)
		built = append(built, Unit{
			ID:              u.id,
			Hash:            hex.EncodeToString(sum[:]),
			Severity:        u.worst,
			Score:           u.score,
			Payload:         raw,
			EstimatedTokens: len(raw) / bytesPerToken,
		})
	}
	return built
}

func (o Options) normalized() Options {
	if o.MaxUnits <= 0 {
		o.MaxUnits = defaultMaxUnits
	}
	if o.MaxTokensPerUnit <= 0 {
		o.MaxTokensPerUnit = defaultMaxTokensPerUnit
	}
	return o
}

type builder struct {
	out  engine.Output
	g    *graph.Graph
	m    *pseudonym.Mapper
	opts Options

	// scrubber rewrites every known identifier literal into its token. It is
	// built once per scan so the same finding title scrubs identically no
	// matter which unit carries it.
	scrubber *strings.Replacer

	candidates map[string]struct{}
	claimed    map[string]struct{}

	// findingsBy indexes findings by their resource and by every ancestor path
	// of it; matchesBy and pathsBy index by exact resource.
	findingsBy map[string][]int
	matchesBy  map[string][]int
	pathsBy    map[string][]int

	// pathDupes holds "<rule id>\x00<resource>" for the native findings
	// engine.Analyze folds escalation paths into. A unit that carries the path
	// itself must not also carry its prose restatement: it would double the
	// severity vector and spend tokens repeating structured facts.
	pathDupes map[string]struct{}
}

// index performs the pre-filter (docs/03 §2 step 1) and builds the evidence
// indexes the clustering pass joins against.
func (b *builder) index() {
	for i := range b.out.Result.Findings {
		f := &b.out.Result.Findings[i]
		if f.ResourceARN == "" {
			continue
		}
		b.candidate(f.ResourceARN)
		b.findingsBy[f.ResourceARN] = append(b.findingsBy[f.ResourceARN], i)
		// A scanner reports a vulnerability against "<image>/<package>" so that
		// two CVEs in two packages stay distinct findings (see the collector
		// conventions in internal/rules/rules.go). Registering every ancestor
		// path lets such a finding attach to the resource that runs the image
		// instead of forming a unit of its own.
		for j := len(f.ResourceARN) - 1; j > 0; j-- {
			if f.ResourceARN[j] == '/' {
				parent := f.ResourceARN[:j]
				b.findingsBy[parent] = append(b.findingsBy[parent], i)
			}
		}
	}
	for i := range b.out.Matches {
		for _, id := range b.out.Matches[i].Resources {
			if !b.candidate(id) {
				continue
			}
			b.matchesBy[id] = append(b.matchesBy[id], i)
		}
	}
	for i := range b.out.Paths {
		p := &b.out.Paths[i]
		b.pathDupes["privesc/"+p.TechniqueID+"\x00"+p.Principal] = struct{}{}
		for _, id := range pathEndpoints(p) {
			if !b.candidate(id) {
				continue
			}
			b.pathsBy[id] = append(b.pathsBy[id], i)
		}
	}
}

// candidate records id as worth spending tokens on and reports whether it is
// one. The wildcard and the Internet sentinel are facts about an edge, not
// resources: a unit rooted at either would describe nothing.
func (b *builder) candidate(id string) bool {
	if id == "" || id == wildcard || id == graph.Internet {
		return false
	}
	b.candidates[id] = struct{}{}
	return true
}

func pathEndpoints(p *privesc.Path) []string {
	ids := make([]string, 0, 2+2*len(p.Steps))
	ids = append(ids, p.Principal, p.Target)
	for i := range p.Steps {
		ids = append(ids, p.Steps[i].From, p.Steps[i].To)
	}
	return ids
}

// entryOrder returns the candidates in the order the greedy cover considers
// them: internet-facing first, then by raw identifier.
//
// Exposure leads because docs/03 §2 step 2 clusters around the resource an
// attacker can actually touch; a pass that started elsewhere could bury the
// exposed entry inside another unit as context. The tie-break is the raw
// identifier rather than the token so that clustering does not depend on the
// local salt — otherwise two installations scanning the same account would cut
// different units and their findings would not be comparable.
func (b *builder) entryOrder() []string {
	entries := make([]string, 0, len(b.candidates))
	exposed := make(map[string]bool, len(b.candidates))
	for id := range b.candidates {
		entries = append(entries, id)
		exposed[id] = b.g.IsInternetExposed(id)
	}
	slices.SortFunc(entries, func(x, y string) int {
		if exposed[x] != exposed[y] {
			if exposed[x] {
				return -1
			}
			return 1
		}
		return strings.Compare(x, y)
	})
	return entries
}

// unit is one cluster with its payload parts already pseudonymized. The parts
// are kept separate so the budget pass can drop content and re-serialize
// without scrubbing anything twice.
type unit struct {
	id      string
	worst   model.Severity
	score   int
	vector  severityVector
	entry   entryRef
	types   []string
	members []resourceRef
	// depths and essential are parallel to members: the hop distance from the
	// entry, and whether the member carries evidence. Evidence-bearing members
	// are never dropped as context.
	depths    []int
	essential []bool
	edges     []edgeRef
	findings  []findingRef
	// findingSizes is the serialized size of each finding, filled in only when
	// a unit has to be shrunk.
	findingSizes []int
	matches      []matchRef
	paths        []pathRef
}

// cluster grows one unit from entry (docs/03 §2 step 2) and claims every
// candidate it covers, so a resource is never charged for twice.
func (b *builder) cluster(entry string) *unit {
	depth := map[string]int{entry: 0}
	var edges []graph.Edge
	frontier := []string{entry}
	for hop := 1; hop <= maxHops && len(frontier) > 0; hop++ {
		var next []string
		for _, id := range frontier {
			for e := range b.g.Out(id) {
				edges = append(edges, e)
				// The sentinels stay in the edge list — "exposes internet" and
				// "grants on *" are the two most important facts a unit can
				// carry — but they are not resources to traverse from.
				if e.To == graph.Internet || e.To == wildcard {
					continue
				}
				if _, seen := depth[e.To]; seen {
					continue
				}
				depth[e.To] = hop
				next = append(next, e.To)
			}
		}
		frontier = next
	}

	evidence := map[string]bool{}
	matchIdx, pathIdx := b.attachCombinations(depth, evidence)
	findingIdx := b.attachFindings(depth, evidence)

	// Claiming is what makes the cover greedy: a candidate this unit describes
	// never becomes an entry of its own.
	for id := range depth {
		b.claimed[id] = struct{}{}
	}
	for _, i := range findingIdx {
		// A finding attached through an ancestor path names a sub-resource that
		// is not itself a graph node; claim it so it does not come back as its
		// own entry.
		b.claimed[b.out.Result.Findings[i].ResourceARN] = struct{}{}
	}

	return b.assemble(entry, depth, evidence, edges, findingIdx, matchIdx, pathIdx)
}

// attachCombinations joins the rule matches and escalation paths incident to
// any current member, and pulls the other resources they name into the cluster.
//
// A match names exactly the resources that form the combination, so following
// it keeps a CVE reported against a container image in the same unit as the
// instance that runs it. It is a single pass on purpose: chasing the closure
// would let one broad match at a time snowball every unit into one
// account-wide blob, which is the opposite of a budget.
func (b *builder) attachCombinations(depth map[string]int, evidence map[string]bool) (matchIdx, pathIdx []int) {
	for _, id := range sortedKeys(depth) {
		for _, i := range b.matchesBy[id] {
			matchIdx = append(matchIdx, i)
			evidence[id] = true
			for _, res := range b.out.Matches[i].Resources {
				b.include(depth, evidence, res)
			}
		}
		for _, i := range b.pathsBy[id] {
			pathIdx = append(pathIdx, i)
			evidence[id] = true
			for _, res := range pathEndpoints(&b.out.Paths[i]) {
				b.include(depth, evidence, res)
			}
		}
	}
	return compact(matchIdx), compact(pathIdx)
}

// include adds a resource named by evidence to the cluster. Its hop distance is
// irrelevant because evidence-bearing members are never dropped as context.
func (b *builder) include(depth map[string]int, evidence map[string]bool, id string) {
	if id == "" || id == wildcard || id == graph.Internet {
		return
	}
	if _, ok := depth[id]; !ok {
		depth[id] = 1
	}
	evidence[id] = true
}

// attachFindings joins the findings reported against any member, or against a
// sub-resource of one, and drops the prose restatements of paths this unit
// already carries structurally.
func (b *builder) attachFindings(depth map[string]int, evidence map[string]bool) []int {
	var idx []int
	for _, id := range sortedKeys(depth) {
		before := len(idx)
		idx = b.findingsFor(idx, id)
		// A member's container image is not a graph node, but findings are
		// reported against it; join them so the image's CVEs land in the unit
		// of the resource that runs it.
		if n, ok := b.g.Node(id); ok {
			if img := n.Attrs[imageAttr]; img != "" {
				idx = b.findingsFor(idx, img)
			}
		}
		if len(idx) > before {
			evidence[id] = true
		}
	}
	return compact(idx)
}

// findingsFor appends the findings indexed under key, skipping the native
// findings engine.Analyze folds escalation paths into when this unit already
// carries the path itself.
func (b *builder) findingsFor(idx []int, key string) []int {
	for _, i := range b.findingsBy[key] {
		f := &b.out.Result.Findings[i]
		if _, dup := b.pathDupes[f.RuleID+"\x00"+f.ResourceARN]; dup {
			continue
		}
		idx = append(idx, i)
	}
	return idx
}

// assemble scores the cluster and pseudonymizes every part of it (docs/03 §2
// steps 3 and 4).
func (b *builder) assemble(entry string, depth map[string]int, evidence map[string]bool, edges []graph.Edge, findingIdx, matchIdx, pathIdx []int) *unit {
	u := &unit{id: b.token(entry)}

	// Sorting is on raw fields throughout — severity and identifier, never the
	// token — so which finding is dropped first under budget pressure does not
	// depend on the local salt. The sorts are stable so that two records the
	// comparators cannot separate still serialize in scan order.
	slices.SortStableFunc(findingIdx, func(x, y int) int {
		return compareFindings(&b.out.Result.Findings[x], &b.out.Result.Findings[y])
	})
	slices.SortStableFunc(matchIdx, func(x, y int) int {
		return compareMatches(&b.out.Matches[x], &b.out.Matches[y])
	})
	slices.SortStableFunc(pathIdx, func(x, y int) int {
		return comparePaths(&b.out.Paths[x], &b.out.Paths[y])
	})

	entryType := ""
	if len(findingIdx) > 0 {
		entryType = b.out.Result.Findings[findingIdx[0]].ResourceType
	}
	u.entry = b.entryRef(entry, entryType)

	members := sortedKeys(depth)
	u.members = make([]resourceRef, 0, len(members))
	u.depths = make([]int, 0, len(members))
	u.essential = make([]bool, 0, len(members))
	for _, id := range members {
		if id == entry {
			continue
		}
		u.members = append(u.members, b.resourceRef(id))
		u.depths = append(u.depths, depth[id])
		u.essential = append(u.essential, evidence[id])
	}
	u.types = keptTypes(u.entry.Type, u.members)

	slices.SortStableFunc(edges, compareEdges)
	u.edges = make([]edgeRef, 0, len(edges))
	for i := range edges {
		u.edges = append(u.edges, b.edgeRef(&edges[i]))
	}

	for _, i := range findingIdx {
		f := &b.out.Result.Findings[i]
		u.findings = append(u.findings, b.findingRef(f))
		u.vector.add(f.Severity)
		u.score += weight(f.Severity) + weightFinding
		u.worst = max(u.worst, f.Severity)
	}
	for _, i := range matchIdx {
		mt := &b.out.Matches[i]
		u.matches = append(u.matches, b.matchRef(mt))
		u.vector.add(mt.Severity)
		u.score += weight(mt.Severity)
		u.worst = max(u.worst, mt.Severity)
	}
	for _, i := range pathIdx {
		p := &b.out.Paths[i]
		u.paths = append(u.paths, b.pathRef(p))
		u.vector.add(p.Severity)
		u.score += weight(p.Severity) + weightPath
		u.worst = max(u.worst, p.Severity)
	}
	return u
}

func weight(s model.Severity) int {
	switch s {
	case model.SeverityCritical:
		return weightCritical
	case model.SeverityHigh:
		return weightHigh
	case model.SeverityMedium:
		return weightMedium
	case model.SeverityLow:
		return weightLow
	default:
		return 0
	}
}

func compareFindings(x, y *model.Finding) int {
	if x.Severity != y.Severity {
		return int(y.Severity) - int(x.Severity)
	}
	if c := strings.Compare(x.RuleID, y.RuleID); c != 0 {
		return c
	}
	if c := strings.Compare(x.ResourceARN, y.ResourceARN); c != 0 {
		return c
	}
	return strings.Compare(x.ID, y.ID)
}

func compareMatches(x, y *rules.Match) int {
	if x.Severity != y.Severity {
		return int(y.Severity) - int(x.Severity)
	}
	if c := strings.Compare(x.RuleID, y.RuleID); c != 0 {
		return c
	}
	return strings.Compare(firstOr(x.Resources), firstOr(y.Resources))
}

func comparePaths(x, y *privesc.Path) int {
	if x.Severity != y.Severity {
		return int(y.Severity) - int(x.Severity)
	}
	if c := strings.Compare(x.TechniqueID, y.TechniqueID); c != 0 {
		return c
	}
	if c := strings.Compare(x.Principal, y.Principal); c != 0 {
		return c
	}
	return strings.Compare(x.Target, y.Target)
}

func compareEdges(x, y graph.Edge) int {
	if c := strings.Compare(x.From, y.From); c != 0 {
		return c
	}
	if c := strings.Compare(string(x.Kind), string(y.Kind)); c != 0 {
		return c
	}
	return strings.Compare(x.To, y.To)
}

func firstOr(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func compact(idx []int) []int {
	slices.Sort(idx)
	return slices.Compact(idx)
}

// Payload shape. Field order is declaration order, which is what makes the
// serialized bytes — and therefore the cache key — reproducible.
type payload struct {
	Unit           string         `json:"unit"`
	Entry          entryRef       `json:"entry"`
	Severity       string         `json:"severity"`
	SeverityVector severityVector `json:"severity_vector"`
	ResourceTypes  []string       `json:"resource_types,omitempty"`
	Resources      []resourceRef  `json:"resources,omitempty"`
	Edges          []edgeRef      `json:"edges,omitempty"`
	Findings       []findingRef   `json:"findings,omitempty"`
	Matches        []matchRef     `json:"matches,omitempty"`
	Paths          []pathRef      `json:"paths,omitempty"`
	// Truncated tells the model it is looking at a partial picture. The
	// severity vector is computed before any shrinking, so a truncated unit
	// still reports the counts whose text it no longer carries.
	Truncated bool `json:"truncated,omitempty"`
}

// entryRef describes the unit's root. It carries no id: that is the "unit"
// field, and repeating it would cost tokens for nothing.
type entryRef struct {
	Kind            string            `json:"kind,omitempty"`
	Type            string            `json:"type,omitempty"`
	Region          string            `json:"region,omitempty"`
	InternetExposed bool              `json:"internet_exposed"`
	Attrs           map[string]string `json:"attrs,omitempty"`
}

type resourceRef struct {
	ID     string            `json:"id"`
	Kind   string            `json:"kind,omitempty"`
	Type   string            `json:"type,omitempty"`
	Region string            `json:"region,omitempty"`
	Attrs  map[string]string `json:"attrs,omitempty"`
}

type edgeRef struct {
	From    string            `json:"from"`
	To      string            `json:"to"`
	Kind    string            `json:"kind"`
	Actions []string          `json:"actions,omitempty"`
	Attrs   map[string]string `json:"attrs,omitempty"`
}

type findingRef struct {
	RuleID      string `json:"rule_id"`
	Source      string `json:"source"`
	Severity    string `json:"severity"`
	Resource    string `json:"resource"`
	Type        string `json:"resource_type,omitempty"`
	Region      string `json:"region,omitempty"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
}

type matchRef struct {
	RuleID      string   `json:"rule_id"`
	Severity    string   `json:"severity"`
	Title       string   `json:"title,omitempty"`
	Description string   `json:"description,omitempty"`
	Resources   []string `json:"resources,omitempty"`
	Evidence    []string `json:"evidence,omitempty"`
}

type pathRef struct {
	TechniqueID string    `json:"technique_id"`
	Severity    string    `json:"severity"`
	Principal   string    `json:"principal"`
	Target      string    `json:"target"`
	Steps       []stepRef `json:"steps,omitempty"`
}

type stepRef struct {
	From    string   `json:"from"`
	To      string   `json:"to"`
	Via     string   `json:"via"`
	Actions []string `json:"actions,omitempty"`
	Note    string   `json:"note,omitempty"`
}

// severityVector is the per-level tally docs/03 §2 step 3 requires. It is a
// struct rather than a map so the field order is fixed and no map is allocated
// per unit.
type severityVector struct {
	Critical int `json:"critical,omitempty"`
	High     int `json:"high,omitempty"`
	Medium   int `json:"medium,omitempty"`
	Low      int `json:"low,omitempty"`
	Info     int `json:"info,omitempty"`
	Unknown  int `json:"unknown,omitempty"`
}

func (v *severityVector) add(s model.Severity) {
	switch s {
	case model.SeverityCritical:
		v.Critical++
	case model.SeverityHigh:
		v.High++
	case model.SeverityMedium:
		v.Medium++
	case model.SeverityLow:
		v.Low++
	case model.SeverityInfo:
		v.Info++
	default:
		v.Unknown++
	}
}

// token pseudonymizes a resource identifier. The wildcard and the Internet
// sentinel pass through: they are not identifiers, and hiding them would
// destroy the two facts — "on every resource", "reachable from the internet" —
// that decide whether a unit matters.
func (b *builder) token(id string) string {
	if id == wildcard || id == graph.Internet {
		return id
	}
	return b.m.Pseudonym(id)
}

// entryRef describes the unit's root. fallbackType is used when the entry is
// not a graph node, which happens for a sub-resource a scanner reported against
// directly — an image layer or a bucket object — where the finding is the only
// thing that knows its type.
func (b *builder) entryRef(id, fallbackType string) entryRef {
	// Exposure is a single edge lookup because the collectors point every
	// internet-reachable resource at the Internet sentinel.
	r := entryRef{Type: fallbackType, InternetExposed: b.g.IsInternetExposed(id)}
	if n, ok := b.g.Node(id); ok {
		r.Kind = string(n.Kind)
		if n.Type != "" {
			r.Type = n.Type
		}
		r.Region = n.Region
		r.Attrs = safeAttrsOf(n.Attrs)
	}
	return r
}

func (b *builder) resourceRef(id string) resourceRef {
	r := resourceRef{ID: b.token(id)}
	if n, ok := b.g.Node(id); ok {
		r.Kind = string(n.Kind)
		r.Type = n.Type
		r.Region = n.Region
		r.Attrs = safeAttrsOf(n.Attrs)
	}
	return r
}

// edgeRef keeps the IAM action patterns verbatim: an action name is AWS
// vocabulary, and "iam:PassRole on *" is the fact the model is being asked
// about. A grant target that is a wildcard *pattern* rather than the bare
// wildcard collapses to an opaque token, which is acceptable — the
// deterministic engine already evaluates wildcard_resource and says so in the
// match evidence, so the model never has to re-derive blast radius from a glob.
func (b *builder) edgeRef(e *graph.Edge) edgeRef {
	return edgeRef{
		From:    b.token(e.From),
		To:      b.token(e.To),
		Kind:    string(e.Kind),
		Actions: e.Actions,
		Attrs:   safeAttrsOf(e.Attrs),
	}
}

func (b *builder) findingRef(f *model.Finding) findingRef {
	// RuleID stays verbatim. It is a public catalog identifier — a CVE number,
	// a Prowler check name, a privesc technique — and rewriting it would break
	// the only handle the model has on known vulnerabilities.
	return findingRef{
		RuleID:      f.RuleID,
		Source:      string(f.Source),
		Severity:    f.Severity.String(),
		Resource:    b.token(f.ResourceARN),
		Type:        f.ResourceType,
		Region:      f.Region,
		Title:       b.scrub(f.Title),
		Description: b.scrub(f.Description),
	}
}

// matchRef drops the rule's remediation text: it is deterministic, rendered
// locally from the rule file, and the model's job here is triage, not repeating
// advice osprey already has in hand.
func (b *builder) matchRef(m *rules.Match) matchRef {
	r := matchRef{
		RuleID:      m.RuleID,
		Severity:    m.Severity.String(),
		Title:       b.scrub(m.Title),
		Description: b.scrub(m.Description),
	}
	if len(m.Resources) > 0 {
		r.Resources = make([]string, 0, len(m.Resources))
		for _, id := range m.Resources {
			r.Resources = append(r.Resources, b.token(id))
		}
	}
	if len(m.Evidence) > 0 {
		r.Evidence = make([]string, 0, len(m.Evidence))
		for _, line := range m.Evidence {
			r.Evidence = append(r.Evidence, b.scrub(line))
		}
	}
	return r
}

func (b *builder) pathRef(p *privesc.Path) pathRef {
	r := pathRef{
		TechniqueID: p.TechniqueID,
		Severity:    p.Severity.String(),
		Principal:   b.token(p.Principal),
		Target:      b.token(p.Target),
	}
	if len(p.Steps) > 0 {
		r.Steps = make([]stepRef, 0, len(p.Steps))
		for i := range p.Steps {
			s := &p.Steps[i]
			r.Steps = append(r.Steps, stepRef{
				From:    b.token(s.From),
				To:      b.token(s.To),
				Via:     string(s.Via),
				Actions: s.Actions,
				Note:    b.scrub(s.Note),
			})
		}
	}
	return r
}

func safeAttrsOf(attrs map[string]string) map[string]string {
	if len(attrs) == 0 {
		return nil
	}
	var out map[string]string
	for _, k := range safeAttrs {
		v, ok := attrs[k]
		// Only booleans pass. The allowlisted keys are booleans by collector
		// convention; a value that is not one means the convention changed, and
		// the safe reading of that is "unknown", not "send it and hope".
		if !ok || (v != "true" && v != "false") {
			continue
		}
		if out == nil {
			out = make(map[string]string, len(safeAttrs))
		}
		out[k] = v
	}
	return out
}

// buildScrubber assembles the free-text replacement table.
//
// pseudonym.Redact masks account IDs and addresses, which is not enough on its
// own: a finding title reads "Bucket acme-prod-exports allows public read", and
// the bucket name identifies the customer as surely as the ARN does. So every
// identifier this scan knows about — node IDs, node names, container images,
// finding resources, path endpoints — is replaced by the token of the resource
// it belongs to, which also keeps prose and identifier fields talking about the
// same tokens.
func (b *builder) buildScrubber() {
	literals := make(map[string]string)
	add := func(value, replacement string) {
		if len(value) < minLiteralLen || value == wildcard || value == graph.Internet {
			return
		}
		if _, ok := literals[value]; ok {
			return
		}
		literals[value] = replacement
	}

	// Nodes are visited in identifier order so that when two resources share a
	// name, the token that name maps to is always the same one.
	nodeIDs := make([]string, 0, b.g.NodeCount())
	for n := range b.g.Nodes() {
		nodeIDs = append(nodeIDs, n.ID)
	}
	slices.Sort(nodeIDs)
	for _, id := range nodeIDs {
		n, ok := b.g.Node(id)
		if !ok {
			continue
		}
		tok := b.token(id)
		add(id, tok)
		// A name maps to its resource's token, not to a token of its own, so
		// "bucket res-ab12 is public" lines up with the resources list.
		add(n.Name, tok)
		if img := n.Attrs[imageAttr]; img != "" {
			add(img, b.token(img))
		}
	}
	for _, id := range sortedKeys(b.findingsBy) {
		add(id, b.token(id))
	}
	for _, id := range sortedKeys(b.matchesBy) {
		add(id, b.token(id))
	}
	for _, id := range sortedKeys(b.pathsBy) {
		add(id, b.token(id))
	}

	// strings.Replacer prefers the earliest matching pattern at each position,
	// so the longest literals must come first: otherwise a bucket name would
	// match inside its own ARN and leave the account ID and region around it.
	values := sortedKeys(literals)
	slices.SortStableFunc(values, func(x, y string) int { return len(y) - len(x) })
	pairs := make([]string, 0, 2*len(values))
	for _, v := range values {
		pairs = append(pairs, v, literals[v])
	}
	b.scrubber = strings.NewReplacer(pairs...)
}

// scrub makes free text safe to send: known identifiers become tokens, then
// whatever account IDs and addresses remain are masked.
func (b *builder) scrub(s string) string {
	if s == "" {
		return ""
	}
	return b.m.Redact(b.scrubber.Replace(s))
}

// shrink records what a render is allowed to include. It exists so the budget
// pass is a pure function of (unit, shrink): dropping content and measuring
// again never rebuilds a scrubbed string.
type shrink struct {
	findings  int   // findings kept, from the front of the severity-ordered list
	evidence  []int // per match, evidence lines kept
	contextTo int   // deepest hop of evidence-free context still included
	marked    bool  // emit "truncated": true
}

// serialize renders the unit and enforces the per-unit token budget
// (docs/03 §2 step 4).
//
// The ladder is deliberately least-valuable-first: the lowest-severity findings
// go first (the severity vector still reports them), then rule-match evidence
// lines, and only as a last resort the evidence-free graph context — an entry
// with a thousand grant edges is the one shape that can blow the budget on
// structure alone. Rule matches and escalation paths are never dropped: they
// are the verdict the unit exists to explain, and a unit without them would ask
// the model about nothing.
func (b *builder) serialize(u *unit) json.RawMessage {
	s := shrink{findings: len(u.findings), contextTo: maxHops}
	s.evidence = make([]int, len(u.matches))
	for i := range u.matches {
		s.evidence[i] = len(u.matches[i].Evidence)
	}

	budget := b.opts.MaxTokensPerUnit * bytesPerToken
	raw := u.render(&s)
	if len(raw) <= budget || !u.canShrink(&s) {
		return raw
	}
	// Mark before measuring again: a unit that fits only because it hid the
	// fact that it was cut is exactly the silent partial picture the marker
	// exists to prevent, so the marker's own bytes are inside the budget.
	s.marked = true
	raw = u.render(&s)

	for len(raw) > budget && s.findings > 0 {
		s.findings -= u.findingDrop(s.findings, len(raw)-budget)
		raw = u.render(&s)
	}
	for len(raw) > budget && s.trimEvidence(u, len(raw)-budget) {
		raw = u.render(&s)
	}
	for len(raw) > budget && s.contextTo >= 0 {
		s.contextTo--
		raw = u.render(&s)
	}
	return raw
}

func (u *unit) canShrink(s *shrink) bool {
	if s.findings > 0 {
		return true
	}
	for _, n := range s.evidence {
		if n > 0 {
			return true
		}
	}
	for i := range u.members {
		if !u.essential[i] {
			return true
		}
	}
	return false
}

// findingDrop returns how many findings to cut from the tail to shed at least
// excess bytes. Sizes come from serializing each finding once, so a unit that
// is far over budget converges in one or two renders instead of one render per
// dropped finding.
func (u *unit) findingDrop(kept, excess int) int {
	if u.findingSizes == nil {
		u.findingSizes = make([]int, len(u.findings))
		for i := range u.findings {
			// +1 for the comma that goes away with the element.
			u.findingSizes[i] = len(marshal(&u.findings[i])) + 1
		}
	}
	freed, n := 0, 0
	for i := kept - 1; i >= 0 && freed < excess; i-- {
		freed += u.findingSizes[i]
		n++
	}
	return max(n, 1)
}

// trimEvidence removes evidence lines from the end of the last match that still
// has any, which is the lowest-severity match by the unit's own ordering, and
// reports whether anything was removed.
func (s *shrink) trimEvidence(u *unit, excess int) bool {
	freed := 0
	for i := len(s.evidence) - 1; i >= 0; i-- {
		for s.evidence[i] > 0 && freed < excess {
			s.evidence[i]--
			// +3 for the quotes and the comma.
			freed += len(u.matches[i].Evidence[s.evidence[i]]) + 3
		}
		if freed >= excess {
			return true
		}
	}
	return freed > 0
}

// render builds the payload the shrink state describes. Everything in it was
// pseudonymized once, in assemble.
func (u *unit) render(s *shrink) json.RawMessage {
	p := payload{
		Unit:           u.id,
		Entry:          u.entry,
		Severity:       u.worst.String(),
		SeverityVector: u.vector,
		Findings:       u.findings[:s.findings],
		Paths:          u.paths,
		Truncated:      s.marked,
	}

	// The map is allocated only when the last rung of the ladder has been
	// reached, which is the rare case; every other render walks the members
	// once and copies the prepared slices.
	var dropped map[string]bool
	if s.contextTo < maxHops {
		dropped = make(map[string]bool)
	}
	p.Resources = make([]resourceRef, 0, len(u.members))
	for i := range u.members {
		if dropped != nil && !u.essential[i] && u.depths[i] > s.contextTo {
			dropped[u.members[i].ID] = true
			continue
		}
		p.Resources = append(p.Resources, u.members[i])
	}
	if len(dropped) == 0 {
		p.ResourceTypes = u.types
		p.Edges = u.edges
	} else {
		// Types and edges are recomputed rather than filtered lazily: an edge
		// to a resource the unit no longer describes would be a dangling
		// reference, and a type list is small enough that rebuilding it is
		// cheaper than tracking provenance.
		p.ResourceTypes = keptTypes(u.entry.Type, p.Resources)
		p.Edges = make([]edgeRef, 0, len(u.edges))
		for i := range u.edges {
			if dropped[u.edges[i].From] || dropped[u.edges[i].To] {
				continue
			}
			p.Edges = append(p.Edges, u.edges[i])
		}
	}

	if len(u.matches) > 0 {
		p.Matches = make([]matchRef, len(u.matches))
		copy(p.Matches, u.matches)
		for i := range p.Matches {
			p.Matches[i].Evidence = u.matches[i].Evidence[:s.evidence[i]]
		}
	}
	return marshal(&p)
}

func keptTypes(entryType string, kept []resourceRef) []string {
	types := make([]string, 0, len(kept)+1)
	if entryType != "" {
		types = append(types, entryType)
	}
	for i := range kept {
		if kept[i].Type != "" {
			types = append(types, kept[i].Type)
		}
	}
	slices.Sort(types)
	return slices.Compact(types)
}

func marshal(v any) json.RawMessage {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// HTML escaping would turn every & and < in a scanner's description into a
	// six-byte \u escape: more tokens for the same text, and unreadable in a
	// prompt. Nothing here is ever embedded in a web page.
	enc.SetEscapeHTML(false)
	// The error is unreachable: the payload is strings, ints, bools and slices
	// of those throughout, and encoding/json cannot fail on that shape.
	// Ignoring it beats panicking inside the autopilot loop.
	_ = enc.Encode(v)
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}
