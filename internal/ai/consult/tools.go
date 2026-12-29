package consult

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/report"
)

const (
	// maxObservationBytes caps one tool result. It is a token budget, not a
	// memory bound: a hundred-finding scan serialized whole would cost more
	// input tokens on every remaining step of the loop than the answer is
	// worth. The cut is always announced, because a model that silently
	// received half a list would answer confidently about the half it saw.
	maxObservationBytes = 6 << 10
	// maxFindings is how many findings one findings call returns. The
	// observation states the total that matched, so the model can narrow.
	maxFindings = 20
	// maxScanList is how many recent scans scan_list returns.
	maxScanList = 10
	// maxDescriptionRunes bounds one finding's prose inside a list. The full
	// text is in the console, which is where the user reads it.
	maxDescriptionRunes = 280
)

// session is the state one question accumulates: the reports it has loaded, the
// identifiers it has pseudonymized, and the scan it defaults to.
type session struct {
	opts     Options
	scrubber *scrubber
	// reports caches by scan id. The model routinely calls scan_report and then
	// combination_detail on the same scan, and the second call must not re-read
	// the database or re-derive a token table.
	reports map[int64]*report.Report
	// newest is the resolved newest scan id, 0 until something needed it.
	newest int64
	// calls remembers every (tool, args) already answered in this conversation,
	// so a repeated question costs a step but not a second read. See call.
	calls map[string]string
}

func newSession(opts Options) *session {
	return &session{
		opts:     opts,
		scrubber: newScrubber(opts.Mapper),
		reports:  make(map[int64]*report.Report),
	}
}

// tool is one read-only capability, as both a prompt line and a Go function.
// There is no write tool and no place to add one: everything that changes state
// travels as an Action a human confirms.
type tool struct {
	name string
	// args is the JSON-schema fragment for this tool's arguments, stated in the
	// prompt so the model does not have to guess field names.
	args string
	desc string
	run  func(ctx context.Context, s *session, a toolArgs) (any, string, error)
}

// readTools is the whole vocabulary. The order is the order the prompt lists
// them in — broadest first, which is the order a question is usually answered
// in.
var readTools = []tool{
	{
		name: "scan_list",
		args: `{}`,
		desc: "recent scans: id, target, when they ran, finding count and severity counts.",
		run:  runScanList,
	},
	{
		name: "scan_report",
		args: `{"scan_id":{"type":"integer"}}`,
		desc: "one scan's headline: severity counts, every toxic combination's title, rule and index, how many escalation paths, and any scanner errors.",
		run:  runScanReport,
	},
	{
		name: "combination_detail",
		args: `{"scan_id":{"type":"integer"},"index":{"type":"integer"}}`,
		desc: "one toxic combination in full, by its index from scan_report: description, remediation, resources and evidence.",
		run:  runCombinationDetail,
	},
	{
		name: "attack_paths",
		args: `{"scan_id":{"type":"integer"}}`,
		desc: "the privilege-escalation paths: technique, principal, target, hop count and each hop's action.",
		run:  runAttackPaths,
	},
	{
		name: "findings",
		args: `{"scan_id":{"type":"integer"},"severity":{"type":"string"},"query":{"type":"string"},"limit":{"type":"integer"}}`,
		desc: "raw scanner findings, optionally filtered by severity or by a substring of the title, rule, type or resource.",
		run:  runFindings,
	},
	{
		name: "rules_list",
		args: `{}`,
		desc: "the toxic-combination rules osprey ships: id, title, severity.",
		run:  runRulesList,
	},
	{
		name: "ai_reviews",
		args: `{"scan_id":{"type":"integer"}}`,
		desc: "what a previous AI review of a scan concluded, and what it cost.",
		run:  runAIReviews,
	},
}

func lookupTool(name string) *tool {
	for i := range readTools {
		if readTools[i].name == name {
			return &readTools[i]
		}
	}
	return nil
}

func toolNames() string {
	names := make([]string, 0, len(readTools))
	for i := range readTools {
		names = append(names, readTools[i].name)
	}
	return strings.Join(names, ", ")
}

// toolArgs is the union of every tool's arguments. One struct rather than one
// per tool because decoding happens once, in call, so a model that puts
// "severity" on scan_report is told which tool rejected it.
//
// Every field is a pointer: these values were written by a model that was
// reading attacker-influenceable text, and "absent" has to be distinguishable
// from "zero" before any of them can be validated.
type toolArgs struct {
	ScanID   *int64  `json:"scan_id"`
	Index    *int    `json:"index"`
	Severity *string `json:"severity"`
	Query    *string `json:"query"`
	Limit    *int    `json:"limit"`
}

// call runs one tool the model named and returns the step to show the user and
// the observation to feed back.
//
// Nothing here fails the request. An unknown tool, malformed args or a database
// error are all things the model can react to — by calling something else, or by
// telling the user it could not look — and turning any of them into a failed
// request would replace a usable answer with a 500.
func (s *session) call(ctx context.Context, c *toolCall) (Step, string) {
	name := strings.TrimSpace(c.Tool)
	t := lookupTool(name)
	if t == nil {
		return Step{Tool: name, Summary: "not a tool osprey has"},
			s.failure(name, fmt.Sprintf("%q is not a tool osprey has; call one of: %s", name, toolNames()))
	}

	args, err := decodeArgs(c.Args)
	if err != nil {
		return Step{Tool: name, Summary: "bad arguments"}, s.failure(name, err.Error())
	}

	// A small model will happily ask the same question four times and spend the
	// whole step budget doing it - observed on a 1.5B local model, which called
	// ai_reviews four times out of six steps and then answered from nothing.
	// The result cannot have changed: nothing in this loop writes. So the
	// second identical call is answered from what it already saw, with an
	// instruction to move on, and the step is still charged so a model that
	// ignores that cannot loop for free.
	fingerprint := name + string(bytes.TrimSpace(c.Args))
	if prior, seen := s.calls[fingerprint]; seen {
		return Step{Tool: name, Summary: "already asked; same answer"},
			s.observe(repeatNote{
				Tool: name,
				Note: "you already called this with these arguments in this conversation; " +
					"nothing here changes between calls, so call a different tool or answer now",
				Previously: prior,
			})
	}

	obs, summary, err := t.run(ctx, s, args)
	if err != nil {
		return Step{Tool: name, Summary: err.Error()}, s.failure(name, err.Error())
	}
	if s.calls == nil {
		s.calls = make(map[string]string, 4)
	}
	s.calls[fingerprint] = summary
	return Step{Tool: name, Summary: summary}, s.observe(obs)
}

// repeatNote is what a repeated call observes instead of a second read.
type repeatNote struct {
	Tool       string `json:"tool"`
	Note       string `json:"note"`
	Previously string `json:"previously"`
}

// finish maps pseudonyms back to real names in everything the user reads. It is
// the last thing Answer does, once the provider is out of the picture.
func (s *session) finish(r Reply) Reply {
	r.Text = s.scrubber.restore(r.Text)
	for i := range r.Steps {
		r.Steps[i].Summary = s.scrubber.restore(r.Steps[i].Summary)
	}
	if r.Action != nil {
		action := *r.Action
		action.Label = s.scrubber.restore(action.Label)
		r.Action = &action
	}
	return r
}

func decodeArgs(raw json.RawMessage) (toolArgs, error) {
	var a toolArgs
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return a, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, fmt.Errorf("args are not the declared shape: %v; the only fields are scan_id, index, severity, query and limit", err)
	}
	return a, nil
}

// observe serializes a tool result for the model.
//
// The result was already pseudonymized field by field as it was built; the
// scrub here is the backstop that makes the privacy contract a property of one
// function rather than of every tool remembering to apply it. Both passes are
// idempotent — a token contains neither an identifier, an account ID nor an
// address — so running them twice costs a copy and nothing else.
func (s *session) observe(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return `{"error":"osprey could not serialize this observation"}`
	}
	return clipBytes(s.scrubber.scrub(string(raw)))
}

func (s *session) failure(tool, msg string) string {
	return s.observe(struct {
		Tool  string `json:"tool"`
		Error string `json:"error"`
	}{tool, msg})
}

// clipBytes enforces the observation budget on a rune boundary, and says that
// it did.
func clipBytes(s string) string {
	if len(s) <= maxObservationBytes {
		return s
	}
	cut := maxObservationBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + fmt.Sprintf("… [truncated: this observation exceeded %d bytes. Narrow it with scan_id, severity, query or limit.]", maxObservationBytes)
}

// scan resolves which scan a call is about: the argument, then the scan the user
// has open, then the newest stored one.
func (s *session) scan(ctx context.Context, arg *int64) (int64, error) {
	if arg != nil {
		if *arg <= 0 {
			return 0, fmt.Errorf("scan_id %d is not a scan id", *arg)
		}
		return *arg, nil
	}
	if s.opts.ScanID > 0 {
		return s.opts.ScanID, nil
	}
	if s.newest > 0 {
		return s.newest, nil
	}
	list, err := s.opts.Reports.List(ctx, 1)
	if err != nil {
		return 0, fmt.Errorf("could not list scans: %v", err)
	}
	if len(list) == 0 {
		return 0, errors.New("this osprey has no stored scans yet, so there is nothing to read")
	}
	s.newest = list[0].ID
	return s.newest, nil
}

// report loads one scan, registering its identifiers with the scrubber so that
// every later string about this scan — prose included — talks about tokens.
func (s *session) report(ctx context.Context, scanID int64) (*report.Report, error) {
	if r, ok := s.reports[scanID]; ok {
		return r, nil
	}
	r, err := s.opts.Reports.Report(ctx, scanID)
	if err != nil {
		return nil, fmt.Errorf("could not read scan %d: %v", scanID, err)
	}
	s.scrubber.registerReport(&r)
	s.reports[scanID] = &r
	return &r, nil
}

// The observation shapes below are deliberately separate from the report's own
// types: a field added to report.Report has to be considered here before it can
// reach a provider, rather than arriving in the prompt by default.

type scanRow struct {
	ID       int64          `json:"id"`
	Target   string         `json:"target"`
	Started  string         `json:"started_at,omitempty"`
	Findings int            `json:"findings"`
	Counts   map[string]int `json:"counts,omitempty"`
	Partial  bool           `json:"partial,omitempty"`
}

func runScanList(ctx context.Context, s *session, _ toolArgs) (any, string, error) {
	list, err := s.opts.Reports.List(ctx, maxScanList)
	if err != nil {
		return nil, "", fmt.Errorf("could not list scans: %v", err)
	}
	rows := make([]scanRow, 0, len(list))
	for _, sum := range list {
		rows = append(rows, scanRow{
			ID:       sum.ID,
			Target:   s.scrubber.scrub(sum.Target),
			Started:  sum.StartedAt,
			Findings: sum.Total,
			Counts:   sum.CountsByName,
			Partial:  sum.Partial,
		})
	}
	// The list is newest first, so this also answers the next tool's default.
	if len(rows) > 0 && s.newest == 0 {
		s.newest = rows[0].ID
	}

	obs := struct {
		Scans []scanRow `json:"scans"`
	}{rows}
	return obs, fmt.Sprintf("listed %d recent scan(s)", len(rows)), nil
}

type comboHead struct {
	Index     int    `json:"index"`
	RuleID    string `json:"rule_id"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Resources int    `json:"resources"`
}

func runScanReport(ctx context.Context, s *session, a toolArgs) (any, string, error) {
	scanID, err := s.scan(ctx, a.ScanID)
	if err != nil {
		return nil, "", err
	}
	r, err := s.report(ctx, scanID)
	if err != nil {
		return nil, "", err
	}

	combos := make([]comboHead, 0, len(r.Combinations))
	for i := range r.Combinations {
		c := &r.Combinations[i]
		combos = append(combos, comboHead{
			Index:     i,
			RuleID:    c.RuleID,
			Title:     s.scrubber.scrub(c.Title),
			Severity:  c.Severity.String(),
			Resources: len(c.Resources),
		})
	}
	errs := make([]string, 0, len(r.Errors))
	for _, e := range r.Errors {
		errs = append(errs, s.scrubber.scrub(fmt.Sprintf("%s/%s: %s", e.Scanner, e.Stage, e.Err)))
	}

	obs := struct {
		ScanID       int64          `json:"scan_id"`
		Target       string         `json:"target"`
		GeneratedAt  string         `json:"generated_at,omitempty"`
		Partial      bool           `json:"partial,omitempty"`
		Findings     int            `json:"findings"`
		Severity     map[string]int `json:"severity,omitempty"`
		Combinations []comboHead    `json:"combinations"`
		AttackPaths  int            `json:"attack_paths"`
		Errors       []string       `json:"scanner_errors,omitempty"`
	}{
		ScanID:       scanID,
		Target:       s.scrubber.scrub(r.Target),
		GeneratedAt:  formatTime(r.GeneratedAt),
		Partial:      r.Partial,
		Findings:     len(r.Findings),
		Severity:     severityCounts(r.Findings),
		Combinations: combos,
		AttackPaths:  len(r.Paths),
		Errors:       errs,
	}
	summary := fmt.Sprintf("scan %d: %d finding(s), %d combination(s), %d attack path(s)",
		scanID, len(r.Findings), len(r.Combinations), len(r.Paths))
	return obs, summary, nil
}

func runCombinationDetail(ctx context.Context, s *session, a toolArgs) (any, string, error) {
	scanID, err := s.scan(ctx, a.ScanID)
	if err != nil {
		return nil, "", err
	}
	if a.Index == nil {
		return nil, "", errors.New("index is required: it is the combination's index from scan_report")
	}
	r, err := s.report(ctx, scanID)
	if err != nil {
		return nil, "", err
	}
	idx := *a.Index
	if idx < 0 || idx >= len(r.Combinations) {
		return nil, "", fmt.Errorf("scan %d has %d combination(s), so index %d does not exist", scanID, len(r.Combinations), idx)
	}
	c := &r.Combinations[idx]

	resources := make([]string, 0, len(c.Resources))
	for _, id := range c.Resources {
		resources = append(resources, s.scrubber.token(id))
	}
	evidence := make([]string, 0, len(c.Evidence))
	for _, e := range c.Evidence {
		evidence = append(evidence, s.scrubber.scrub(e))
	}

	obs := struct {
		ScanID      int64    `json:"scan_id"`
		Index       int      `json:"index"`
		RuleID      string   `json:"rule_id"`
		Title       string   `json:"title"`
		Severity    string   `json:"severity"`
		Description string   `json:"description,omitempty"`
		Remediation string   `json:"remediation,omitempty"`
		Resources   []string `json:"resources"`
		Evidence    []string `json:"evidence,omitempty"`
	}{
		ScanID:      scanID,
		Index:       idx,
		RuleID:      c.RuleID,
		Title:       s.scrubber.scrub(c.Title),
		Severity:    c.Severity.String(),
		Description: s.scrubber.scrub(c.Description),
		Remediation: s.scrubber.scrub(c.Remediation),
		Resources:   resources,
		Evidence:    evidence,
	}
	return obs, fmt.Sprintf("read combination %d of scan %d (%s)", idx, scanID, c.RuleID), nil
}

type pathRow struct {
	TechniqueID string   `json:"technique_id"`
	Technique   string   `json:"technique"`
	Severity    string   `json:"severity"`
	Principal   string   `json:"principal"`
	Target      string   `json:"target"`
	Hops        int      `json:"hops"`
	Steps       []string `json:"steps,omitempty"`
}

func runAttackPaths(ctx context.Context, s *session, a toolArgs) (any, string, error) {
	scanID, err := s.scan(ctx, a.ScanID)
	if err != nil {
		return nil, "", err
	}
	r, err := s.report(ctx, scanID)
	if err != nil {
		return nil, "", err
	}

	rows := make([]pathRow, 0, len(r.Paths))
	for i := range r.Paths {
		p := &r.Paths[i]
		steps := make([]string, 0, len(p.Steps))
		for _, hop := range p.Steps {
			steps = append(steps, s.scrubber.scrub(hop))
		}
		rows = append(rows, pathRow{
			TechniqueID: p.TechniqueID,
			Technique:   s.scrubber.scrub(p.Technique),
			Severity:    p.Severity.String(),
			Principal:   s.scrubber.token(p.Principal),
			Target:      s.scrubber.token(p.Target),
			Hops:        len(p.Steps),
			Steps:       steps,
		})
	}

	obs := struct {
		ScanID int64     `json:"scan_id"`
		Paths  []pathRow `json:"attack_paths"`
	}{scanID, rows}
	return obs, fmt.Sprintf("read %d attack path(s) of scan %d", len(rows), scanID), nil
}

type findingRow struct {
	RuleID      string `json:"rule_id"`
	Source      string `json:"source"`
	Severity    string `json:"severity"`
	Resource    string `json:"resource"`
	Type        string `json:"resource_type,omitempty"`
	Region      string `json:"region,omitempty"`
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
}

func runFindings(ctx context.Context, s *session, a toolArgs) (any, string, error) {
	scanID, err := s.scan(ctx, a.ScanID)
	if err != nil {
		return nil, "", err
	}

	limit := maxFindings
	if a.Limit != nil {
		if *a.Limit < 1 {
			return nil, "", fmt.Errorf("limit %d is not a count; ask for between 1 and %d", *a.Limit, maxFindings)
		}
		limit = min(*a.Limit, maxFindings)
	}

	// SeverityUnknown doubles as "no filter": it is what an unfiltered question
	// means, and ParseSeverity already reports an unrecognized name as unknown.
	want := model.SeverityUnknown
	if name := strings.TrimSpace(deref(a.Severity)); name != "" {
		want = model.ParseSeverity(name)
		if !want.Valid() {
			return nil, "", fmt.Errorf("severity %q is not one of critical, high, medium, low, info", name)
		}
	}
	query := strings.ToLower(strings.TrimSpace(deref(a.Query)))

	r, err := s.report(ctx, scanID)
	if err != nil {
		return nil, "", err
	}

	matched := 0
	rows := make([]findingRow, 0, min(limit, len(r.Findings)))
	for i := range r.Findings {
		f := &r.Findings[i]
		if want != model.SeverityUnknown && f.Severity != want {
			continue
		}
		resource := s.scrubber.token(f.ResourceARN)
		if query != "" && !matchesFinding(f, resource, query) {
			continue
		}
		// Counting every match and returning only a page is what lets the model
		// tell "there are three of these" from "there are three hundred"
		// without being charged for three hundred.
		matched++
		if len(rows) >= limit {
			continue
		}
		rows = append(rows, findingRow{
			RuleID:      f.RuleID,
			Source:      string(f.Source),
			Severity:    f.Severity.String(),
			Resource:    resource,
			Type:        f.ResourceType,
			Region:      f.Region,
			Title:       s.scrubber.scrub(f.Title),
			Description: clip(s.scrubber.scrub(f.Description), maxDescriptionRunes),
		})
	}

	obs := struct {
		ScanID   int64        `json:"scan_id"`
		Matched  int          `json:"matched"`
		Shown    int          `json:"shown"`
		Findings []findingRow `json:"findings"`
	}{scanID, matched, len(rows), rows}
	return obs, fmt.Sprintf("read %d of %d matching finding(s) in scan %d", len(rows), matched, scanID), nil
}

// matchesFinding tests the query against both the real text and the token the
// resource is sent as, because the model only ever saw the token while the user
// only ever typed the real name.
func matchesFinding(f *model.Finding, token, query string) bool {
	fields := [...]string{f.RuleID, f.Title, f.Description, f.ResourceType, f.ResourceARN, token}
	for _, field := range fields {
		if strings.Contains(strings.ToLower(field), query) {
			return true
		}
	}
	return false
}

// runRulesList needs no scan and no scrubbing: a rule id and title are osprey's
// own vocabulary, shipped in the binary, and identify nobody.
func runRulesList(_ context.Context, s *session, _ toolArgs) (any, string, error) {
	type ruleRow struct {
		ID       string `json:"id"`
		Title    string `json:"title"`
		Severity string `json:"severity"`
	}
	rows := make([]ruleRow, 0, len(s.opts.Rules))
	for i := range s.opts.Rules {
		r := &s.opts.Rules[i]
		rows = append(rows, ruleRow{ID: r.ID, Title: r.Title, Severity: r.Severity.Severity().String()})
	}

	obs := struct {
		Rules []ruleRow `json:"rules"`
	}{rows}
	return obs, fmt.Sprintf("listed %d built-in rule(s)", len(rows)), nil
}

func runAIReviews(ctx context.Context, s *session, a toolArgs) (any, string, error) {
	scanID, err := s.scan(ctx, a.ScanID)
	if err != nil {
		return nil, "", err
	}
	reviews, err := s.opts.Reports.Reviews(ctx, scanID)
	if err != nil {
		return nil, "", fmt.Errorf("could not read the reviews of scan %d: %v", scanID, err)
	}

	type reviewRow struct {
		Account      string          `json:"account"`
		Model        string          `json:"model"`
		CreatedAt    string          `json:"created_at,omitempty"`
		Units        int             `json:"units"`
		InputTokens  int             `json:"input_tokens"`
		OutputTokens int             `json:"output_tokens"`
		Verdict      json.RawMessage `json:"verdict,omitempty"`
		Error        string          `json:"error,omitempty"`
	}
	rows := make([]reviewRow, 0, len(reviews))
	for i := range reviews {
		rv := &reviews[i]
		rows = append(rows, reviewRow{
			Account:   rv.AccountName,
			Model:     rv.Model,
			CreatedAt: formatTime(rv.CreatedAt),
			Units:     rv.UnitCount,
			// A verdict was produced from a pseudonymized prompt, so it already
			// speaks in tokens; observe's backstop covers the rest.
			Verdict:      rv.Verdict,
			InputTokens:  rv.InputTokens,
			OutputTokens: rv.OutputTokens,
			Error:        s.scrubber.scrub(rv.Error),
		})
	}

	obs := struct {
		ScanID  int64       `json:"scan_id"`
		Reviews []reviewRow `json:"reviews"`
	}{scanID, rows}
	return obs, fmt.Sprintf("read %d AI review(s) of scan %d", len(rows), scanID), nil
}

func severityCounts(findings []model.Finding) map[string]int {
	if len(findings) == 0 {
		return nil
	}
	counts := make(map[string]int, 5)
	for i := range findings {
		counts[findings[i].Severity.String()]++
	}
	return counts
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// clip bounds prose and marks the cut, so a model reading a truncated
// description does not take the last clause for the end of the sentence.
func clip(s string, limit int) string {
	out := truncateRunes(s, limit)
	if len(out) < len(s) {
		return out + "…"
	}
	return out
}
