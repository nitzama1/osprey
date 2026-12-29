package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/engine"
	"github.com/nitzama1/osprey/internal/entitle"
	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/report"
	"github.com/nitzama1/osprey/internal/rules"
	"github.com/nitzama1/osprey/internal/store"
)

// maxGraphNodes caps what the graph endpoint will serialize. A browser laying
// out a force-directed graph falls over long before an AWS account runs out of
// nodes, so the server truncates deterministically and says so, rather than
// shipping a payload the client cannot draw.
const maxGraphNodes = 1500

// severityNames is the exact severity vocabulary the API and the SPA share.
// The list is fixed so every histogram carries all six keys, including zeroes.
var severityNames = []string{"critical", "high", "medium", "low", "info", "unknown"}

// GET /api/health
//
// The X-Osprey header identifies this server to a second launch of the desktop
// app, which probes the loopback port window to decide whether a console is
// already running. A 200 from some other service on 7777 must not be mistaken
// for osprey and handed the user's window.
//
// The entitlement rides along so the console can draw a trial banner on its
// first paint instead of waiting for a second round trip. Resolve, not Begin: a
// liveness probe is not a use of the product.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Osprey", s.version)
	// A failed entitlement read must not fail the probe: that second desktop
	// launch would then open a duplicate window over a console that is running
	// perfectly well. The zero Status leaves state empty, which the console
	// reads as "unknown" and renders as no banner at all.
	status, _ := s.entitlement(r.Context())
	writeJSON(w, http.StatusOK, struct {
		Status  string `json:"status"`
		Version string `json:"version"`
		// Licensed still means exactly one thing: a token that verified.
		Licensed bool          `json:"licensed"`
		State    entitle.State `json:"state"`
		DaysLeft int           `json:"days_left"`
	}{
		Status:   "ok",
		Version:  s.version,
		Licensed: status.Licensed,
		State:    status.State,
		DaysLeft: status.DaysLeft,
	})
}

// GET /api/profiles
func (s *Server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	profiles, err := awsProfiles()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Profiles []string `json:"profiles"`
		Regions  []string `json:"regions"`
	}{
		Profiles: profiles,
		Regions:  awsRegions(),
	})
}

// GET /api/scans
func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request) {
	summaries, err := s.store.ListScans(r.Context(), 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range summaries {
		fillCounts(&summaries[i])
	}
	if summaries == nil {
		summaries = []store.ScanSummary{}
	}
	writeJSON(w, http.StatusOK, struct {
		Scans []store.ScanSummary `json:"scans"`
	}{Scans: summaries})
}

// GET /api/scans/{id}
//
// One summary, for a scan the list may not carry. ListScans returns the newest
// hundred, so a bookmark or a shared link to an older scan cannot be resolved
// there — and a client that treats absence from that list as absence from the
// database tells the user their scan is gone while the report endpoint serves
// it perfectly well. store.ScanByID is deliberately not limited.
func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	id, ok := scanIDParam(w, r)
	if !ok {
		return
	}
	summary, found, err := s.store.ScanByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, fmt.Sprintf("scan %d not found", id))
		return
	}
	fillCounts(&summary)
	writeJSON(w, http.StatusOK, summary)
}

// fillCounts materializes the zero-count severities the store omits. A client
// drawing a histogram should never have to distinguish "no criticals" from
// "the server forgot to mention criticals".
func fillCounts(sum *store.ScanSummary) {
	if sum.CountsByName == nil {
		sum.CountsByName = make(map[string]int, len(severityNames))
	}
	for _, name := range severityNames {
		if _, ok := sum.CountsByName[name]; !ok {
			sum.CountsByName[name] = 0
		}
	}
}

// GET /api/scans/{id}/report
//
// The body is exactly what `osprey report --format json` writes: the same
// analysis, rendered by report.WriteJSON. There is no second serialization to
// drift from the first — a GUI that disagreed with the CLI's export about a
// finding would make both untrustworthy.
func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	id, ok := scanIDParam(w, r)
	if !ok {
		return
	}
	rep, ok := s.buildReport(w, r, id)
	if !ok {
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	// A write error here means the client hung up; the status line is already
	// sent, so there is nothing left to report to anyone.
	_ = report.WriteJSON(w, rep)
}

// errScanNotFound reports that no scan carries the requested ID. It is a
// sentinel rather than a formatted error so callers other than an HTTP handler
// — the AI consult loop asks for reports too — can tell "no such scan" from a
// database failure and answer in their own vocabulary.
var errScanNotFound = errors.New("scan not found")

// buildReport is the HTTP wrapper over reportFor: it turns the sentinel into a
// 404 and everything else into a 500. The boolean is false when a response has
// already been written.
func (s *Server) buildReport(w http.ResponseWriter, r *http.Request, id int64) (report.Report, bool) {
	rep, err := s.reportFor(r.Context(), id)
	switch {
	case errors.Is(err, errScanNotFound):
		writeError(w, http.StatusNotFound, fmt.Sprintf("scan %d not found", id))
		return report.Report{}, false
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
		return report.Report{}, false
	}
	return rep, true
}

// reportFor re-runs the deterministic pipeline over stored data. Re-analyzing
// rather than persisting a rendered report is deliberate: a rule fix ships in
// the binary and must improve every scan already on disk, without a rescan.
func (s *Server) reportFor(ctx context.Context, id int64) (report.Report, error) {
	summary, found, err := s.store.ScanByID(ctx, id)
	if err != nil {
		return report.Report{}, err
	}
	if !found {
		return report.Report{}, errScanNotFound
	}

	findings, err := s.store.FindingsForScan(ctx, id)
	if err != nil {
		return report.Report{}, err
	}
	scanErrors, err := s.store.ErrorsForScan(ctx, id)
	if err != nil {
		return report.Report{}, err
	}
	stored, err := s.store.LoadGraph(ctx, id)
	if err != nil {
		return report.Report{}, err
	}
	ruleEngine, err := rules.Builtin()
	if err != nil {
		return report.Report{}, fmt.Errorf("load built-in rules: %w", err)
	}

	out := engine.Analyze(engine.Input{
		Target:     summary.Target,
		Findings:   findings,
		Graph:      stored,
		Partial:    summary.Partial,
		Errors:     scanErrors,
		StartedAt:  parseStoredTime(summary.StartedAt),
		FinishedAt: parseStoredTime(summary.FinishedAt),
	}, ruleEngine)

	// No console view reads a finding's raw upstream record — web/src/api.ts
	// does not even declare the field — and this endpoint is the single fetch
	// behind the dashboard, the findings table, the paths and the combination
	// views, re-fetched on every scan switch. On a Prowler-heavy scan those
	// blobs are most of the body. Dropped here for the same reason
	// projectGraph withholds node attributes, and dropped rather than never
	// loaded because the rule engine above is allowed to read them.
	// `osprey report --format json` keeps them: an export is for archiving.
	for i := range out.Result.Findings {
		out.Result.Findings[i].Raw = nil
	}

	return engine.ToReport(out, report.Report{
		Tool: "osprey",
		// The binary is the authority the report is claiming: the rules that
		// decided every verdict below are compiled into this build, so a
		// customer keeping the file — or attaching it to an audit — has to be
		// able to say which one produced it. Left unset, the HTML header
		// rendered "Tool version —" and the JSON export shipped an empty
		// string under a schema consumers are told to pin on.
		Version: s.version,
		Target:  summary.Target,
	}), nil
}

// parseStoredTime decodes a timestamp the store wrote. An unparseable value
// yields the zero time rather than an error: a malformed clock reading must not
// deny the user their findings.
func parseStoredTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// graphNode and graphEdge are the projection the SPA renders: identity and
// relationship only. Node attributes are withheld because a graph view has no
// use for them and they are the widest part of the payload.
type graphNode struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Region string `json:"region"`
}

type graphEdge struct {
	From    string   `json:"from"`
	To      string   `json:"to"`
	Kind    string   `json:"kind"`
	Actions []string `json:"actions"`
}

type graphResponse struct {
	Nodes      []graphNode `json:"nodes"`
	Edges      []graphEdge `json:"edges"`
	Truncated  bool        `json:"truncated,omitempty"`
	TotalNodes int         `json:"total_nodes,omitempty"`
}

// GET /api/scans/{id}/graph
func (s *Server) handleGraph(w http.ResponseWriter, r *http.Request) {
	id, ok := scanIDParam(w, r)
	if !ok {
		return
	}
	ctx := r.Context()

	_, found, err := s.store.ScanByID(ctx, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, fmt.Sprintf("scan %d not found", id))
		return
	}

	stored, err := s.store.LoadGraph(ctx, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, projectGraph(stored))
}

// projectGraph flattens a graph for the wire, capping node count.
//
// Nodes are sorted by ID before the cap is applied: graph.Nodes iterates a map,
// so an unsorted truncation would return a different arbitrary 1500 nodes on
// every request and the SPA's view would flicker between reloads. When the cap
// bites, edges to dropped nodes are dropped too — a client cannot draw an edge
// to a node it was never sent, and a dangling endpoint would render as a
// phantom resource.
func projectGraph(g *graph.Graph) graphResponse {
	resp := graphResponse{Nodes: []graphNode{}, Edges: []graphEdge{}}
	if g == nil {
		return resp
	}

	total := g.NodeCount()
	nodes := make([]graphNode, 0, total)
	for n := range g.Nodes() {
		nodes = append(nodes, graphNode{
			ID:     n.ID,
			Kind:   string(n.Kind),
			Type:   n.Type,
			Name:   n.Name,
			Region: n.Region,
		})
	}
	slices.SortFunc(nodes, func(a, b graphNode) int { return cmp.Compare(a.ID, b.ID) })

	if len(nodes) > maxGraphNodes {
		nodes = nodes[:maxGraphNodes]
		resp.Truncated = true
		resp.TotalNodes = total
	}
	resp.Nodes = nodes

	kept := make(map[string]struct{}, len(nodes))
	for i := range nodes {
		kept[nodes[i].ID] = struct{}{}
	}
	for e := range g.Edges() {
		if _, ok := kept[e.From]; !ok {
			continue
		}
		if _, ok := kept[e.To]; !ok {
			continue
		}
		actions := e.Actions
		if actions == nil {
			actions = []string{}
		}
		resp.Edges = append(resp.Edges, graphEdge{
			From:    e.From,
			To:      e.To,
			Kind:    string(e.Kind),
			Actions: actions,
		})
	}
	return resp
}

// ruleView is one built-in toxic-combination rule, without its match
// specification: the SPA explains what a rule means, it does not re-evaluate it.
type ruleView struct {
	ID          string         `json:"id"`
	Title       string         `json:"title"`
	Severity    model.Severity `json:"severity"`
	Description string         `json:"description"`
	Remediation string         `json:"remediation"`
}

// GET /api/rules
func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	ruleEngine, err := rules.Builtin()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load built-in rules: "+err.Error())
		return
	}
	all := ruleEngine.Rules()
	views := make([]ruleView, 0, len(all))
	for i := range all {
		views = append(views, ruleView{
			ID:          all[i].ID,
			Title:       all[i].Title,
			Severity:    all[i].Severity.Severity(),
			Description: all[i].Description,
			Remediation: all[i].Remediation,
		})
	}
	writeJSON(w, http.StatusOK, struct {
		Rules []ruleView `json:"rules"`
	}{Rules: views})
}

// scanRequest is the POST /api/scans body.
type scanRequest struct {
	Profile string `json:"profile"`
	Region  string `json:"region"`
	// WithProwler and WithTrivy request the pinned external engines. They are
	// opt-in in the GUI for the same reason as on the command line: each adds
	// minutes to a scan and reaches the network.
	WithProwler bool `json:"with_prowler"`
	WithTrivy   bool `json:"with_trivy"`
	// TerraformDirs are local directories to scan with `trivy config`. The
	// server is bound to loopback and already reads local AWS profiles, so a
	// local path from the local browser crosses no new boundary.
	TerraformDirs []string `json:"terraform_dirs,omitempty"`
}

// POST /api/scans
//
// The response is 202 and a job ID; the scan itself outlives the request. This
// is the only endpoint that reaches the network, and it reaches only AWS.
func (s *Server) handleStartScan(w http.ResponseWriter, r *http.Request) {
	var req scanRequest
	if r.ContentLength != 0 {
		if err := decodeJSONBody(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
			return
		}
	}

	// The trial clock starts here, not when the console was opened: a scan is
	// the product doing its work, and it is the first thing a new user does.
	if !s.requireEntitlement(w, r, "scanning an account") {
		return
	}

	// Stored settings are the base and the request overrides them, so a scan
	// started from the console runs with the same configuration as
	// `osprey scan aws` — the engine paths, the image cap and the timeout the
	// user set once, not a second set of defaults that only the GUI knows.
	stored, _ := s.loadSettings(r.Context())

	job, err := s.jobs.start()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	opts := awsscan.Options{
		Profile:       req.Profile,
		Region:        req.Region,
		RunProwler:    req.WithProwler,
		RunTrivy:      req.WithTrivy,
		TerraformDirs: req.TerraformDirs,
		MaxImages:     stored.Scan.MaxImages,
		EngineTimeout: stored.Scan.EngineTimeout.Duration(),
		ToolPaths:     toolPathOverrides(stored),
	}
	if len(opts.TerraformDirs) == 0 {
		opts.TerraformDirs = stored.Scan.TerraformDirs
	}

	// The scan must not inherit the request context: the request is finished
	// the moment this 202 is written, and a derived context would be cancelled
	// with it, killing the scan milliseconds after it started. WithoutCancel
	// keeps any request-scoped values while dropping deadline and cancellation.
	ctx := context.WithoutCancel(r.Context())
	go s.runScan(ctx, job.ID, opts)

	writeJSON(w, http.StatusAccepted, struct {
		JobID string `json:"job_id"`
	}{JobID: job.ID})
}

// runScan executes one scan and records its outcome on the job. It never
// returns an error: the job is the channel through which failure reaches the
// user, so every path here ends in a terminal job state.
func (s *Server) runScan(ctx context.Context, jobID string, opts awsscan.Options) {
	outcome, err := s.scan(ctx, opts, func(stage, detail string) {
		s.jobs.progress(jobID, stage, detail)
	})
	if err != nil {
		s.jobs.fail(jobID, err)
		return
	}

	s.jobs.progress(jobID, "analyze", "recording scan")
	scanID, err := s.persist(ctx, outcome)
	if err != nil {
		s.jobs.fail(jobID, err)
		return
	}
	s.jobs.finish(jobID, scanID, fmt.Sprintf("%d findings, %d combinations, %d paths",
		len(outcome.Analysis.Result.Findings), len(outcome.Analysis.Matches), len(outcome.Analysis.Paths)))
}

// persist writes the scan and its graph, mirroring what `osprey scan aws`
// records so a scan started from the GUI is indistinguishable from one started
// from the command line.
func (s *Server) persist(ctx context.Context, outcome awsscan.Outcome) (int64, error) {
	scanID, err := s.store.SaveScan(ctx, store.ScanRecord{
		Target:     outcome.AccountID,
		StartedAt:  outcome.Analysis.Result.StartedAt,
		FinishedAt: outcome.Analysis.Result.FinishedAt,
		Partial:    outcome.Analysis.Result.Partial,
		Findings:   outcome.Analysis.Result.Findings,
		Errors:     outcome.Analysis.Result.Errors,
	})
	if err != nil {
		return 0, fmt.Errorf("save scan: %w", err)
	}
	if err := s.store.SaveGraph(ctx, scanID, outcome.Graph); err != nil {
		return 0, fmt.Errorf("save graph: %w", err)
	}
	return scanID, nil
}

// GET /api/jobs/{id}
func (s *Server) handleJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	job, ok := s.jobs.get(id)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("job %q not found", id))
		return
	}
	writeJSON(w, http.StatusOK, job)
}

// GET /api/jobs
//
// Lets a console that has forgotten its job id — a reload, a second window, a
// desktop app reopened — find the scan that is still running and reattach to
// it. A scan has never depended on a client staying on the page; this is how
// the UI can show that.
func (s *Server) handleJobs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Jobs []Job `json:"jobs"`
	}{Jobs: s.jobs.list()})
}

// scanIDParam parses the {id} wildcard, answering a malformed ID itself. The
// boolean is false when a response has already been written.
func scanIDParam(w http.ResponseWriter, r *http.Request) (int64, bool) {
	raw := r.PathValue("id")
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid scan id %q", raw))
		return 0, false
	}
	return id, true
}
