package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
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

const testHost = "127.0.0.1:7777"

// newServer builds a server over a throwaway database. scan may be nil, in
// which case the scan seam is a function that fails the test if it is ever
// called: no test in this package may reach AWS.
func newServer(t *testing.T, scan ScanFunc) (*Server, *store.Store) {
	t.Helper()

	st, err := store.Open(filepath.Join(t.TempDir(), "osprey.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	if scan == nil {
		scan = func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
			t.Error("scan function called unexpectedly")
			return awsscan.Outcome{}, errors.New("unexpected scan")
		}
	}

	srv, err := New(Options{Store: st, Version: "test-1.0", Scan: scan})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	return srv, st
}

// request drives the whole handler chain, including the security wrappers.
func request(t *testing.T, srv *Server, method, target string, body string) *httptest.ResponseRecorder {
	t.Helper()

	var reader *strings.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	var req *http.Request
	if reader != nil {
		req = httptest.NewRequest(method, target, reader)
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	// httptest defaults Host to example.com, which the loopback check rejects.
	req.Host = testHost

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func decodeBody[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode body %q: %v", rec.Body.String(), err)
	}
	return v
}

// seedScan records one scan with a known finding mix and a small graph, and
// returns its ID.
func seedScan(t *testing.T, st *store.Store) int64 {
	t.Helper()
	ctx := context.Background()

	started := time.Date(2026, 8, 28, 12, 0, 0, 0, time.UTC)
	scanID, err := st.SaveScan(ctx, store.ScanRecord{
		Target:     "111122223333",
		StartedAt:  started,
		FinishedAt: started.Add(90 * time.Second),
		Partial:    true,
		Findings:   seedFindings(started),
	})
	if err != nil {
		t.Fatalf("save scan: %v", err)
	}
	if err := st.SaveGraph(ctx, scanID, seedGraph()); err != nil {
		t.Fatalf("save graph: %v", err)
	}
	return scanID
}

func seedFindings(at time.Time) []model.Finding {
	mix := []struct {
		rule     string
		severity model.Severity
	}{
		{"aws/s3-public-read", model.SeverityCritical},
		{"aws/sg-open-ssh", model.SeverityHigh},
		{"aws/no-mfa", model.SeverityMedium},
		{"aws/unused-key", model.SeverityMedium},
	}
	out := make([]model.Finding, 0, len(mix))
	for i, m := range mix {
		f := model.Finding{
			Source:       model.SourceProwler,
			RuleID:       m.rule,
			Severity:     m.severity,
			ResourceARN:  fmt.Sprintf("arn:aws:s3:::bucket-%d", i),
			ResourceType: "AwsS3Bucket",
			Region:       "us-east-1",
			Title:        "seeded " + m.rule,
			Description:  "seeded finding for the web API tests",
			FirstSeen:    at,
			LastSeen:     at,
		}
		f.EnsureID()
		out = append(out, f)
	}
	return out
}

func seedGraph() *graph.Graph {
	g := graph.New()
	g.AddNode(graph.Node{
		ID:     "arn:aws:iam::111122223333:role/app",
		Kind:   graph.NodePrincipal,
		Type:   "AWS::IAM::Role",
		Name:   "app",
		Region: "global",
	})
	g.AddNode(graph.Node{
		ID:     "arn:aws:s3:::bucket-0",
		Kind:   graph.NodeResource,
		Type:   "AWS::S3::Bucket",
		Name:   "bucket-0",
		Region: "us-east-1",
	})
	g.AddEdge(graph.Edge{
		From:    "arn:aws:iam::111122223333:role/app",
		To:      "arn:aws:s3:::bucket-0",
		Kind:    graph.EdgeGrants,
		Actions: []string{"s3:GetObject"},
	})
	return g
}

func TestHealth(t *testing.T) {
	srv, st := newServer(t, nil)

	rec := request(t, srv, http.MethodGet, "/api/health", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	got := decodeBody[struct {
		Status   string `json:"status"`
		Version  string `json:"version"`
		Licensed bool   `json:"licensed"`
		State    string `json:"state"`
		DaysLeft int    `json:"days_left"`
	}](t, rec)

	if got.Status != "ok" || got.Version != "test-1.0" {
		t.Errorf("health = %+v, want status ok and version test-1.0", got)
	}
	// A development build carries no embedded signing key, so nothing can be
	// licensed; reporting true here would be a claim the binary cannot check.
	if got.Licensed {
		t.Error("licensed = true in a build with no embedded public key")
	}
	// The console draws its entitlement chip from the health poll, so the state
	// has to arrive on the first paint.
	if got.State != string(entitle.StateFree) || got.DaysLeft != 0 {
		t.Errorf("state = %q, days_left = %d, want free with no countdown", got.State, got.DaysLeft)
	}
	// Probing liveness is not using the product: a health check must leave the
	// trial clock unstarted.
	if _, ok, err := st.GetMeta(context.Background(), entitle.MetaKeyTrialStarted); err != nil || ok {
		t.Errorf("the health probe started the trial (found = %v, err = %v)", ok, err)
	}
}

func TestProfilesReadsAWSConfigFiles(t *testing.T) {
	dir := t.TempDir()
	credentials := filepath.Join(dir, "credentials")
	config := filepath.Join(dir, "config")

	writeFile(t, credentials, `
[default]
aws_access_key_id = AKIAEXAMPLE
aws_secret_access_key = shhh

[aws-qa]
aws_access_key_id = AKIAQAEXAMPLE
aws_secret_access_key = alsoshhh
`)
	writeFile(t, config, `
[default]
region = us-east-1

[profile prod]
region = eu-west-1

[sso-session corp]
sso_start_url = https://example.awsapps.com/start

[services shared]
s3 =
`)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", credentials)
	t.Setenv("AWS_CONFIG_FILE", config)

	srv, _ := newServer(t, nil)
	rec := request(t, srv, http.MethodGet, "/api/profiles", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	got := decodeBody[struct {
		Profiles []string `json:"profiles"`
		Regions  []string `json:"regions"`
	}](t, rec)

	want := []string{"aws-qa", "default", "prod"}
	if strings.Join(got.Profiles, ",") != strings.Join(want, ",") {
		t.Errorf("profiles = %v, want %v (sso-session and services are not profiles)", got.Profiles, want)
	}
	if !contains(got.Regions, "us-east-1") || !contains(got.Regions, "eu-west-1") {
		t.Errorf("regions = %v, want the commercial partition", got.Regions)
	}
	// The value side of these files is secret material and must never appear.
	if body := rec.Body.String(); strings.Contains(body, "AKIA") || strings.Contains(body, "shhh") {
		t.Errorf("profiles response leaked credential material: %s", body)
	}
}

func TestListScans(t *testing.T) {
	srv, st := newServer(t, nil)
	scanID := seedScan(t, st)

	rec := request(t, srv, http.MethodGet, "/api/scans", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	got := decodeBody[struct {
		Scans []struct {
			ID         int64          `json:"id"`
			Target     string         `json:"target"`
			StartedAt  string         `json:"started_at"`
			FinishedAt string         `json:"finished_at"`
			Partial    bool           `json:"partial"`
			Total      int            `json:"total"`
			Counts     map[string]int `json:"counts"`
		} `json:"scans"`
	}](t, rec)

	if len(got.Scans) != 1 {
		t.Fatalf("scans = %d, want 1", len(got.Scans))
	}
	s := got.Scans[0]
	if s.ID != scanID || s.Target != "111122223333" || !s.Partial || s.Total != 4 {
		t.Errorf("scan = %+v, want id %d, target 111122223333, partial, total 4", s, scanID)
	}
	if _, err := time.Parse(time.RFC3339Nano, s.StartedAt); err != nil {
		t.Errorf("started_at %q is not RFC3339: %v", s.StartedAt, err)
	}
	if _, err := time.Parse(time.RFC3339Nano, s.FinishedAt); err != nil {
		t.Errorf("finished_at %q is not RFC3339: %v", s.FinishedAt, err)
	}
	// All six severities must be present, zeroes included: a client drawing a
	// histogram must not have to tell "none" apart from "not reported".
	want := map[string]int{"critical": 1, "high": 1, "medium": 2, "low": 0, "info": 0, "unknown": 0}
	for name, n := range want {
		if got, ok := s.Counts[name]; !ok || got != n {
			t.Errorf("counts[%q] = %d (present %v), want %d", name, got, ok, n)
		}
	}
	if len(s.Counts) != len(want) {
		t.Errorf("counts = %v, want exactly the six severity keys", s.Counts)
	}
}

func TestEmptyScanListIsAnArray(t *testing.T) {
	srv, _ := newServer(t, nil)

	rec := request(t, srv, http.MethodGet, "/api/scans", "")
	if got := strings.TrimSpace(rec.Body.String()); got != `{"scans":[]}` {
		t.Errorf("body = %s, want an empty array rather than null", got)
	}
}

// generatedAt matches the one timestamp report.WriteJSON derives from the clock.
var generatedAt = regexp.MustCompile(`"generated_at": "[^"]*"`)

func TestReportMatchesWriteJSONByteForByte(t *testing.T) {
	srv, st := newServer(t, nil)
	scanID := seedScan(t, st)

	rec := request(t, srv, http.MethodGet, fmt.Sprintf("/api/scans/%d/report", scanID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}

	// Reference: the same stored inputs through the same pipeline, rendered by
	// report.WriteJSON directly.
	ctx := context.Background()
	summary, found, err := st.ScanByID(ctx, scanID)
	if err != nil || !found {
		t.Fatalf("scan by id: %v (found %v)", err, found)
	}
	findings, err := st.FindingsForScan(ctx, scanID)
	if err != nil {
		t.Fatalf("findings: %v", err)
	}
	stored, err := st.LoadGraph(ctx, scanID)
	if err != nil {
		t.Fatalf("graph: %v", err)
	}
	ruleEngine, err := rules.Builtin()
	if err != nil {
		t.Fatalf("rules: %v", err)
	}
	out := engine.Analyze(engine.Input{
		Target:     summary.Target,
		Findings:   findings,
		Graph:      stored,
		Partial:    summary.Partial,
		StartedAt:  parseStoredTime(summary.StartedAt),
		FinishedAt: parseStoredTime(summary.FinishedAt),
	}, ruleEngine)

	var want bytes.Buffer
	if err := report.WriteJSON(&want, engine.ToReport(out, report.Report{
		Tool: "osprey",
		// The server hands its own build version to every report it renders,
		// so the reference has to carry the version this test built it with.
		Version: "test-1.0",
		Target:  summary.Target,
	})); err != nil {
		t.Fatalf("write reference json: %v", err)
	}

	// generated_at is the only field that reads the clock. It is asserted to be
	// a fresh timestamp, then normalized on both sides so the remaining bytes
	// are compared exactly.
	stamp := generatedAt.FindString(rec.Body.String())
	if stamp == "" {
		t.Fatal("response has no generated_at field")
	}
	when, err := time.Parse(time.RFC3339Nano, strings.Trim(strings.TrimPrefix(stamp, `"generated_at": `), `"`))
	if err != nil {
		t.Fatalf("generated_at is not a timestamp: %v", err)
	}
	if time.Since(when) > time.Minute || time.Until(when) > time.Minute {
		t.Errorf("generated_at = %s, want a timestamp from this test run", when)
	}

	const sentinel = `"generated_at": "FIXED"`
	gotJSON := generatedAt.ReplaceAllString(rec.Body.String(), sentinel)
	wantJSON := generatedAt.ReplaceAllString(want.String(), sentinel)
	if gotJSON != wantJSON {
		t.Errorf("report body differs from report.WriteJSON\n--- got ---\n%s\n--- want ---\n%s", gotJSON, wantJSON)
	}
	if !strings.Contains(wantJSON, `"schema_version": "`+report.SchemaVersion+`"`) {
		t.Errorf("reference export is missing the schema version %q", report.SchemaVersion)
	}
	// A report is the artifact a customer keeps, and the rules that decided
	// every verdict in it are compiled into this binary. One that cannot name
	// the build is unattributable, which is what the HTML header showed as
	// "Tool version —" for as long as nothing set this field.
	if !strings.Contains(gotJSON, `"version": "test-1.0"`) {
		t.Error("report does not name the build version the server was given")
	}
}

// The console never renders a finding's raw upstream record — web/src/api.ts
// does not declare the field — and this endpoint is the single fetch behind
// four views, re-fetched on every scan switch. Shipping the blobs made a
// Prowler-heavy scan's response mostly payload nobody reads. They stay in the
// store, because the rule engine and the CLI export are entitled to them.
func TestReportOmitsTheRawScannerRecords(t *testing.T) {
	srv, st := newServer(t, nil)
	ctx := context.Background()

	at := time.Date(2026, 8, 28, 12, 0, 0, 0, time.UTC)
	f := model.Finding{
		Source:      model.SourceProwler,
		RuleID:      "aws/s3-public-read",
		Severity:    model.SeverityHigh,
		ResourceARN: "arn:aws:s3:::raw-bucket",
		Title:       "seeded finding with an upstream record",
		Raw:         json.RawMessage(`{"unmapped_finding_uid":"prowler-only-detail"}`),
		FirstSeen:   at,
		LastSeen:    at,
	}
	f.EnsureID()
	scanID, err := st.SaveScan(ctx, store.ScanRecord{
		Target: "111122223333", StartedAt: at, FinishedAt: at.Add(time.Minute),
		Findings: []model.Finding{f},
	})
	if err != nil {
		t.Fatalf("save scan: %v", err)
	}

	body := request(t, srv, http.MethodGet,
		"/api/scans/"+strconv.FormatInt(scanID, 10)+"/report", "").Body.String()
	if strings.Contains(body, "prowler-only-detail") || strings.Contains(body, `"raw"`) {
		t.Errorf("the report response carries the raw scanner record:\n%s", body)
	}

	stored, err := st.FindingsForScan(ctx, scanID)
	if err != nil {
		t.Fatalf("findings for scan: %v", err)
	}
	if len(stored) != 1 || !strings.Contains(string(stored[0].Raw), "prowler-only-detail") {
		t.Errorf("the stored finding lost its raw record: %+v", stored)
	}
}

func TestReportUnknownScan(t *testing.T) {
	srv, _ := newServer(t, nil)

	rec := request(t, srv, http.MethodGet, "/api/scans/404/report", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if got := decodeBody[errorBody](t, rec); got.Error == "" {
		t.Error("404 body carries no error message")
	}
}

func TestReportInvalidScanID(t *testing.T) {
	srv, _ := newServer(t, nil)

	rec := request(t, srv, http.MethodGet, "/api/scans/abc/report", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestGraphEndpoint(t *testing.T) {
	srv, st := newServer(t, nil)
	scanID := seedScan(t, st)

	rec := request(t, srv, http.MethodGet, fmt.Sprintf("/api/scans/%d/graph", scanID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	got := decodeBody[graphResponse](t, rec)

	if len(got.Nodes) != 2 || len(got.Edges) != 1 {
		t.Fatalf("graph = %d nodes, %d edges, want 2 and 1", len(got.Nodes), len(got.Edges))
	}
	if got.Truncated {
		t.Error("truncated = true for a two-node graph")
	}
	// Sorted by ID: the s3 bucket sorts before the iam role.
	if got.Nodes[0].ID != "arn:aws:iam::111122223333:role/app" {
		t.Errorf("nodes[0] = %q, want the iam role first (sorted by id)", got.Nodes[0].ID)
	}
	if got.Nodes[0].Kind != "principal" || got.Nodes[0].Name != "app" || got.Nodes[0].Region != "global" {
		t.Errorf("nodes[0] = %+v, want the principal's identity fields", got.Nodes[0])
	}
	edge := got.Edges[0]
	if edge.Kind != "grants" || len(edge.Actions) != 1 || edge.Actions[0] != "s3:GetObject" {
		t.Errorf("edge = %+v, want a grants edge carrying s3:GetObject", edge)
	}
}

func TestGraphTruncationIsDeterministicAndDropsDanglingEdges(t *testing.T) {
	g := graph.New()
	const total = maxGraphNodes + 100
	for i := range total {
		g.AddNode(graph.Node{
			ID:   fmt.Sprintf("arn:aws:s3:::bucket-%05d", i),
			Kind: graph.NodeResource,
			Type: "AWS::S3::Bucket",
		})
	}
	// One edge wholly inside the retained window, one reaching past the cap.
	g.AddEdge(graph.Edge{
		From: "arn:aws:s3:::bucket-00000",
		To:   "arn:aws:s3:::bucket-00001",
		Kind: graph.EdgeExposes,
	})
	g.AddEdge(graph.Edge{
		From: "arn:aws:s3:::bucket-00000",
		To:   fmt.Sprintf("arn:aws:s3:::bucket-%05d", total-1),
		Kind: graph.EdgeExposes,
	})

	first := projectGraph(g)
	if !first.Truncated || first.TotalNodes != total || len(first.Nodes) != maxGraphNodes {
		t.Fatalf("projection = %d nodes, truncated %v, total %d; want %d nodes, truncated, total %d",
			len(first.Nodes), first.Truncated, first.TotalNodes, maxGraphNodes, total)
	}
	if len(first.Edges) != 1 {
		t.Errorf("edges = %d, want only the edge whose endpoints both survived", len(first.Edges))
	}

	// graph.Nodes iterates a map, so an unsorted cap would return a different
	// arbitrary slice each call and the UI would flicker between reloads.
	second := projectGraph(g)
	for i := range first.Nodes {
		if first.Nodes[i].ID != second.Nodes[i].ID {
			t.Fatalf("truncation is not deterministic at index %d: %q then %q",
				i, first.Nodes[i].ID, second.Nodes[i].ID)
		}
	}
}

func TestRulesEndpoint(t *testing.T) {
	srv, _ := newServer(t, nil)

	rec := request(t, srv, http.MethodGet, "/api/rules", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	got := decodeBody[struct {
		Rules []struct {
			ID          string `json:"id"`
			Title       string `json:"title"`
			Severity    string `json:"severity"`
			Description string `json:"description"`
			Remediation string `json:"remediation"`
		} `json:"rules"`
	}](t, rec)

	builtin, err := rules.Builtin()
	if err != nil {
		t.Fatalf("rules: %v", err)
	}
	if len(got.Rules) != len(builtin.Rules()) {
		t.Fatalf("rules = %d, want %d built-in rules", len(got.Rules), len(builtin.Rules()))
	}
	for _, r := range got.Rules {
		if r.ID == "" || r.Title == "" || r.Description == "" || r.Remediation == "" {
			t.Errorf("rule %q is missing operator-facing text: %+v", r.ID, r)
		}
		// Severity must be the shared text vocabulary, not a numeric ordinal:
		// the UI labels severities in words so they survive greyscale.
		if !contains(severityNames, r.Severity) {
			t.Errorf("rule %q severity = %q, want one of %v", r.ID, r.Severity, severityNames)
		}
	}
}

func TestSPAFallbackServesIndexForClientRoutes(t *testing.T) {
	srv, _ := newServer(t, nil)

	shell, err := fs.ReadFile(distFS, "dist/index.html")
	if err != nil {
		t.Fatalf("read embedded shell: %v", err)
	}

	for _, target := range []string{"/", "/index.html", "/scans/3", "/rules", "/deep/client/route"} {
		rec := request(t, srv, http.MethodGet, target, "")
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s: status = %d, want 200", target, rec.Code)
			continue
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Errorf("GET %s: Content-Type = %q, want html", target, ct)
		}
		// An upgraded binary must never serve yesterday's shell, which would
		// then request asset hashes that no longer exist. This holds for the
		// explicit /index.html too, not only for the fallback.
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("GET %s: Cache-Control = %q, want no-store", target, cc)
		}
		if !bytes.Equal(rec.Body.Bytes(), shell) {
			t.Errorf("GET %s: body is not the embedded app shell", target)
		}
	}
}

// TestMissingAssetIs404NotTheAppShell pins the boundary between a client-side
// route and an asset request. Serving the shell for a missing script would give
// the browser HTML labelled as JavaScript; nosniff refuses it, and the user
// gets a blank page with nothing to diagnose.
func TestMissingAssetIs404NotTheAppShell(t *testing.T) {
	srv, _ := newServer(t, nil)

	for _, target := range []string{
		"/assets/index-deadbeef.js",
		"/assets/index-deadbeef.css",
		// A relative asset reference resolved against a deep route lands here.
		"/scans/1/assets/index-deadbeef.js",
		// A genuinely absent icon: browsers probe for this one unprompted, and
		// answering it with the app shell would hand them HTML labelled PNG.
		"/apple-touch-icon-precomposed.png",
	} {
		rec := request(t, srv, http.MethodGet, target, "")
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: status = %d, want 404", target, rec.Code)
			continue
		}
		if got := decodeBody[errorBody](t, rec); !strings.Contains(got.Error, target) {
			t.Errorf("GET %s: error = %q, want it to name the missing asset", target, got.Error)
		}
	}
}

// The installable-app assets are a contract, not decoration: a browser will not
// offer "Install" without a manifest and both icon sizes, and it fetches them
// by exact path.
func TestPWAAssetsAreServed(t *testing.T) {
	srv, _ := newServer(t, nil)

	want := map[string]string{
		"/manifest.webmanifest": "application/manifest+json; charset=utf-8",
		"/icon-192.png":         "image/png",
		"/icon-512.png":         "image/png",
		"/favicon.png":          "image/png",
	}
	for target, contentType := range want {
		rec := request(t, srv, http.MethodGet, target, "")
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s: status = %d, want 200", target, rec.Code)
			continue
		}
		if got := rec.Header().Get("Content-Type"); got != contentType {
			t.Errorf("GET %s: Content-Type = %q, want %q", target, got, contentType)
		}
		if rec.Body.Len() == 0 {
			t.Errorf("GET %s: empty body", target)
		}
	}

	// The shell has to reference the manifest, or none of the above is reached.
	shell := request(t, srv, http.MethodGet, "/", "")
	if !strings.Contains(shell.Body.String(), `rel="manifest"`) {
		t.Error("the app shell does not link its web manifest")
	}
}

func TestUnknownAPIPathIs404JSONNotTheAppShell(t *testing.T) {
	srv, _ := newServer(t, nil)

	rec := request(t, srv, http.MethodGet, "/api/nope", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (the SPA fallback must not shadow the API)", rec.Code)
	}
	got := decodeBody[errorBody](t, rec)
	if !strings.Contains(got.Error, "/api/nope") {
		t.Errorf("error = %q, want it to name the missing endpoint", got.Error)
	}
	if strings.Contains(rec.Body.String(), "<!doctype html>") {
		t.Error("unknown API path returned the app shell")
	}
}

func TestNonLoopbackHostRejected(t *testing.T) {
	srv, _ := newServer(t, nil)

	// DNS rebinding: the attacker's domain resolves to 127.0.0.1, so the
	// request reaches the loopback listener with their hostname in Host.
	for _, host := range []string{"evil.example.com", "evil.example.com:7777", "192.168.1.10:7777", ""} {
		req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Errorf("Host %q: status = %d, want 403", host, rec.Code)
		}
		if got := decodeBody[errorBody](t, rec); got.Error == "" {
			t.Errorf("Host %q: 403 body carries no error message", host)
		}
	}

	for _, host := range []string{"127.0.0.1:7777", "localhost:7777", "localhost", "[::1]:7777", "127.0.0.2:7777"} {
		req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("Host %q: status = %d, want 200", host, rec.Code)
		}
	}
}

func TestSecurityHeadersAndNoCORS(t *testing.T) {
	srv, _ := newServer(t, nil)

	for _, target := range []string{"/api/health", "/", "/api/nope"} {
		rec := request(t, srv, http.MethodGet, target, "")
		h := rec.Header()

		if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options = %q, want nosniff", target, got)
		}
		csp := h.Get("Content-Security-Policy")
		if csp == "" {
			t.Fatalf("%s: no Content-Security-Policy", target)
		}
		for _, want := range []string{
			"default-src 'self'", "connect-src 'self'", "img-src 'self' data:",
			"style-src 'self' 'unsafe-inline'", "frame-ancestors 'none'",
		} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s: CSP %q is missing %q", target, csp, want)
			}
		}
		// The policy must not name an external origin: every byte the GUI
		// needs ships in the binary.
		if strings.Contains(csp, "http://") || strings.Contains(csp, "https://") || strings.Contains(csp, "*") {
			t.Errorf("%s: CSP permits an external origin: %q", target, csp)
		}
		// No CORS headers at all: an absent Access-Control-Allow-Origin is
		// what makes a cross-origin fetch unreadable.
		for _, banned := range []string{
			"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials",
			"Access-Control-Allow-Methods", "Access-Control-Allow-Headers",
		} {
			if got := h.Get(banned); got != "" {
				t.Errorf("%s: %s = %q, want the header absent", target, banned, got)
			}
		}
	}
}

// xmlNamespaces are the only absolute URLs a bundle may legitimately contain.
// React's DOM code passes them to createElementNS and setAttributeNS and
// compares them against Node.namespaceURI: they are opaque identifiers that no
// browser ever dereferences, and removing them would break SVG rendering.
//
// The match is on the exact value, not on a www.w3.org prefix, so a genuinely
// fetchable w3.org URL would still fail the test.
var xmlNamespaces = map[string]bool{
	"http://www.w3.org/2000/svg":           true,
	"http://www.w3.org/1998/Math/MathML":   true,
	"http://www.w3.org/1999/xlink":         true,
	"http://www.w3.org/XML/1998/namespace": true,
	"http://www.w3.org/1999/xhtml":         true,
}

// externalURL finds absolute URLs in a text asset.
var externalURL = regexp.MustCompile(`https?://[^\s"'` + "`" + `)\\]+`)

// TestEmbeddedAssetsMakeNoExternalRequests guards the product's central promise
// at the point where the bundle enters the binary. A CDN link, a Google Font, a
// remote image or an off-machine source map would each turn opening the GUI
// into an outbound request the user never agreed to.
func TestEmbeddedAssetsMakeNoExternalRequests(t *testing.T) {
	// Protocol-relative and loader-specific forms that the URL regexp would
	// not catch.
	banned := []string{"//cdn.", "//fonts.", "//unpkg.", "//jsdelivr", "sourceMappingURL=http"}
	textual := map[string]bool{
		".css": true, ".html": true, ".js": true, ".json": true,
		".map": true, ".mjs": true, ".svg": true, ".txt": true,
	}

	err := fs.WalkDir(distFS, "dist", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !textual[strings.ToLower(path.Ext(p))] {
			return nil
		}
		body, err := fs.ReadFile(distFS, p)
		if err != nil {
			return err
		}
		text := string(body)
		for _, found := range externalURL.FindAllString(text, -1) {
			if xmlNamespaces[found] {
				continue
			}
			t.Errorf("%s references %s: the GUI must load nothing from off this machine", p, found)
		}
		lower := strings.ToLower(text)
		for _, needle := range banned {
			if strings.Contains(lower, needle) {
				t.Errorf("%s references %q: the GUI must load nothing from off this machine", p, needle)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk embedded assets: %v", err)
	}
}

// TestBundledAssetIsServedWithContentTypeAndImmutableCache exercises the real
// file branch, which the SPA fallback must not swallow.
func TestBundledAssetIsServedWithContentTypeAndImmutableCache(t *testing.T) {
	name := findBundledAsset(t, ".js")
	if name == "" {
		t.Skip("no bundled JavaScript: the frontend build has not run in this tree")
	}

	srv, _ := newServer(t, nil)
	rec := request(t, srv, http.MethodGet, "/"+name, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /%s: status = %d, want 200", name, rec.Code)
	}
	// Explicit, not mime.TypeByExtension: the Content-Type of osprey's own
	// bundle must not depend on the host's /etc/mime.types.
	if ct := rec.Header().Get("Content-Type"); ct != "text/javascript; charset=utf-8" {
		t.Errorf("Content-Type = %q, want text/javascript", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
		t.Errorf("Cache-Control = %q, want immutable caching for a hashed asset", cc)
	}

	want, err := fs.ReadFile(distFS, "dist/"+name)
	if err != nil {
		t.Fatalf("read embedded asset: %v", err)
	}
	if !bytes.Equal(rec.Body.Bytes(), want) {
		t.Error("served bytes differ from the embedded asset")
	}
}

// findBundledAsset returns the first embedded asset with the given extension,
// relative to dist/. The bundler names files by content hash, so the name
// cannot be hardcoded.
func findBundledAsset(t *testing.T, ext string) string {
	t.Helper()

	var found string
	err := fs.WalkDir(distFS, "dist", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if found != "" || d.IsDir() || path.Ext(p) != ext {
			return nil
		}
		found = strings.TrimPrefix(p, "dist/")
		return nil
	})
	if err != nil {
		t.Fatalf("walk embedded assets: %v", err)
	}
	return found
}

func TestStaticRejectsNonGETMethods(t *testing.T) {
	srv, _ := newServer(t, nil)

	rec := request(t, srv, http.MethodPut, "/", "")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
	if allow := rec.Header().Get("Allow"); allow != "GET, HEAD" {
		t.Errorf("Allow = %q, want GET, HEAD", allow)
	}
}

func writeFile(t *testing.T, name, body string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
