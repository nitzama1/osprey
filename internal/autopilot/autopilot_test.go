package autopilot

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/ai"
	"github.com/nitzama1/osprey/internal/alert"
	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/settings"
	"github.com/nitzama1/osprey/internal/store"
)

// fakeModel stands in for a provider. It records what it was asked, which is
// how the leak test reads the actual prompt bytes.
type fakeModel struct {
	mu       sync.Mutex
	requests []ai.Request
	answer   string
	err      error
}

func (f *fakeModel) Complete(_ context.Context, req ai.Request) (ai.Response, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.mu.Unlock()

	if f.err != nil {
		return ai.Response{}, f.err
	}
	answer := f.answer
	if answer == "" {
		answer = `{"severity":"high","title":"Exposed compute can reach admin",` +
			`"why":"The entry resource is internet-facing and its role can assume an administrator role.",` +
			`"next_step":"Scope the trust policy to the roles the workload needs.","confidence":"high"}`
	}
	return ai.Response{
		Content: json.RawMessage(answer),
		Usage:   ai.Usage{InputTokens: 1200, OutputTokens: 180},
		Model:   "test-model",
	}, nil
}

func (f *fakeModel) prompts() []ai.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ai.Request(nil), f.requests...)
}

type recorder struct {
	mu     sync.Mutex
	alerts []alert.Alert
}

func (r *recorder) Notify(_ context.Context, a alert.Alert) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.alerts = append(r.alerts, a)
	return nil
}

func (r *recorder) snapshot() []alert.Alert {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]alert.Alert(nil), r.alerts...)
}

func testAccount() ai.Account {
	return ai.Account{
		ID:       "acc-1",
		Name:     "test account",
		Provider: ai.ProviderOpenAICompatible,
		BaseURL:  "http://127.0.0.1:1/v1",
		Model:    "test-model",
		Tier:     ai.TierFrontier,
		Enabled:  true,
	}
}

func testSettings(auto settings.Autopilot) settings.Settings {
	s := settings.Default()
	s.AI.Accounts = []ai.Account{testAccount()}
	s.AI.Autopilot = auto
	return s
}

// The identifiers a real account is full of. None may appear in a prompt.
const (
	realARN     = "arn:aws:s3:::acme-customer-exports"
	realAccount = "444455556666"
	realIP      = "203.0.113.47"
	realBucket  = "acme-customer-exports"
)

// seedScan records a scan whose findings and graph carry real identifiers.
func seedScan(t *testing.T, st *store.Store) int64 {
	t.Helper()

	g := graph.New()
	g.AddNode(graph.Node{
		ID: realARN, Kind: graph.NodeResource, Type: "AWS::S3::Bucket",
		Name: realBucket, Region: "eu-west-1",
		Attrs: map[string]string{"encrypted": "false"},
	})
	g.AddNode(graph.Node{
		ID: "arn:aws:iam::" + realAccount + ":role/app", Kind: graph.NodePrincipal, Type: "AWS::IAM::Role",
	})
	g.AddEdge(graph.Edge{
		From: "arn:aws:iam::" + realAccount + ":role/app", To: realARN,
		Kind: graph.EdgeGrants, Actions: []string{"s3:*"},
	})

	finding := model.Finding{
		Source: model.SourceProwler, RuleID: "s3_bucket_public",
		Severity: model.SeverityCritical, ResourceARN: realARN,
		ResourceType: "AWS::S3::Bucket", Region: "eu-west-1",
		Title:       "Bucket " + realBucket + " is public",
		Description: "Bucket " + realBucket + " in account " + realAccount + " is reachable from " + realIP,
	}
	finding.EnsureID()

	scanID, err := st.SaveScan(context.Background(), store.ScanRecord{
		Target:     realAccount,
		StartedAt:  time.Now().Add(-time.Minute).UTC(),
		FinishedAt: time.Now().UTC(),
		Findings:   []model.Finding{finding},
	})
	if err != nil {
		t.Fatalf("SaveScan: %v", err)
	}
	if err := st.SaveGraph(context.Background(), scanID, g); err != nil {
		t.Fatalf("SaveGraph: %v", err)
	}
	return scanID
}

func newRunner(t *testing.T, cfg settings.Settings, m *fakeModel) (*Runner, *store.Store) {
	t.Helper()

	st, err := store.Open(filepath.Join(t.TempDir(), "autopilot.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	return &Runner{
		Store:     st,
		Settings:  func(context.Context) (settings.Settings, error) { return cfg, nil },
		NewClient: func(ai.Account) (ai.Client, error) { return m, nil },
		Scan: func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
			t.Error("a pass configured not to scan ran a scan")
			return awsscan.Outcome{}, errors.New("unexpected scan")
		},
	}, st
}

// The privacy contract, tested where it can actually be violated: on the bytes
// handed to a provider. Everything else in the AI layer is downstream of this.
func TestPromptsCarryNoRealIdentifiers(t *testing.T) {
	t.Parallel()

	m := &fakeModel{}
	runner, st := newRunner(t, testSettings(settings.Autopilot{
		Enabled: true, AccountID: "acc-1",
	}), m)
	seedScan(t, st)

	if _, err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	prompts := m.prompts()
	if len(prompts) == 0 {
		t.Fatal("the model was never asked anything")
	}
	for i, req := range prompts {
		body := req.System
		for _, msg := range req.Messages {
			body += "\n" + msg.Content
		}
		for _, secret := range []string{realARN, realAccount, realIP, realBucket} {
			if strings.Contains(body, secret) {
				t.Errorf("prompt %d leaked %q:\n%s", i, secret, body)
			}
		}
	}
}

func TestRunRecordsAReview(t *testing.T) {
	t.Parallel()

	m := &fakeModel{}
	runner, st := newRunner(t, testSettings(settings.Autopilot{
		Enabled: true, AccountID: "acc-1",
	}), m)
	scanID := seedScan(t, st)

	result, err := runner.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.ScanID != scanID || result.ReviewID == 0 {
		t.Fatalf("result = %+v, want the seeded scan and a recorded review", result)
	}
	if len(result.Verdict.Risks) == 0 {
		t.Error("the verdict names no risks")
	}
	if result.Usage.InputTokens == 0 {
		t.Error("token usage was not accumulated")
	}

	stored, ok, err := st.LatestAIReview(context.Background(), scanID)
	if err != nil || !ok {
		t.Fatalf("LatestAIReview = %v, %v", ok, err)
	}
	if stored.AccountName != "test account" || stored.Model != "test-model" || stored.Error != "" {
		t.Errorf("stored review = %+v", stored)
	}
	// The verdict has to be readable back as JSON: the console renders it.
	var verdict map[string]any
	if err := json.Unmarshal(stored.Verdict, &verdict); err != nil {
		t.Errorf("stored verdict is not JSON: %v", err)
	}
}

// "The model said nothing" and "the model could not be reached" are different
// facts. An unattended reviewer that cannot tell them apart is not trustworthy.
func TestProviderFailureIsRecordedNotSwallowed(t *testing.T) {
	t.Parallel()

	m := &fakeModel{err: errors.New("insufficient_quota")}
	runner, st := newRunner(t, testSettings(settings.Autopilot{
		Enabled: true, AccountID: "acc-1",
	}), m)
	scanID := seedScan(t, st)

	result, _ := runner.Run(context.Background())
	if result.ReviewID == 0 {
		t.Fatal("a failed review was not recorded")
	}

	stored, ok, err := st.LatestAIReview(context.Background(), scanID)
	if err != nil || !ok {
		t.Fatalf("LatestAIReview = %v, %v", ok, err)
	}
	// The per-unit failure is carried in the verdict's notes, so the console
	// can show which units were skipped and why.
	if !strings.Contains(string(stored.Verdict), "insufficient_quota") {
		t.Errorf("the provider's reason is not in the review: %s", stored.Verdict)
	}
}

func TestSkipsWithoutAnAccount(t *testing.T) {
	t.Parallel()

	cfg := settings.Default()
	cfg.AI.Autopilot = settings.Autopilot{Enabled: true, AccountID: "missing"}
	runner, st := newRunner(t, cfg, &fakeModel{})
	seedScan(t, st)

	result, err := runner.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Skipped == "" {
		t.Error("a pass with no usable account reported work")
	}
}

// Settings are re-read every pass so a console change lands without a restart.
// Only the enabling direction worked: Run inspected the AI account's Enabled
// flag and never autopilot's own, so unticking it in the console left the loop
// billing the provider and posting "AI review of scan N" until the worker was
// restarted.
func TestSwitchingAutopilotOffStopsTheNextPass(t *testing.T) {
	t.Parallel()

	m := &fakeModel{}
	runner, st := newRunner(t, testSettings(settings.Autopilot{
		Enabled: false, AccountID: "acc-1",
	}), m)
	seedScan(t, st)

	result, err := runner.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(result.Skipped, "switched off") {
		t.Errorf("skipped = %q, want it to name the switch", result.Skipped)
	}
	if len(m.prompts()) != 0 {
		t.Errorf("the model was asked %d time(s) with autopilot switched off", len(m.prompts()))
	}
}

// A runaway loop against a metered API is the one configuration mistake here
// that costs real money.
func TestBudgetStopsTheLoop(t *testing.T) {
	t.Parallel()

	m := &fakeModel{}
	runner, st := newRunner(t, testSettings(settings.Autopilot{
		Enabled: true, AccountID: "acc-1", MonthlyTokenBudget: 1000,
	}), m)
	scanID := seedScan(t, st)

	if _, err := st.SaveAIReview(context.Background(), store.AIReview{
		ScanID: scanID, AccountID: "acc-1", AccountName: "test account",
		Provider: "openai-compatible", Model: "test-model", CreatedAt: time.Now().UTC(),
		InputTokens: 900, OutputTokens: 200,
	}); err != nil {
		t.Fatal(err)
	}

	result, err := runner.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(result.Skipped, "budget") {
		t.Errorf("skipped = %q, want the budget to be named", result.Skipped)
	}
	if len(m.prompts()) != 0 {
		t.Error("the model was asked despite an exhausted budget")
	}
}

// A cached unit must not be re-billed: most of an account is unchanged between
// two scans, and this is the difference between a review costing a dollar and
// costing a dollar every pass.
func TestSecondReviewReusesTheCache(t *testing.T) {
	t.Parallel()

	m := &fakeModel{}
	runner, st := newRunner(t, testSettings(settings.Autopilot{
		Enabled: true, AccountID: "acc-1",
	}), m)
	seedScan(t, st)

	if _, err := runner.Run(context.Background()); err != nil {
		t.Fatalf("first run: %v", err)
	}
	first := len(m.prompts())
	if first == 0 {
		t.Fatal("the first run asked nothing")
	}

	if _, err := runner.Run(context.Background()); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if second := len(m.prompts()); second != first {
		t.Errorf("the second review made %d more call(s); an unchanged unit must come from the cache",
			second-first)
	}
}

func TestAlertsCarryTheVerdict(t *testing.T) {
	t.Parallel()

	m := &fakeModel{}
	rec := &recorder{}
	runner, st := newRunner(t, testSettings(settings.Autopilot{
		Enabled: true, AccountID: "acc-1", Alert: true,
	}), m)
	runner.Notify = rec
	seedScan(t, st)

	if _, err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	alerts := rec.snapshot()
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts, want 1", len(alerts))
	}
	if !strings.Contains(alerts[0].Title, "AI review") || len(alerts[0].Lines) == 0 {
		t.Errorf("alert = %+v", alerts[0])
	}
	// The alert names the account and model: a verdict whose author is unknown
	// cannot be judged.
	if !strings.Contains(alerts[0].Footer, "test account") {
		t.Errorf("footer = %q", alerts[0].Footer)
	}
}

// A local model must not borrow authority it has not earned (docs/03 §1).
func TestLocalTierConfidenceIsCapped(t *testing.T) {
	t.Parallel()

	m := &fakeModel{}
	cfg := testSettings(settings.Autopilot{Enabled: true, AccountID: "acc-1"})
	cfg.AI.Accounts[0].Provider = ai.ProviderOllama
	cfg.AI.Accounts[0].BaseURL = "http://localhost:11434/v1"
	cfg.AI.Accounts[0].Tier = ai.TierLocalSmall

	runner, st := newRunner(t, cfg, m)
	seedScan(t, st)

	result, err := runner.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, risk := range result.Verdict.Risks {
		if risk.Confidence == "high" {
			t.Errorf("a local-small model reported high confidence: %+v", risk)
		}
	}
	// A tier that may not hypothesise must not be invited to.
	for _, req := range m.prompts() {
		if strings.Contains(strings.ToLower(req.System), "hypothes") &&
			!strings.Contains(req.System, "Do not hypothesise") {
			t.Errorf("a local-small model was asked to hypothesise:\n%s", req.System)
		}
	}
}
