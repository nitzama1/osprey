// Package autopilot runs osprey without a person: scan on a schedule, review
// the result with a configured AI account, record the verdict, and alert on it.
//
// What runs is fixed here, in Go. The model is asked one question per
// attack-surface unit and answers with schema-constrained JSON; it does not
// choose what osprey scans, what it stores, or whether to alert. That boundary
// is the whole security argument: the units contain finding text an attacker
// can write — a bucket name, a CVE description — so a model that selected
// actions would be an attacker's remote control over a process holding cloud
// credentials. Autonomy here means nobody has to press the button, not that the
// model is driving.
//
// Everything the model sees is pseudonymized first (internal/ai/units), and
// every run is recorded whether it succeeded or not: "the AI found nothing" and
// "the AI could not be reached" are different facts, and an unattended tool
// that cannot tell them apart is not one to trust.
package autopilot

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/nitzama1/osprey/internal/ai"
	"github.com/nitzama1/osprey/internal/ai/analyst"
	"github.com/nitzama1/osprey/internal/alert"
	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/engine"
	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/pseudonym"
	"github.com/nitzama1/osprey/internal/rules"
	"github.com/nitzama1/osprey/internal/settings"
	"github.com/nitzama1/osprey/internal/store"
)

// runTimeout bounds one review. Twenty units against a slow endpoint is
// legitimately minutes of work; beyond this something is wrong, and an
// unattended loop must not stack runs waiting to find out.
const runTimeout = 20 * time.Minute

// alertRiskLimit caps how many risks one alert names. The rest are counted: a
// chat message nobody reads to the end is worse than a short one.
const alertRiskLimit = 5

// Result is one completed autopilot pass.
type Result struct {
	ScanID   int64
	ReviewID int64
	Verdict  analyst.Verdict
	Usage    ai.Usage
	// UnitCount is how much of the account the verdict covers. A review of
	// three units and one of twenty are different claims, and a reader who
	// cannot tell them apart will over-trust the smaller one.
	UnitCount int
	// Skipped explains a pass that deliberately did nothing — no account, no
	// scan to review, budget exhausted — so a caller can log the reason rather
	// than reporting silence.
	Skipped string
}

// Runner performs autopilot passes.
type Runner struct {
	// Store is the local database: scans in, reviews out.
	Store *store.Store
	// Settings is re-read every pass, so enabling autopilot in the console
	// takes effect without restarting anything.
	Settings func(ctx context.Context) (settings.Settings, error)
	// Scan runs one collection pass; nil uses awsscan.Run.
	Scan func(ctx context.Context, opts awsscan.Options, progress awsscan.Progress) (awsscan.Outcome, error)
	// NewClient builds the provider client; nil uses ai.NewClient. Tests
	// substitute it, and so does the console's "test this account" button.
	NewClient func(account ai.Account) (ai.Client, error)
	// Notify receives the verdict when the configuration asks for alerts.
	Notify alert.Notifier
	// HTTP is handed to provider clients.
	HTTP *http.Client
	// Log receives one line per milestone.
	Log func(format string, args ...any)
}

func (r *Runner) logf(format string, args ...any) {
	if r.Log != nil {
		r.Log(format, args...)
	}
}

func (r *Runner) client(account ai.Account) (ai.Client, error) {
	if r.NewClient != nil {
		return r.NewClient(account)
	}
	return ai.NewClient(account, r.HTTP)
}

// Run performs one pass: optionally scan, then review the most recent scan.
//
// It returns an error only for conditions the operator must fix — no usable
// account, an unreachable database. A model that failed to answer is recorded
// as a failed review and reported in Result, because that is data about the
// provider, not a reason to stop the loop.
func (r *Runner) Run(ctx context.Context) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	cfg, err := r.Settings(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("autopilot: load settings: %w", err)
	}
	auto := cfg.AI.Autopilot

	account, ok := cfg.AutopilotAccount()
	switch {
	// Read every pass, not only at startup: settings are re-loaded here
	// precisely so a console change takes effect without a restart, and the
	// switch that stops the spending is the one that most has to. Without this
	// case, unticking Enabled left the loop billing the provider and posting
	// "AI review of scan N" until someone restarted the worker.
	case !auto.Enabled:
		return Result{Skipped: "autopilot is switched off"}, nil
	case !ok:
		return Result{Skipped: "no AI account is selected"}, nil
	case !account.Enabled:
		return Result{Skipped: fmt.Sprintf("account %q is disabled", account.Name)}, nil
	}

	if reason, ok := r.overBudget(ctx, auto); ok {
		// Refusing to spend is a decision the user made; it is reported, not
		// treated as a failure.
		return Result{Skipped: reason}, nil
	}

	if auto.ScanFirst {
		if err := r.scan(ctx, cfg); err != nil {
			return Result{}, err
		}
	}

	record, ok, err := r.Store.LatestScan(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("autopilot: load latest scan: %w", err)
	}
	if !ok {
		return Result{Skipped: "no scan has been recorded yet"}, nil
	}

	result, err := r.Review(ctx, account, record)
	if err != nil {
		return result, err
	}
	if auto.Alert && r.Notify != nil {
		if err := r.alert(ctx, account, result); err != nil {
			// The verdict is already recorded; a chat outage must not discard
			// it, so this is reported and the pass still counts as done.
			r.logf("autopilot: alert failed: %v", err)
		}
	}
	return result, nil
}

// overBudget reports whether this month's recorded spend has reached the cap.
// The window is a trailing 30 days rather than a calendar month: a calendar
// reset would let a runaway configuration spend a month's budget on the 31st
// and another on the 1st.
func (r *Runner) overBudget(ctx context.Context, auto settings.Autopilot) (string, bool) {
	budget := auto.MonthlyTokenBudget
	if budget == 0 {
		budget = settings.DefaultMonthlyTokenBudget
	}
	if budget < 0 {
		return "", false
	}

	in, out, err := r.Store.AITokensSince(ctx, time.Now().Add(-30*24*time.Hour))
	if err != nil {
		// A budget that cannot be read is not a licence to spend.
		return fmt.Sprintf("token spend could not be read: %v", err), true
	}
	if spent := in + out; spent >= budget {
		return fmt.Sprintf("token budget reached: %d of %d in the last 30 days", spent, budget), true
	}
	return "", false
}

func (r *Runner) scan(ctx context.Context, cfg settings.Settings) error {
	run := r.Scan
	if run == nil {
		run = awsscan.Run
	}

	opts := awsscan.Options{
		Profile:       cfg.Scan.Profile,
		Region:        cfg.Scan.Region,
		RunProwler:    cfg.Scan.WithProwler,
		RunTrivy:      cfg.Scan.WithTrivy,
		TerraformDirs: cfg.Scan.TerraformDirs,
		MaxImages:     cfg.Scan.MaxImages,
		EngineTimeout: cfg.Scan.EngineTimeout.Duration(),
	}
	r.logf("autopilot: scanning")

	outcome, err := run(ctx, opts, func(stage, detail string) { r.logf("autopilot: %s %s", stage, detail) })
	if err != nil {
		return fmt.Errorf("autopilot: scan: %w", err)
	}

	scanID, err := r.Store.SaveScan(ctx, store.ScanRecord{
		Target:     outcome.AccountID,
		StartedAt:  outcome.Analysis.Result.StartedAt,
		FinishedAt: outcome.Analysis.Result.FinishedAt,
		Partial:    outcome.Analysis.Result.Partial,
		Findings:   outcome.Analysis.Result.Findings,
		Errors:     outcome.Analysis.Result.Errors,
	})
	if err != nil {
		return fmt.Errorf("autopilot: save scan: %w", err)
	}
	if outcome.Graph != nil {
		if err := r.Store.SaveGraph(ctx, scanID, outcome.Graph); err != nil {
			return fmt.Errorf("autopilot: save graph: %w", err)
		}
	}
	r.logf("autopilot: recorded scan %d", scanID)
	return nil
}

// Review analyses one recorded scan with one account and stores the outcome.
// It is exported because the console offers the same thing on demand: the
// difference between autopilot and a button is who decided when, not what runs.
func (r *Runner) Review(ctx context.Context, account ai.Account, record store.ScanRecord) (Result, error) {
	out, g, err := r.rebuild(ctx, record)
	if err != nil {
		return Result{ScanID: record.ID}, err
	}

	salt, err := r.Store.Salt(ctx)
	if err != nil {
		return Result{ScanID: record.ID}, fmt.Errorf("autopilot: pseudonym salt: %w", err)
	}

	client, err := r.client(account)
	if err != nil {
		return Result{ScanID: record.ID}, fmt.Errorf("autopilot: %w", err)
	}

	r.logf("autopilot: reviewing scan %d as %s (%s)", record.ID, account.Name, account.Model)
	analysis, analyzeErr := analyst.Analyze(ctx, client, analyst.Input{
		Account: account,
		Output:  out,
		Graph:   g,
		Mapper:  pseudonym.New(salt),
	}, analyst.Options{Cache: r.Store})

	review := store.AIReview{
		ScanID:       record.ID,
		AccountID:    account.ID,
		AccountName:  account.Name,
		Provider:     string(account.Provider),
		Model:        account.Model,
		CreatedAt:    time.Now().UTC(),
		UnitCount:    analysis.UnitCount,
		InputTokens:  analysis.Usage.InputTokens,
		OutputTokens: analysis.Usage.OutputTokens,
		Verdict:      analysis.Raw,
	}
	if analyzeErr != nil {
		review.Error = analyzeErr.Error()
	}

	reviewID, err := r.Store.SaveAIReview(ctx, review)
	if err != nil {
		return Result{ScanID: record.ID}, fmt.Errorf("autopilot: save review: %w", err)
	}
	// Pruning here rather than on a timer: the cache is only read during a
	// review, so this is the only moment its size matters.
	if err := r.Store.PruneAICache(ctx); err != nil {
		r.logf("autopilot: prune cache: %v", err)
	}

	result := Result{
		ScanID:    record.ID,
		ReviewID:  reviewID,
		Verdict:   analysis.Verdict,
		Usage:     analysis.Usage,
		UnitCount: analysis.UnitCount,
	}
	if analyzeErr != nil {
		return result, fmt.Errorf("autopilot: review scan %d: %w", record.ID, analyzeErr)
	}
	r.logf("autopilot: review %d recorded, %d risk(s), %d+%d tokens",
		reviewID, len(analysis.Verdict.Risks), analysis.Usage.InputTokens, analysis.Usage.OutputTokens)
	return result, nil
}

// rebuild re-runs the deterministic engine over the stored scan, which is what
// `osprey report` does too: the rules live in the binary, so a rule fix applies
// to a scan already on disk without re-scanning the account.
func (r *Runner) rebuild(ctx context.Context, record store.ScanRecord) (engine.Output, *graph.Graph, error) {
	g, err := r.Store.LoadGraph(ctx, record.ID)
	if err != nil {
		return engine.Output{}, nil, fmt.Errorf("autopilot: load graph: %w", err)
	}
	ruleEngine, err := rules.Builtin()
	if err != nil {
		return engine.Output{}, nil, fmt.Errorf("autopilot: load built-in rules: %w", err)
	}

	return engine.Analyze(engine.Input{
		Target:     record.Target,
		Findings:   record.Findings,
		Graph:      g,
		Partial:    record.Partial,
		Errors:     record.Errors,
		StartedAt:  record.StartedAt,
		FinishedAt: record.FinishedAt,
	}, ruleEngine), g, nil
}

// alert renders the verdict for a chat channel.
func (r *Runner) alert(ctx context.Context, account ai.Account, result Result) error {
	if len(result.Verdict.Risks) == 0 {
		// Silence on a clean review is deliberate: the worker already alerts on
		// finding drift, and a daily "nothing to report" trains people to mute
		// the channel.
		return nil
	}

	a := alert.Alert{
		Title:    fmt.Sprintf("AI review of scan %d: %d risk(s)", result.ScanID, len(result.Verdict.Risks)),
		Severity: worstSeverity(result.Verdict),
		Footer: fmt.Sprintf("%s · %s · %d+%d tokens", account.Name, account.Model,
			result.Usage.InputTokens, result.Usage.OutputTokens),
	}
	limit := min(len(result.Verdict.Risks), alertRiskLimit)
	for _, risk := range result.Verdict.Risks[:limit] {
		a.Lines = append(a.Lines, fmt.Sprintf("%s %s — %s (%s confidence)",
			risk.Severity, risk.Title, risk.NextStep, risk.Confidence))
	}
	if rest := len(result.Verdict.Risks) - limit; rest > 0 {
		a.Lines = append(a.Lines, fmt.Sprintf("and %d more in the console", rest))
	}
	return r.Notify.Notify(ctx, a)
}

func worstSeverity(v analyst.Verdict) model.Severity {
	worst := model.SeverityUnknown
	for _, risk := range v.Risks {
		if s := model.ParseSeverity(risk.Severity); s > worst {
			worst = s
		}
	}
	return worst
}

// Start runs a pass immediately and then on every tick, until ctx ends. A
// failing pass is logged and retried on the next tick: an unattended reviewer
// that exits on one provider outage stops reviewing.
func (r *Runner) Start(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		interval = settings.DefaultAutopilotInterval
	}
	r.logf("autopilot: every %s", interval)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		switch result, err := r.Run(ctx); {
		case err != nil && ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			r.logf("autopilot: %v", err)
		case result.Skipped != "":
			r.logf("autopilot: skipped, %s", result.Skipped)
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
