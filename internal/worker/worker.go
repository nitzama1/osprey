// Package worker is osprey's unattended mode: a scheduled rescan that alerts on
// drift, and a CloudTrail poll that alerts on high-risk API calls.
//
// It is read-only and alert-only, per docs/01-mvp-scope.md §2. There is no
// admission control, no runtime sensor, and no writable verb anywhere in it —
// the worker's entire output is a message in a chat channel and a row in the
// same local database the CLI writes.
//
// The two loops are deliberately independent. A rescan takes minutes and a
// CloudTrail poll takes seconds; sharing a schedule would either delay the poll
// or hammer the account. Neither loop exits on failure: an unattended process
// that dies on one throttled API call is worse than one that reports the gap
// and tries again.
package worker

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/nitzama1/osprey/internal/alert"
	"github.com/nitzama1/osprey/internal/autopilot"
	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/collect/cloudtrail"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/store"
)

// Schedule defaults from docs/01-mvp-scope.md §2.
const (
	DefaultInterval     = 6 * time.Hour
	DefaultPollInterval = 5 * time.Minute
)

// alertLineLimit caps how many findings one drift alert names. A rescan after a
// large deploy can produce hundreds; a chat message with hundreds of lines is
// not read at all, so the rest are counted instead.
const alertLineLimit = 10

// trailAlertLimit caps how many individual CloudTrail alerts one poll sends.
// Beyond it the cycle is summarized: a hundred notifications is a denial of
// service against the person on call.
const trailAlertLimit = 10

// Poller is the CloudTrail source. It is an interface so the worker can be
// driven without AWS.
type Poller interface {
	Poll(ctx context.Context) ([]cloudtrail.Event, error)
}

// Reviewer is one unattended AI review pass. It is an interface for the same
// reason Poller is: the worker's loops must be testable without a provider.
type Reviewer interface {
	Run(ctx context.Context) (autopilot.Result, error)
}

// ScanFunc runs one collection-and-analysis pass. It matches awsscan.Run.
type ScanFunc func(ctx context.Context, opts awsscan.Options, progress awsscan.Progress) (awsscan.Outcome, error)

// Config is the worker's schedule and what each pass scans.
type Config struct {
	// Scan is the pass configuration, including which engines to run.
	Scan awsscan.Options
	// Interval is the rescan cadence; zero selects DefaultInterval.
	Interval time.Duration
	// PollInterval is the CloudTrail cadence; zero selects DefaultPollInterval.
	PollInterval time.Duration
	// AutopilotInterval is the AI review cadence. Zero disables the loop, so an
	// unconfigured worker never talks to a model.
	AutopilotInterval time.Duration
	// RescanDisabled runs the CloudTrail loop alone. The Helm chart uses it for
	// the long-running Deployment, whose rescan is a CronJob instead: a rescan
	// that takes minutes should not share a process — or a restart — with a
	// five-minute poll.
	RescanDisabled bool
}

// Worker owns one deployment's loops.
type Worker struct {
	Config

	// Store records every pass, so the diff survives a restart and the GUI can
	// open the same history.
	Store *store.Store
	// Notify receives drift and CloudTrail alerts. A nil-equivalent notifier
	// makes the worker a recorder, which is a legitimate way to run it.
	Notify alert.Notifier
	// Trail polls CloudTrail; nil disables that loop.
	Trail Poller
	// Autopilot reviews recorded scans with a configured AI account. Nil, or a
	// configuration with it switched off, disables that loop. It lives here
	// because unattended reviewing is the same job as unattended scanning: one
	// process, one schedule to reason about, one place that alerts.
	Autopilot Reviewer
	// Run executes one pass; nil uses awsscan.Run.
	Run ScanFunc
	// Log receives operational lines. Nil discards them.
	Log func(format string, args ...any)
}

func (w *Worker) interval() time.Duration {
	if w.Interval > 0 {
		return w.Interval
	}
	return DefaultInterval
}

func (w *Worker) pollInterval() time.Duration {
	if w.PollInterval > 0 {
		return w.PollInterval
	}
	return DefaultPollInterval
}

func (w *Worker) logf(format string, args ...any) {
	if w.Log != nil {
		w.Log(format, args...)
	}
}

// Rescan runs one pass, records it, and alerts on what changed since the
// previous recorded pass. The first pass on an empty database establishes the
// baseline and alerts on nothing: every finding in an account is "new" the
// first time it is seen, and paging someone with all of them would be the
// worker's first and last useful act.
func (w *Worker) Rescan(ctx context.Context) error {
	scan := w.Run
	if scan == nil {
		scan = awsscan.Run
	}
	outcome, err := scan(ctx, w.Scan, func(stage, detail string) {
		w.logf("scan %s: %s", stage, detail)
	})
	if err != nil {
		return fmt.Errorf("worker: scan: %w", err)
	}

	// The baseline is read after the scan and before it is recorded: after,
	// because only the scan knows which account it reached, and before, so this
	// pass cannot be its own baseline.
	//
	// Scoped to that account, because one database holds every account this
	// machine has scanned plus whatever `osprey import` recorded under its own
	// label. Comparing against "the newest scan of anything" meant a laptop
	// that had imported a Prowler file, or scanned a second profile, woke the
	// on-call with every finding in one account reported as new and every
	// finding in the other reported as resolved.
	//
	// Complete only, because a partial scan's findings are a subset: whatever
	// the failed collector would have reported is missing from it, so the next
	// healthy pass would announce all of it as new.
	previous, hadPrevious, err := w.Store.LatestCompleteScanForTarget(ctx, outcome.AccountID)
	if err != nil {
		return fmt.Errorf("worker: load previous scan of %s: %w", outcome.AccountID, err)
	}

	scanID, err := w.record(ctx, outcome)
	if err != nil {
		return err
	}

	current := outcome.Analysis.Result.Findings
	if !hadPrevious {
		w.logf("baseline recorded: scan %d, %d findings", scanID, len(current))
		return nil
	}

	delta := model.Diff(previous.Findings, current)
	// A finding that appeared is real whether or not every collector answered,
	// but a finding that is missing from a partial pass may simply not have
	// been looked for. Reporting those as resolved is how an IAM throttle
	// became "120 finding(s) resolved" — good news, in the tool the on-call
	// trusts to tell them when something broke, and none of it true.
	partial := outcome.Analysis.Result.Partial
	if partial && len(delta.Resolved) > 0 {
		w.logf("scan %d: partial, so %d apparently-resolved finding(s) are not reported",
			scanID, len(delta.Resolved))
		delta.Resolved = nil
	}
	if delta.Empty() {
		w.logf("scan %d: no change (%d findings)", scanID, len(current))
		return nil
	}
	w.logf("scan %d: %d new, %d resolved", scanID, len(delta.New), len(delta.Resolved))
	return w.alertDelta(ctx, outcome.AccountID, scanID, delta, partial)
}

// record persists the pass exactly as the CLI does, so a worker database and a
// laptop database are the same artifact.
func (w *Worker) record(ctx context.Context, outcome awsscan.Outcome) (int64, error) {
	result := outcome.Analysis.Result
	scanID, err := w.Store.SaveScan(ctx, store.ScanRecord{
		Target:     outcome.AccountID,
		StartedAt:  result.StartedAt,
		FinishedAt: result.FinishedAt,
		Partial:    result.Partial,
		Findings:   result.Findings,
		Errors:     result.Errors,
	})
	if err != nil {
		return 0, fmt.Errorf("worker: save scan: %w", err)
	}
	if outcome.Graph != nil {
		if err := w.Store.SaveGraph(ctx, scanID, outcome.Graph); err != nil {
			return 0, fmt.Errorf("worker: save graph: %w", err)
		}
	}
	return scanID, nil
}

// alertDelta sends one message for the whole diff. New findings lead: a fix is
// good news and can wait until after the reader has seen what broke.
func (w *Worker) alertDelta(ctx context.Context, account string, scanID int64, delta model.Delta, partial bool) error {
	if w.Notify == nil {
		return nil
	}

	a := alert.Alert{
		Title:    driftTitle(account, delta),
		Severity: highestSeverity(delta.New),
		Footer:   fmt.Sprintf("osprey scan %d · %s", scanID, account),
	}
	a.Lines = append(a.Lines, findingLines("NEW", delta.New)...)
	a.Lines = append(a.Lines, findingLines("RESOLVED", delta.Resolved)...)
	if partial {
		// Said in the message, not only in the log: the reader is deciding what
		// to act on, and "this list may be short" changes that decision.
		a.Lines = append(a.Lines,
			"PARTIAL a scanner failed during this pass, so anything it would have "+
				"reported is missing and no fixes are claimed")
	}

	if err := w.Notify.Notify(ctx, a); err != nil {
		return fmt.Errorf("worker: send drift alert: %w", err)
	}
	return nil
}

func driftTitle(account string, delta model.Delta) string {
	switch {
	case len(delta.New) > 0 && len(delta.Resolved) > 0:
		return fmt.Sprintf("%d new, %d resolved on %s", len(delta.New), len(delta.Resolved), account)
	case len(delta.New) > 0:
		return fmt.Sprintf("%d new finding(s) on %s", len(delta.New), account)
	default:
		return fmt.Sprintf("%d finding(s) resolved on %s", len(delta.Resolved), account)
	}
}

// findingLines renders at most alertLineLimit findings, worst first, and counts
// whatever it had to leave out.
func findingLines(label string, findings []model.Finding) []string {
	if len(findings) == 0 {
		return nil
	}

	ordered := make([]*model.Finding, len(findings))
	for i := range findings {
		ordered[i] = &findings[i]
	}
	// Sorted by severity only: within a severity the scanner's own order is the
	// order the resources were enumerated in, which is stable across runs.
	stableSortBySeverity(ordered)

	limit := min(len(ordered), alertLineLimit)
	lines := make([]string, 0, limit+1)
	for _, f := range ordered[:limit] {
		resource := f.ResourceARN
		if resource == "" {
			resource = f.ResourceType
		}
		lines = append(lines, fmt.Sprintf("%s %s %s — %s", label, f.Severity, f.RuleID, resource))
	}
	if rest := len(ordered) - limit; rest > 0 {
		lines = append(lines, fmt.Sprintf("%s and %d more", label, rest))
	}
	return lines
}

// stableSortBySeverity orders critical first using an insertion sort: the slice
// is capped by what a chat message can carry, and this keeps equal severities
// in scanner order without pulling in a comparator that could reorder them.
func stableSortBySeverity(findings []*model.Finding) {
	for i := 1; i < len(findings); i++ {
		for j := i; j > 0 && findings[j].Severity > findings[j-1].Severity; j-- {
			findings[j], findings[j-1] = findings[j-1], findings[j]
		}
	}
}

func highestSeverity(findings []model.Finding) model.Severity {
	worst := model.SeverityUnknown
	for i := range findings {
		if findings[i].Severity > worst {
			worst = findings[i].Severity
		}
	}
	return worst
}

// PollTrail reads the high-risk event window and alerts on what it finds. Each
// event gets its own message: these are individually actionable, and batching
// them would bury the one that matters.
func (w *Worker) PollTrail(ctx context.Context) error {
	if w.Trail == nil {
		return nil
	}

	events, pollErr := w.Trail.Poll(ctx)
	if len(events) == 0 {
		return pollErr
	}
	w.logf("cloudtrail: %d high-risk event(s)", len(events))
	if w.Notify == nil {
		return pollErr
	}

	var errs []error
	if pollErr != nil {
		errs = append(errs, pollErr)
	}
	sent := min(len(events), trailAlertLimit)
	for _, e := range events[:sent] {
		a := alert.Alert{
			Title:    e.Name,
			Severity: e.Severity,
			Lines:    []string{e.Message},
			Footer:   fmt.Sprintf("%s · %s", e.Time.Format(time.RFC3339), e.Region),
		}
		if err := w.Notify.Notify(ctx, a); err != nil {
			errs = append(errs, err)
		}
	}
	if rest := len(events) - sent; rest > 0 {
		err := w.Notify.Notify(ctx, alert.Alert{
			Title:    fmt.Sprintf("%d further high-risk events this cycle", rest),
			Severity: model.SeverityHigh,
			Lines:    []string{"Alerting was capped to keep the channel readable; review CloudTrail directly."},
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// review is one autopilot pass, logged. A skipped pass — no account, budget
// spent — is not a failure, and reporting it as one would train the reader to
// ignore the log.
func (w *Worker) review(ctx context.Context) error {
	result, err := w.Autopilot.Run(ctx)
	if err != nil {
		return err
	}
	if result.Skipped != "" {
		w.logf("autopilot skipped: %s", result.Skipped)
		return nil
	}
	w.logf("autopilot: scan %d reviewed, %d risk(s), %d+%d tokens",
		result.ScanID, len(result.Verdict.Risks), result.Usage.InputTokens, result.Usage.OutputTokens)
	return nil
}

// Start runs the configured loops until the context is cancelled. A rescan
// happens immediately so a fresh deployment records its baseline instead of
// waiting six hours to become useful.
func (w *Worker) Start(ctx context.Context) error {
	if w.Store == nil {
		return errors.New("worker: no store")
	}
	if w.RescanDisabled && w.Trail == nil && w.Autopilot == nil {
		return errors.New("worker: every loop is disabled; there is nothing to run")
	}

	var wg sync.WaitGroup
	if !w.RescanDisabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.loop(ctx, "rescan", w.interval(), w.Rescan)
		}()
	}

	if w.Trail != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.loop(ctx, "cloudtrail", w.pollInterval(), w.PollTrail)
		}()
	}

	if w.Autopilot != nil && w.AutopilotInterval > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.loop(ctx, "autopilot", w.AutopilotInterval, w.review)
		}()
	}

	wg.Wait()
	return ctx.Err()
}

// loop runs one job immediately and then on every tick. A failing job is logged
// and retried on the next tick, never fatal.
func (w *Worker) loop(ctx context.Context, name string, every time.Duration, job func(context.Context) error) {
	w.logf("%s loop started, every %s", name, every)

	ticker := time.NewTicker(every)
	defer ticker.Stop()

	for {
		if err := job(ctx); err != nil {
			// A cancelled context is the operator stopping the worker, not a
			// failure worth reporting as one.
			if ctx.Err() != nil {
				return
			}
			w.logf("%s failed: %v", name, err)
		}
		select {
		case <-ctx.Done():
			w.logf("%s loop stopped", name)
			return
		case <-ticker.C:
		}
	}
}
