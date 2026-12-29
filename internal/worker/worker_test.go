package worker

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/alert"
	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/collect/cloudtrail"
	"github.com/nitzama1/osprey/internal/engine"
	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
	"github.com/nitzama1/osprey/internal/store"
)

// recorder captures alerts instead of sending them.
type recorder struct {
	mu     sync.Mutex
	alerts []alert.Alert
	err    error
}

func (r *recorder) Notify(_ context.Context, a alert.Alert) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.alerts = append(r.alerts, a)
	return r.err
}

func (r *recorder) snapshot() []alert.Alert {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]alert.Alert(nil), r.alerts...)
}

func finding(rule string, sev model.Severity, arn string) model.Finding {
	f := model.Finding{
		Source:      model.SourceProwler,
		RuleID:      rule,
		Severity:    sev,
		ResourceARN: arn,
		Region:      "eu-west-1",
	}
	f.EnsureID()
	return f
}

// outcome builds a scan result the worker can persist and diff.
func outcome(findings ...model.Finding) awsscan.Outcome {
	started := time.Date(2026, 8, 28, 6, 0, 0, 0, time.UTC)
	var result model.Result
	result.Add(findings...)
	result.StartedAt = started
	result.FinishedAt = started.Add(time.Minute)

	return awsscan.Outcome{
		AccountID: "123456789012",
		Region:    "eu-west-1",
		Graph:     graph.New(),
		Analysis:  engine.Output{Result: result},
	}
}

func newWorker(t *testing.T, notify alert.Notifier, scan ScanFunc) *Worker {
	t.Helper()

	st, err := store.Open(filepath.Join(t.TempDir(), "worker.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	return &Worker{Store: st, Notify: notify, Run: scan}
}

// The first pass on an empty database is the baseline. Alerting on every
// pre-existing finding would make the worker's first act the one that gets it
// muted.
func TestFirstRescanIsABaseline(t *testing.T) {
	t.Parallel()

	rec := &recorder{}
	w := newWorker(t, rec, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		return outcome(finding("s3-public", model.SeverityHigh, "arn:aws:s3:::a")), nil
	})

	if err := w.Rescan(context.Background()); err != nil {
		t.Fatalf("Rescan: %v", err)
	}
	if got := rec.snapshot(); len(got) != 0 {
		t.Errorf("baseline sent %d alerts: %+v", len(got), got)
	}

	// It is still recorded: the next pass has to have something to diff against.
	latest, ok, err := w.Store.LatestScan(context.Background())
	if err != nil || !ok {
		t.Fatalf("LatestScan = %v, %v", ok, err)
	}
	if len(latest.Findings) != 1 {
		t.Errorf("baseline recorded %d findings, want 1", len(latest.Findings))
	}
}

// A database the worker shares with an `osprey import`, or with a scan of a
// second profile, must not become the worker's baseline. It used to: Rescan
// asked for the newest scan of anything, so the first pass after an import
// diffed AWS against the imported file and paged the on-call with every
// finding in one account reported as new and every finding in the other
// reported as resolved.
func TestRescanIgnoresAnotherTargetsScan(t *testing.T) {
	t.Parallel()

	rec := &recorder{}
	w := newWorker(t, rec, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		return outcome(finding("s3-public", model.SeverityHigh, "arn:aws:s3:::a")), nil
	})

	ctx := context.Background()
	// Recorded after the account the worker watches would have been, and with
	// findings that share nothing with it — the shape of an imported Prowler
	// file sitting in ~/.osprey/osprey.db.
	imported := time.Date(2026, 8, 29, 6, 0, 0, 0, time.UTC)
	if _, err := w.Store.SaveScan(ctx, store.ScanRecord{
		Target:     "imported",
		StartedAt:  imported,
		FinishedAt: imported.Add(time.Minute),
		Findings: []model.Finding{
			finding("kms-rotation", model.SeverityMedium, "arn:aws:kms:::key/1"),
			finding("lambda-public", model.SeverityHigh, "arn:aws:lambda:::fn/2"),
		},
	}); err != nil {
		t.Fatalf("record the other target's scan: %v", err)
	}

	if err := w.Rescan(ctx); err != nil {
		t.Fatalf("Rescan: %v", err)
	}
	if got := rec.snapshot(); len(got) != 0 {
		t.Fatalf("the first pass on this account alerted against another target's scan: %+v", got)
	}

	// The second pass has a real baseline of its own, and a genuine change in
	// this account still alerts.
	w.Run = func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		return outcome(
			finding("s3-public", model.SeverityHigh, "arn:aws:s3:::a"),
			finding("sg-open-ssh", model.SeverityCritical, "arn:aws:ec2:::sg/b"),
		), nil
	}
	if err := w.Rescan(ctx); err != nil {
		t.Fatalf("second Rescan: %v", err)
	}
	alerts := rec.snapshot()
	if len(alerts) != 1 {
		t.Fatalf("second pass sent %d alerts, want 1: %+v", len(alerts), alerts)
	}
	if !strings.Contains(alerts[0].Title, "1 new") {
		t.Errorf("alert title = %q, want it to name the one new finding", alerts[0].Title)
	}
}

// awsscan downgrades a run to partial and returns no error when a collector is
// throttled, so the surviving findings are a subset of the account's. Diffing
// that subset as if it were the whole picture turned an IAM throttle into
// "120 finding(s) resolved" — good news, none of it true, in the tool the
// on-call trusts to say when something broke. The next healthy pass then
// announced the same 120 as new.
func TestPartialRescanClaimsNoFixes(t *testing.T) {
	t.Parallel()

	stable := finding("s3-public", model.SeverityHigh, "arn:aws:s3:::a")
	iam := finding("privesc/passrole", model.SeverityCritical, "arn:aws:iam:::role/admin")

	rec := &recorder{}
	w := newWorker(t, rec, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		return outcome(stable, iam), nil
	})
	ctx := context.Background()

	// A complete baseline.
	if err := w.Rescan(ctx); err != nil {
		t.Fatalf("baseline: %v", err)
	}

	// The IAM collector is throttled: its findings are absent and the run is
	// partial. A new finding elsewhere is still real and still has to be sent.
	appeared := finding("sg-open-ssh", model.SeverityCritical, "arn:aws:ec2:::sg/b")
	w.Run = func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		out := outcome(stable, appeared)
		out.Analysis.Result.Partial = true
		out.Analysis.Result.AddError("iam", "collect", errors.New("Throttling: Rate exceeded"), "")
		return out, nil
	}
	if err := w.Rescan(ctx); err != nil {
		t.Fatalf("partial rescan: %v", err)
	}

	alerts := rec.snapshot()
	if len(alerts) != 1 {
		t.Fatalf("partial pass sent %d alerts, want 1: %+v", len(alerts), alerts)
	}
	if strings.Contains(alerts[0].Title, "resolved") {
		t.Errorf("title = %q, want no claim about resolved findings", alerts[0].Title)
	}
	joined := strings.Join(alerts[0].Lines, " | ")
	if strings.Contains(joined, "RESOLVED") {
		t.Errorf("lines claim a fix from a partial pass: %s", joined)
	}
	if !strings.Contains(joined, "NEW critical sg-open-ssh") {
		t.Errorf("the genuinely new finding was dropped: %s", joined)
	}
	if !strings.Contains(joined, "PARTIAL") {
		t.Errorf("the message does not say the pass was partial: %s", joined)
	}

	// The next healthy pass compares against the last complete scan, so the
	// throttled pass cannot make its own missing findings look new.
	w.Run = func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		return outcome(stable, iam, appeared), nil
	}
	if err := w.Rescan(ctx); err != nil {
		t.Fatalf("recovered rescan: %v", err)
	}
	alerts = rec.snapshot()
	if len(alerts) != 2 {
		t.Fatalf("recovered pass sent %d alerts in total, want 2: %+v", len(alerts), alerts)
	}
	if !strings.Contains(alerts[1].Title, "1 new") {
		t.Errorf("recovered title = %q, want only the one finding that appeared", alerts[1].Title)
	}
}

func TestRescanAlertsOnNewAndResolved(t *testing.T) {
	t.Parallel()

	rec := &recorder{}
	var current []model.Finding
	w := newWorker(t, rec, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		return outcome(current...), nil
	})
	ctx := context.Background()

	current = []model.Finding{finding("s3-public", model.SeverityHigh, "arn:aws:s3:::a")}
	if err := w.Rescan(ctx); err != nil {
		t.Fatal(err)
	}

	// One appears, one disappears.
	current = []model.Finding{finding("open-ssh", model.SeverityCritical, "arn:aws:ec2:eu-west-1:1:security-group/sg-1")}
	if err := w.Rescan(ctx); err != nil {
		t.Fatal(err)
	}

	alerts := rec.snapshot()
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts, want 1: %+v", len(alerts), alerts)
	}
	a := alerts[0]
	if !strings.Contains(a.Title, "1 new") || !strings.Contains(a.Title, "1 resolved") {
		t.Errorf("title = %q, want both counts", a.Title)
	}
	// The alert's severity drives the notification icon, so it must reflect the
	// worst thing that appeared, not the worst thing that went away.
	if a.Severity != model.SeverityCritical {
		t.Errorf("severity = %v, want critical", a.Severity)
	}

	body := strings.Join(a.Lines, "\n")
	if !strings.Contains(body, "NEW critical open-ssh") {
		t.Errorf("alert does not name the new finding:\n%s", body)
	}
	if !strings.Contains(body, "RESOLVED high s3-public") {
		t.Errorf("alert does not name the resolved finding:\n%s", body)
	}
	// New leads: a fix can wait until after the reader sees what broke.
	if strings.Index(body, "NEW") > strings.Index(body, "RESOLVED") {
		t.Errorf("resolved findings are listed before new ones:\n%s", body)
	}
}

func TestRescanSilentWhenNothingChanged(t *testing.T) {
	t.Parallel()

	rec := &recorder{}
	w := newWorker(t, rec, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		return outcome(finding("s3-public", model.SeverityHigh, "arn:aws:s3:::a")), nil
	})
	ctx := context.Background()

	for range 3 {
		if err := w.Rescan(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := rec.snapshot(); len(got) != 0 {
		t.Errorf("an unchanged account produced %d alerts: %+v", len(got), got)
	}
}

// A chat message with hundreds of lines is not read. The overflow is counted
// rather than dropped silently.
func TestDriftAlertCapsItsLines(t *testing.T) {
	t.Parallel()

	rec := &recorder{}
	var current []model.Finding
	w := newWorker(t, rec, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		return outcome(current...), nil
	})
	ctx := context.Background()

	current = []model.Finding{finding("seed", model.SeverityLow, "arn:seed")}
	if err := w.Rescan(ctx); err != nil {
		t.Fatal(err)
	}

	current = nil
	for i := range alertLineLimit + 5 {
		current = append(current, finding("rule", model.SeverityMedium, "arn:aws:s3:::bucket-"+string(rune('a'+i))))
	}
	if err := w.Rescan(ctx); err != nil {
		t.Fatal(err)
	}

	alerts := rec.snapshot()
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts, want 1", len(alerts))
	}
	body := alerts[0].Lines
	// alertLineLimit new lines + the overflow count + one resolved line.
	if len(body) != alertLineLimit+2 {
		t.Fatalf("alert carries %d lines, want %d:\n%s", len(body), alertLineLimit+2, strings.Join(body, "\n"))
	}
	if !strings.Contains(strings.Join(body, "\n"), "NEW and 5 more") {
		t.Errorf("overflow was not counted:\n%s", strings.Join(body, "\n"))
	}
}

// Worst first: the reader's eye lands on the critical finding, not on whichever
// bucket happened to be enumerated first.
func TestDriftLinesAreWorstFirst(t *testing.T) {
	t.Parallel()

	lines := findingLines("NEW", []model.Finding{
		finding("low-one", model.SeverityLow, "arn:1"),
		finding("crit-one", model.SeverityCritical, "arn:2"),
		finding("med-one", model.SeverityMedium, "arn:3"),
	})
	if len(lines) != 3 {
		t.Fatalf("got %d lines", len(lines))
	}
	if !strings.Contains(lines[0], "crit-one") || !strings.Contains(lines[2], "low-one") {
		t.Errorf("lines are not worst-first:\n%s", strings.Join(lines, "\n"))
	}
}

func TestRescanReportsScanFailure(t *testing.T) {
	t.Parallel()

	rec := &recorder{}
	w := newWorker(t, rec, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		return awsscan.Outcome{}, errors.New("expired credentials")
	})

	err := w.Rescan(context.Background())
	if err == nil {
		t.Fatal("a failed scan was reported as success")
	}
	if !strings.Contains(err.Error(), "expired credentials") {
		t.Errorf("error = %v", err)
	}
	// Nothing was recorded, so the next successful pass diffs against the last
	// good state rather than against an empty one.
	if _, ok, _ := w.Store.LatestScan(context.Background()); ok {
		t.Error("a failed scan was persisted")
	}
	if got := rec.snapshot(); len(got) != 0 {
		t.Errorf("a failed scan alerted: %+v", got)
	}
}

// fakePoller serves canned CloudTrail events.
type fakePoller struct {
	events []cloudtrail.Event
	err    error
	calls  int
	mu     sync.Mutex
}

func (f *fakePoller) Poll(context.Context) ([]cloudtrail.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.events, f.err
}

func TestPollTrailAlertsPerEvent(t *testing.T) {
	t.Parallel()

	rec := &recorder{}
	w := newWorker(t, rec, nil)
	w.Trail = &fakePoller{events: []cloudtrail.Event{
		{
			ID: "e1", Name: "StopLogging", Severity: model.SeverityCritical,
			Message: "CloudTrail logging stopped on trail org-trail by admin — possible defense evasion",
			Time:    time.Date(2026, 8, 28, 11, 0, 0, 0, time.UTC), Region: "eu-west-1",
		},
		{
			ID: "e2", Name: "CreateAccessKey", Severity: model.SeverityHigh,
			Message: "New access key created for svc by admin — verify this was intended",
			Time:    time.Date(2026, 8, 28, 11, 1, 0, 0, time.UTC), Region: "eu-west-1",
		},
	}}

	if err := w.PollTrail(context.Background()); err != nil {
		t.Fatalf("PollTrail: %v", err)
	}
	alerts := rec.snapshot()
	if len(alerts) != 2 {
		t.Fatalf("got %d alerts, want one per event", len(alerts))
	}
	if alerts[0].Title != "StopLogging" || alerts[0].Severity != model.SeverityCritical {
		t.Errorf("first alert = %+v", alerts[0])
	}
	if !strings.Contains(alerts[0].Lines[0], "defense evasion") {
		t.Errorf("alert lost the rendered message: %+v", alerts[0].Lines)
	}
	// The footer carries when and where, which is what makes the alert
	// correlatable with the account's own logs.
	if !strings.Contains(alerts[0].Footer, "2026-08-28T11:00:00Z") || !strings.Contains(alerts[0].Footer, "eu-west-1") {
		t.Errorf("footer = %q", alerts[0].Footer)
	}
}

func TestPollTrailCapsAlertStorm(t *testing.T) {
	t.Parallel()

	rec := &recorder{}
	w := newWorker(t, rec, nil)
	var events []cloudtrail.Event
	for i := range trailAlertLimit + 7 {
		events = append(events, cloudtrail.Event{
			ID: string(rune('a' + i)), Name: "AttachRolePolicy",
			Severity: model.SeverityHigh, Message: "policy attached",
		})
	}
	w.Trail = &fakePoller{events: events}

	if err := w.PollTrail(context.Background()); err != nil {
		t.Fatalf("PollTrail: %v", err)
	}
	alerts := rec.snapshot()
	if len(alerts) != trailAlertLimit+1 {
		t.Fatalf("sent %d alerts, want %d plus one summary", len(alerts), trailAlertLimit)
	}
	if !strings.Contains(alerts[len(alerts)-1].Title, "7 further high-risk events") {
		t.Errorf("summary alert = %q", alerts[len(alerts)-1].Title)
	}
}

// A throttled poll still delivers the events it did read.
func TestPollTrailPartialFailure(t *testing.T) {
	t.Parallel()

	rec := &recorder{}
	w := newWorker(t, rec, nil)
	w.Trail = &fakePoller{
		events: []cloudtrail.Event{{ID: "e1", Name: "DeleteTrail", Message: "trail deleted"}},
		err:    errors.New("ThrottlingException"),
	}

	if err := w.PollTrail(context.Background()); err == nil {
		t.Fatal("a partial poll was reported as success")
	}
	if got := rec.snapshot(); len(got) != 1 {
		t.Errorf("got %d alerts, want the one event that was read", len(got))
	}
}

// Both loops must run, and cancellation must stop them promptly rather than
// waiting out an interval.
func TestStartRunsBothLoopsUntilCancelled(t *testing.T) {
	t.Parallel()

	rec := &recorder{}
	scans := make(chan struct{}, 8)
	w := newWorker(t, rec, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		select {
		case scans <- struct{}{}:
		default:
		}
		return outcome(), nil
	})
	poller := &fakePoller{}
	w.Trail = poller
	w.Interval = 10 * time.Millisecond
	w.PollInterval = 10 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Start(ctx) }()

	select {
	case <-scans:
	case <-time.After(5 * time.Second):
		t.Fatal("the rescan loop never ran")
	}

	deadline := time.After(5 * time.Second)
	for {
		poller.mu.Lock()
		calls := poller.calls
		poller.mu.Unlock()
		if calls > 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("the cloudtrail loop never ran")
		case <-time.After(5 * time.Millisecond):
		}
	}

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Start returned %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return after cancellation")
	}
}

// A failing job must not end the loop: an unattended worker that exits on one
// throttled call stops protecting the account it was deployed to watch.
func TestLoopSurvivesFailures(t *testing.T) {
	t.Parallel()

	rec := &recorder{}
	attempts := make(chan struct{}, 8)
	w := newWorker(t, rec, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		select {
		case attempts <- struct{}{}:
		default:
		}
		return awsscan.Outcome{}, errors.New("throttled")
	})
	w.Interval = 5 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Start(ctx)

	for i := range 2 {
		select {
		case <-attempts:
		case <-time.After(5 * time.Second):
			t.Fatalf("loop stopped after %d failed attempts", i)
		}
	}
}
