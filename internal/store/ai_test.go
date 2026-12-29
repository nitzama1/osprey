package store

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/model"
)

func mustSaveReview(t *testing.T, s *Store, r AIReview) int64 {
	t.Helper()
	id, err := s.SaveAIReview(context.Background(), r)
	if err != nil {
		t.Fatalf("SaveAIReview: %v", err)
	}
	if id == 0 {
		t.Fatal("SaveAIReview returned review id 0")
	}
	return id
}

// scanFor creates a scan to hang reviews off. Reviews reference scans with a
// foreign key, so no review can be recorded without one.
func scanFor(t *testing.T, s *Store) int64 {
	t.Helper()
	return mustSave(t, s, ScanRecord{
		Target: "000000000000",
		Findings: []model.Finding{{
			ID: "f1", Source: model.SourceProwler, RuleID: "r", Severity: model.SeverityHigh,
		}},
	})
}

// The verdict is the product of the whole AI layer, and it is what a user reads
// weeks later to decide whether to trust the model's judgement. It has to come
// back exactly as the model wrote it: any re-encoding on the way through the
// store would silently rewrite key order and spacing, so a user comparing a
// stored verdict against a provider's logs could not tell them apart.
func TestAIReviewRoundTripPreservesVerdictBytes(t *testing.T) {
	t.Parallel()

	tokyo, err := time.LoadLocation("Asia/Tokyo")
	if err != nil {
		t.Skipf("timezone database unavailable: %v", err)
	}

	s := newStore(t)
	ctx := context.Background()
	scanID := scanFor(t, s)

	// Deliberately non-canonical: reversed key order, odd spacing, an escape and
	// a non-ASCII character. A round trip through encoding/json would normalise
	// all of it.
	verdict := json.RawMessage(`{ "summary":"two units matter",` + "\n" +
		`  "units": [ {"rank":2,"why":"public \u2192 admin"}, {"rank":1,"why":"quoted \"arn\""} ] }`)

	want := AIReview{
		ScanID:      scanID,
		AccountID:   "acct-7f3a",
		AccountName: "work openai",
		Provider:    "openai",
		Model:       "gpt-5-mini",
		// Stored in a non-UTC location: the store normalises to UTC, and the
		// instant must survive that even though the location does not.
		CreatedAt:    time.Date(2026, 8, 29, 14, 5, 6, 123456789, tokyo),
		UnitCount:    20,
		InputTokens:  7940,
		OutputTokens: 1832,
		Verdict:      verdict,
	}
	id := mustSaveReview(t, s, want)

	got, ok, err := s.LatestAIReview(ctx, scanID)
	if err != nil || !ok {
		t.Fatalf("LatestAIReview = %v, %v", ok, err)
	}
	if got.ID != id {
		t.Errorf("ID = %d, want %d", got.ID, id)
	}
	if got.ScanID != want.ScanID {
		t.Errorf("ScanID = %d, want %d", got.ScanID, want.ScanID)
	}
	if got.AccountID != want.AccountID || got.AccountName != want.AccountName {
		t.Errorf("account = %q/%q, want %q/%q",
			got.AccountID, got.AccountName, want.AccountID, want.AccountName)
	}
	if got.Provider != want.Provider || got.Model != want.Model {
		t.Errorf("provider/model = %q/%q, want %q/%q",
			got.Provider, got.Model, want.Provider, want.Model)
	}
	if !got.CreatedAt.Equal(want.CreatedAt) {
		t.Errorf("CreatedAt = %v, want %v", got.CreatedAt, want.CreatedAt)
	}
	if got.UnitCount != want.UnitCount {
		t.Errorf("UnitCount = %d, want %d", got.UnitCount, want.UnitCount)
	}
	if got.InputTokens != want.InputTokens || got.OutputTokens != want.OutputTokens {
		t.Errorf("tokens = %d/%d, want %d/%d",
			got.InputTokens, got.OutputTokens, want.InputTokens, want.OutputTokens)
	}
	if !bytes.Equal(got.Verdict, verdict) {
		t.Errorf("Verdict = %s, want %s", got.Verdict, verdict)
	}
	if got.Error != "" {
		t.Errorf("Error = %q, want empty", got.Error)
	}
}

// "The AI could not be reached" and "the AI found nothing" are different facts,
// and a run that reports the second when the first happened is a silent failure
// of the whole unattended pipeline. The failed run must be on record with its
// reason and without a verdict.
func TestFailedAIReviewIsRecordedWithoutAVerdict(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	ctx := context.Background()
	scanID := scanFor(t, s)

	mustSaveReview(t, s, AIReview{
		ScanID:      scanID,
		AccountID:   "acct-local",
		AccountName: "laptop ollama",
		Provider:    "ollama",
		Model:       "qwen3:8b",
		CreatedAt:   time.Date(2026, 8, 29, 15, 0, 0, 0, time.UTC),
		UnitCount:   20,
		// The prompt was billed before the transport gave up, so the input
		// tokens are real spend even though nothing came back.
		InputTokens: 7801,
		Error:       "post http://127.0.0.1:11434/api/chat: connection refused",
	})

	got, ok, err := s.LatestAIReview(ctx, scanID)
	if err != nil || !ok {
		t.Fatalf("LatestAIReview = %v, %v", ok, err)
	}
	if got.Error == "" {
		t.Error("the failure reason was not persisted")
	}
	// nil, not an empty json.RawMessage: an empty message is not valid JSON and
	// would fail to decode rather than reading as "absent".
	if got.Verdict != nil {
		t.Errorf("Verdict = %s, want nil", got.Verdict)
	}
	if got.InputTokens != 7801 {
		t.Errorf("InputTokens = %d, want 7801", got.InputTokens)
	}
}

// The console shows the newest review of a scan first, and when two accounts
// review one scan in the same autopilot pass their timestamps can be identical.
// Ordering must still be deterministic, newest insert first.
func TestAIReviewsForScanAreNewestFirst(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	ctx := context.Background()
	scanID := scanFor(t, s)
	other := scanFor(t, s)

	base := time.Date(2026, 8, 29, 12, 0, 0, 0, time.UTC)
	oldest := mustSaveReview(t, s, AIReview{
		ScanID: scanID, AccountID: "a", AccountName: "a", Provider: "openai",
		Model: "m", CreatedAt: base,
	})
	// Same instant as the row below, inserted first: the id tie break must put
	// it second.
	tiedFirst := mustSaveReview(t, s, AIReview{
		ScanID: scanID, AccountID: "b", AccountName: "b", Provider: "anthropic",
		Model: "m", CreatedAt: base.Add(time.Minute),
	})
	tiedSecond := mustSaveReview(t, s, AIReview{
		ScanID: scanID, AccountID: "c", AccountName: "c", Provider: "ollama",
		Model: "m", CreatedAt: base.Add(time.Minute),
	})
	// A review of a different scan must not leak into this scan's list.
	mustSaveReview(t, s, AIReview{
		ScanID: other, AccountID: "d", AccountName: "d", Provider: "openai",
		Model: "m", CreatedAt: base.Add(time.Hour),
	})

	got, err := s.AIReviewsForScan(ctx, scanID)
	if err != nil {
		t.Fatalf("AIReviewsForScan: %v", err)
	}
	wantIDs := []int64{tiedSecond, tiedFirst, oldest}
	if len(got) != len(wantIDs) {
		t.Fatalf("got %d reviews, want %d: %+v", len(got), len(wantIDs), got)
	}
	for i, want := range wantIDs {
		if got[i].ID != want {
			t.Errorf("review %d: ID = %d, want %d", i, got[i].ID, want)
		}
	}

	latest, ok, err := s.LatestAIReview(ctx, scanID)
	if err != nil || !ok {
		t.Fatalf("LatestAIReview = %v, %v", ok, err)
	}
	if latest.ID != tiedSecond {
		t.Errorf("LatestAIReview ID = %d, want %d", latest.ID, tiedSecond)
	}
}

// A scan that autopilot has not reviewed yet is the ordinary state of a manual
// scan. It must report "no review", not an error and not a zero-valued review
// that the UI would render as an empty verdict.
func TestLatestAIReviewOnAnUnreviewedScan(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	ctx := context.Background()
	scanID := scanFor(t, s)

	if _, ok, err := s.LatestAIReview(ctx, scanID); err != nil || ok {
		t.Fatalf("LatestAIReview on an unreviewed scan = %v, %v; want false, nil", ok, err)
	}
	// An id that was never a scan behaves the same way.
	if _, ok, err := s.LatestAIReview(ctx, 404); err != nil || ok {
		t.Fatalf("LatestAIReview on an unknown scan = %v, %v; want false, nil", ok, err)
	}
	reviews, err := s.AIReviewsForScan(ctx, scanID)
	if err != nil {
		t.Fatalf("AIReviewsForScan: %v", err)
	}
	if len(reviews) != 0 {
		t.Errorf("got %d reviews for an unreviewed scan", len(reviews))
	}
}

// Pruning scan history must take the reviews with it. A surviving review would
// be re-attached to whatever scan later reuses the id, which would show a
// verdict about findings it never saw.
func TestDeletingAScanCascadesToAIReviews(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	ctx := context.Background()
	scanID := scanFor(t, s)
	mustSaveReview(t, s, AIReview{
		ScanID: scanID, AccountID: "a", AccountName: "a", Provider: "openai", Model: "m",
		CreatedAt: time.Date(2026, 8, 29, 12, 0, 0, 0, time.UTC),
		Verdict:   json.RawMessage(`{"summary":"ok"}`),
	})

	if _, err := s.db.ExecContext(ctx, `DELETE FROM scans WHERE id = ?`, scanID); err != nil {
		t.Fatalf("delete scan: %v", err)
	}

	reviews, err := s.AIReviewsForScan(ctx, scanID)
	if err != nil {
		t.Fatalf("AIReviewsForScan: %v", err)
	}
	if len(reviews) != 0 {
		t.Errorf("reviews survived the scan deletion: %+v", reviews)
	}
	if _, ok, err := s.LatestAIReview(ctx, scanID); err != nil || ok {
		t.Fatalf("LatestAIReview after deletion = %v, %v; want false, nil", ok, err)
	}
}

// The spend budget decides whether autopilot may call a paid provider at all, so
// the window boundary has to be exact in both directions: counting an older run
// would refuse work the user has budget for, and missing a recent one would
// overspend.
func TestAITokensSinceCountsOnlyTheWindow(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	ctx := context.Background()
	scanID := scanFor(t, s)

	cutoff := time.Date(2026, 8, 29, 12, 0, 0, 0, time.UTC)
	rows := []AIReview{
		// Well before the cutoff: must not count.
		{CreatedAt: cutoff.Add(-24 * time.Hour), InputTokens: 5000, OutputTokens: 900},
		// One nanosecond before: the encoding keeps nanosecond resolution, so
		// this must not count either.
		{CreatedAt: cutoff.Add(-time.Nanosecond), InputTokens: 1, OutputTokens: 1},
		// Exactly on the cutoff: the bound is inclusive.
		{CreatedAt: cutoff, InputTokens: 100, OutputTokens: 10},
		{CreatedAt: cutoff.Add(time.Hour), InputTokens: 7000, OutputTokens: 1500},
		// A failed run still spent its prompt tokens.
		{CreatedAt: cutoff.Add(2 * time.Hour), InputTokens: 900, OutputTokens: 0, Error: "429 rate limited"},
	}
	for i := range rows {
		rows[i].ScanID = scanID
		rows[i].AccountID = "a"
		rows[i].AccountName = "a"
		rows[i].Provider = "openai"
		rows[i].Model = "m"
		mustSaveReview(t, s, rows[i])
	}

	in, out, err := s.AITokensSince(ctx, cutoff)
	if err != nil {
		t.Fatalf("AITokensSince: %v", err)
	}
	if wantIn, wantOut := 8000, 1510; in != wantIn || out != wantOut {
		t.Errorf("AITokensSince = %d/%d, want %d/%d", in, out, wantIn, wantOut)
	}

	// A window with nothing in it is the normal state of a fresh install and
	// must total zero rather than fail on SUM's NULL.
	in, out, err = s.AITokensSince(ctx, cutoff.Add(72*time.Hour))
	if err != nil {
		t.Fatalf("AITokensSince on an empty window: %v", err)
	}
	if in != 0 || out != 0 {
		t.Errorf("empty window = %d/%d, want 0/0", in, out)
	}
}

// created_at is whatever the clock said when the review ran, and a host with a
// wrong clock — a VM restored from a snapshot, a container on hardware with a
// dead RTC — persists a row dated years ahead. With the window open at the top,
// that row counted against every later budget: a few of them exceeded the cap
// and autopilot then reported "token budget reached" on every pass until the
// invented date arrived, with nothing in the console able to clear it.
func TestAITokensSinceIgnoresFutureDatedReviews(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	ctx := context.Background()
	scanID := scanFor(t, s)
	now := time.Now().UTC()

	for _, row := range []AIReview{
		{CreatedAt: now.Add(-time.Hour), InputTokens: 100, OutputTokens: 10},
		{CreatedAt: now.Add(365 * 24 * time.Hour), InputTokens: 900_000, OutputTokens: 50_000},
	} {
		row.ScanID = scanID
		row.AccountID = "a"
		row.AccountName = "a"
		row.Provider = "openai"
		row.Model = "m"
		mustSaveReview(t, s, row)
	}

	in, out, err := s.AITokensSince(ctx, now.Add(-30*24*time.Hour))
	if err != nil {
		t.Fatalf("AITokensSince: %v", err)
	}
	if in != 100 || out != 10 {
		t.Errorf("AITokensSince = %d/%d, want 100/10 — the future-dated row was counted", in, out)
	}
}
