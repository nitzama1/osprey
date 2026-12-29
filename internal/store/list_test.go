package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/model"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "osprey.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func saveScanWith(t *testing.T, st *Store, target string, started time.Time, partial bool, sevs ...model.Severity) int64 {
	t.Helper()
	findings := make([]model.Finding, 0, len(sevs))
	for i, sev := range sevs {
		f := model.Finding{
			Source:      model.SourceProwler,
			RuleID:      target + "-rule-" + string(rune('a'+i)),
			Severity:    sev,
			ResourceARN: "arn:aws:s3:::" + target,
			FirstSeen:   started,
			LastSeen:    started,
		}
		f.EnsureID()
		findings = append(findings, f)
	}
	id, err := st.SaveScan(context.Background(), ScanRecord{
		Target:     target,
		StartedAt:  started,
		FinishedAt: started.Add(time.Minute),
		Partial:    partial,
		Findings:   findings,
	})
	if err != nil {
		t.Fatalf("SaveScan: %v", err)
	}
	return id
}

func TestListScansHistogramAndOrder(t *testing.T) {
	st := openTestStore(t)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	saveScanWith(t, st, "older", base, false, model.SeverityLow)
	newest := saveScanWith(t, st, "newer", base.Add(time.Hour), true,
		model.SeverityCritical, model.SeverityCritical, model.SeverityHigh)

	list, err := st.ListScans(context.Background(), 10)
	if err != nil {
		t.Fatalf("ListScans: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("got %d scans, want 2", len(list))
	}
	if list[0].ID != newest {
		t.Errorf("first entry id = %d, want the newest scan %d", list[0].ID, newest)
	}
	if list[0].Total != 3 {
		t.Errorf("total = %d, want 3", list[0].Total)
	}
	if got := list[0].CountsByName["critical"]; got != 2 {
		t.Errorf("critical count = %d, want 2", got)
	}
	if got := list[0].Counts[model.SeverityHigh]; got != 1 {
		t.Errorf("high count = %d, want 1", got)
	}
	if !list[0].Partial {
		t.Error("partial flag lost")
	}
}

// A scan that found nothing is a real, reportable outcome: it must still appear
// in the picker rather than vanishing because the LEFT JOIN produced no
// findings rows.
func TestListScansIncludesEmptyScan(t *testing.T) {
	st := openTestStore(t)
	id := saveScanWith(t, st, "clean", time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC), false)

	list, err := st.ListScans(context.Background(), 10)
	if err != nil {
		t.Fatalf("ListScans: %v", err)
	}
	if len(list) != 1 || list[0].ID != id {
		t.Fatalf("empty scan missing from list: %+v", list)
	}
	if list[0].Total != 0 || len(list[0].CountsByName) != 0 {
		t.Errorf("empty scan reported findings: %+v", list[0])
	}
}

// Regression: ScanByID once filtered the output of ListScans, inheriting its
// LIMIT, so any scan older than the newest page reported "not found" and the
// UI 404'd on it. It must query the row directly.
func TestScanByIDFindsScanBeyondListLimit(t *testing.T) {
	st := openTestStore(t)
	base := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	// The default page is 100; the first scan saved is the oldest and so falls
	// outside it once more than 100 exist.
	oldest := saveScanWith(t, st, "oldest", base, false, model.SeverityMedium)
	for i := 1; i <= 120; i++ {
		saveScanWith(t, st, "filler", base.Add(time.Duration(i)*time.Minute), false, model.SeverityLow)
	}

	page, err := st.ListScans(context.Background(), 0)
	if err != nil {
		t.Fatalf("ListScans: %v", err)
	}
	for _, s := range page {
		if s.ID == oldest {
			t.Fatal("test is not exercising the bug: the oldest scan is inside the default page")
		}
	}

	got, ok, err := st.ScanByID(context.Background(), oldest)
	if err != nil {
		t.Fatalf("ScanByID: %v", err)
	}
	if !ok {
		t.Fatal("ScanByID reported the oldest scan as missing; it is outside the list page but exists")
	}
	if got.ID != oldest || got.Target != "oldest" {
		t.Errorf("ScanByID returned %+v, want the oldest scan", got)
	}
	if got.CountsByName["medium"] != 1 {
		t.Errorf("histogram = %v, want one medium", got.CountsByName)
	}
}

func TestScanByIDUnknown(t *testing.T) {
	st := openTestStore(t)
	if _, ok, err := st.ScanByID(context.Background(), 999); err != nil || ok {
		t.Fatalf("ScanByID(999) = ok:%v err:%v, want false with no error", ok, err)
	}
}
