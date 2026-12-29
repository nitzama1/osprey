package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
)

// newStore opens a database under a directory that does not exist yet, so every
// test also exercises Open's parent-directory creation.
func newStore(t *testing.T) *Store {
	t.Helper()
	return openAt(t, filepath.Join(t.TempDir(), "state", "osprey.db"))
}

func openAt(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open(%q): %v", path, err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// A database outside osprey's own 0700 directory - which is every `--db` path
// a user picks in a project checkout, /tmp or a synced folder - was created
// 0644 under the common umask, leaving the resource inventory, the pseudonym
// map and the provider keys readable by every account on the machine.
func TestOpenRestrictsTheDatabaseFileMode(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	path := filepath.Join(dir, "osprey.db")

	// Held open: closing the last connection deletes the sidecars, and they
	// carry committed rows, so a narrow main file with a wide -wal leaks the
	// same data.
	st := openAt(t, path)
	if err := st.PutMeta(context.Background(), "k", []byte("v")); err != nil {
		t.Fatalf("PutMeta: %v", err)
	}

	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Stat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Errorf("%s mode = %04o, want 0600", filepath.Base(name), got)
		}
	}
}

func mustSave(t *testing.T, s *Store, rec ScanRecord) int64 {
	t.Helper()
	id, err := s.SaveScan(context.Background(), rec)
	if err != nil {
		t.Fatalf("SaveScan: %v", err)
	}
	if id == 0 {
		t.Fatal("SaveScan returned scan id 0")
	}
	return id
}

func checkFinding(t *testing.T, label string, want, got model.Finding) {
	t.Helper()
	if want.ID != got.ID {
		t.Errorf("%s: ID = %q, want %q", label, got.ID, want.ID)
	}
	if want.Source != got.Source {
		t.Errorf("%s: Source = %q, want %q", label, got.Source, want.Source)
	}
	if want.RuleID != got.RuleID {
		t.Errorf("%s: RuleID = %q, want %q", label, got.RuleID, want.RuleID)
	}
	if want.Severity != got.Severity {
		t.Errorf("%s: Severity = %v, want %v", label, got.Severity, want.Severity)
	}
	if want.ResourceARN != got.ResourceARN {
		t.Errorf("%s: ResourceARN = %q, want %q", label, got.ResourceARN, want.ResourceARN)
	}
	if want.ResourceType != got.ResourceType {
		t.Errorf("%s: ResourceType = %q, want %q", label, got.ResourceType, want.ResourceType)
	}
	if want.Region != got.Region {
		t.Errorf("%s: Region = %q, want %q", label, got.Region, want.Region)
	}
	if want.Title != got.Title {
		t.Errorf("%s: Title = %q, want %q", label, got.Title, want.Title)
	}
	if want.Description != got.Description {
		t.Errorf("%s: Description = %q, want %q", label, got.Description, want.Description)
	}
	if want.RemediationTemplateID != got.RemediationTemplateID {
		t.Errorf("%s: RemediationTemplateID = %q, want %q",
			label, got.RemediationTemplateID, want.RemediationTemplateID)
	}
	if (want.Raw == nil) != (got.Raw == nil) {
		t.Errorf("%s: Raw nil-ness = %v, want %v", label, got.Raw == nil, want.Raw == nil)
	}
	if !bytes.Equal(want.Raw, got.Raw) {
		t.Errorf("%s: Raw = %s, want %s", label, got.Raw, want.Raw)
	}
	if !want.FirstSeen.Equal(got.FirstSeen) {
		t.Errorf("%s: FirstSeen = %v, want %v", label, got.FirstSeen, want.FirstSeen)
	}
	if !want.LastSeen.Equal(got.LastSeen) {
		t.Errorf("%s: LastSeen = %v, want %v", label, got.LastSeen, want.LastSeen)
	}
}

func TestFindingsRoundTrip(t *testing.T) {
	t.Parallel()

	tokyo, err := time.LoadLocation("Asia/Tokyo")
	if err != nil {
		t.Skipf("timezone database unavailable: %v", err)
	}

	tests := []struct {
		name    string
		finding model.Finding
	}{
		{
			name: "fully populated",
			finding: model.Finding{
				ID:                    "a1b2c3d4",
				Source:                model.SourceProwler,
				RuleID:                "s3_bucket_public_access",
				Severity:              model.SeverityCritical,
				ResourceARN:           "arn:aws:s3:::osprey-demo",
				ResourceType:          "AwsS3Bucket",
				Region:                "eu-west-1",
				Title:                 "Bucket is publicly readable",
				Description:           "Block public access is disabled on the bucket.",
				RemediationTemplateID: "s3_public_access_block",
				Raw:                   json.RawMessage(`{"check_id":"s3_bucket_public_access","status":"FAIL"}`),
				FirstSeen:             time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC),
				LastSeen:              time.Date(2026, 6, 7, 8, 9, 10, 987654321, time.UTC),
			},
		},
		{
			name:    "zero value",
			finding: model.Finding{},
		},
		{
			name: "no raw evidence and unknown severity",
			finding: model.Finding{
				ID:        "no-raw",
				Source:    model.SourceNative,
				RuleID:    "privesc/iam-passrole-ec2",
				Severity:  model.SeverityUnknown,
				FirstSeen: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
				LastSeen:  time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
			},
		},
		{
			name: "non-utc timestamps normalize",
			finding: model.Finding{
				ID:        "tz",
				Source:    model.SourceTrivy,
				RuleID:    "CVE-2026-0001",
				Severity:  model.SeverityHigh,
				FirstSeen: time.Date(2026, 4, 5, 6, 7, 8, 0, tokyo),
				LastSeen:  time.Date(2026, 4, 5, 9, 10, 11, 0, tokyo),
			},
		},
		{
			name: "unicode and quotes survive binding",
			finding: model.Finding{
				ID:          "weird",
				Source:      model.SourceProwler,
				RuleID:      "rule'; DROP TABLE findings; --",
				Severity:    model.SeverityLow,
				Title:       "café — “smart quotes” \\ backslash",
				Description: "line one\nline two\ttabbed",
				Raw:         json.RawMessage(`{"note":"ünïcödé"}`),
			},
		},
	}

	s := newStore(t)
	findings := make([]model.Finding, 0, len(tests))
	for _, tc := range tests {
		findings = append(findings, tc.finding)
	}
	scanID := mustSave(t, s, ScanRecord{
		Target:     "aws-account:123456789012",
		StartedAt:  time.Date(2026, 6, 7, 8, 0, 0, 0, time.UTC),
		FinishedAt: time.Date(2026, 6, 7, 8, 3, 30, 0, time.UTC),
		Partial:    true,
		Findings:   findings,
	})

	got, err := s.FindingsForScan(context.Background(), scanID)
	if err != nil {
		t.Fatalf("FindingsForScan: %v", err)
	}
	if len(got) != len(tests) {
		t.Fatalf("FindingsForScan returned %d findings, want %d", len(got), len(tests))
	}
	for i, tc := range tests {
		checkFinding(t, tc.name, tc.finding, got[i])
	}

	// The same rows must come back through LatestScan, metadata included.
	latest, ok, err := s.LatestScan(context.Background())
	if err != nil || !ok {
		t.Fatalf("LatestScan: ok = %v, err = %v", ok, err)
	}
	if latest.ID != scanID {
		t.Errorf("LatestScan ID = %d, want %d", latest.ID, scanID)
	}
	if latest.Target != "aws-account:123456789012" {
		t.Errorf("LatestScan Target = %q", latest.Target)
	}
	if !latest.Partial {
		t.Error("LatestScan Partial = false, want true")
	}
	if !latest.StartedAt.Equal(time.Date(2026, 6, 7, 8, 0, 0, 0, time.UTC)) {
		t.Errorf("LatestScan StartedAt = %v", latest.StartedAt)
	}
	if !latest.FinishedAt.Equal(time.Date(2026, 6, 7, 8, 3, 30, 0, time.UTC)) {
		t.Errorf("LatestScan FinishedAt = %v", latest.FinishedAt)
	}
	if len(latest.Findings) != len(tests) {
		t.Fatalf("LatestScan carried %d findings, want %d", len(latest.Findings), len(tests))
	}
	for i, tc := range tests {
		checkFinding(t, "latest/"+tc.name, tc.finding, latest.Findings[i])
	}
}

func TestLatestScanEmptyDatabase(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	rec, ok, err := s.LatestScan(context.Background())
	if err != nil {
		t.Fatalf("LatestScan on empty db: %v", err)
	}
	if ok {
		t.Fatalf("LatestScan reported a scan on an empty db: %+v", rec)
	}
	if rec.ID != 0 || rec.Findings != nil {
		t.Errorf("LatestScan returned non-zero record: %+v", rec)
	}
}

func TestLatestScanPicksMostRecent(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	ctx := context.Background()
	older := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)

	// Saved newest-first on purpose: recency must come from started_at, not
	// from insertion order.
	newID := mustSave(t, s, ScanRecord{Target: "new", StartedAt: newer, FinishedAt: newer})
	mustSave(t, s, ScanRecord{Target: "old", StartedAt: older, FinishedAt: older})

	latest, ok, err := s.LatestScan(ctx)
	if err != nil || !ok {
		t.Fatalf("LatestScan: ok = %v, err = %v", ok, err)
	}
	if latest.ID != newID || latest.Target != "new" {
		t.Errorf("LatestScan = (id %d, %q), want (id %d, %q)",
			latest.ID, latest.Target, newID, "new")
	}
}

// One database holds every account this machine has scanned, plus whatever
// `osprey import` recorded under its own label. A drift comparison that took
// "the newest scan of anything" as its baseline diffed two different accounts,
// so the worker paged the on-call with every finding in one reported as new and
// every finding in the other as resolved.
func TestLatestScanForTargetIgnoresOtherTargets(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	ctx := context.Background()
	first := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	second := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	third := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	mustSave(t, s, ScanRecord{Target: "111122223333", StartedAt: first, FinishedAt: first})
	wantID := mustSave(t, s, ScanRecord{Target: "111122223333", StartedAt: second, FinishedAt: second})
	// The newest scan in the database, and the wrong baseline for the account
	// above: this is what `osprey import` looks like beside a worker.
	newestID := mustSave(t, s, ScanRecord{Target: "imported", StartedAt: third, FinishedAt: third})

	got, ok, err := s.LatestScanForTarget(ctx, "111122223333")
	if err != nil || !ok {
		t.Fatalf("LatestScanForTarget: ok = %v, err = %v", ok, err)
	}
	if got.ID != wantID {
		t.Errorf("baseline = scan %d (%q), want %d", got.ID, got.Target, wantID)
	}

	// An account this database has never seen has no baseline, which is what
	// makes the first pass record one instead of alerting on everything.
	if _, ok, err := s.LatestScanForTarget(ctx, "999999999999"); err != nil || ok {
		t.Errorf("unseen target: ok = %v, err = %v", ok, err)
	}

	// LatestScan keeps its own meaning: the newest scan, whatever it covers.
	if latest, _, _ := s.LatestScan(ctx); latest.ID != newestID {
		t.Errorf("LatestScan = %d, want the newest scan %d", latest.ID, newestID)
	}

	if _, _, err := s.LatestScanForTarget(ctx, ""); err == nil {
		t.Error("an empty target was accepted; it would silently mean 'any account'")
	}
}

// The DSN carries the pragmas, and the `file:` prefix makes SQLite parse the
// whole string as a URI. A concatenated path therefore let the filename be
// truncated at a `#` — opening a different, empty database while the user's
// history sat untouched next to it — and a `?` in the path swallowed the
// pragmas, so the process ran without WAL and blocked the console every time
// the worker wrote. --db is user-supplied, and none of these characters are
// unusual in a directory name.
func TestOpenHandlesURIHostileDatabasePaths(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	for _, dir := range []string{"notes#2", "why?not", "100%pure", "a b", "plain"} {
		t.Run(dir, func(t *testing.T) {
			path := filepath.Join(base, dir, "osprey.db")
			s := openAt(t, path)

			id, err := s.SaveScan(context.Background(), ScanRecord{
				Target:     "111122223333",
				StartedAt:  time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
				FinishedAt: time.Date(2026, 4, 1, 0, 1, 0, 0, time.UTC),
			})
			if err != nil {
				t.Fatalf("SaveScan: %v", err)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("no database at the requested path: %v", err)
			}
			// WAL leaves a sidecar beside the database. Its absence means the
			// pragmas never reached SQLite, which is the quiet half of this
			// bug: one writer then locks out every reader.
			if _, err := os.Stat(path + "-wal"); err != nil {
				t.Errorf("no -wal sidecar, so journal_mode(WAL) did not apply: %v", err)
			}

			latest, ok, err := s.LatestScanForTarget(context.Background(), "111122223333")
			if err != nil || !ok || latest.ID != id {
				t.Errorf("round trip: id %d ok %v err %v", latest.ID, ok, err)
			}
		})
	}
}

func TestFirstSeenCarryForward(t *testing.T) {
	t.Parallel()

	var zero time.Time
	early := time.Date(2025, 11, 1, 12, 0, 0, 0, time.UTC)
	late := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)

	tests := []struct {
		name                string
		priorFirst          time.Time
		currentFirst        time.Time
		currentLast         time.Time
		wantFirst, wantLast time.Time
	}{
		{
			name:         "earlier sighting wins over rescan",
			priorFirst:   early,
			currentFirst: late,
			currentLast:  late,
			wantFirst:    early,
			wantLast:     late,
		},
		{
			name:         "genuinely earlier incoming sighting is kept",
			priorFirst:   late,
			currentFirst: early,
			currentLast:  late,
			wantFirst:    early,
			wantLast:     late,
		},
		{
			name:         "unset prior does not drag first-seen to year one",
			priorFirst:   zero,
			currentFirst: late,
			currentLast:  late,
			wantFirst:    late,
			wantLast:     late,
		},
		{
			name:         "unset incoming inherits the known sighting",
			priorFirst:   early,
			currentFirst: zero,
			currentLast:  late,
			wantFirst:    early,
			wantLast:     late,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			ctx := context.Background()

			base := model.Finding{
				ID:          "carry-fwd",
				Source:      model.SourceProwler,
				RuleID:      "ec2_sg_open_to_world",
				Severity:    model.SeverityHigh,
				ResourceARN: "arn:aws:ec2:eu-west-1:123456789012:security-group/sg-1",
			}

			prior := base
			prior.FirstSeen = tc.priorFirst
			prior.LastSeen = tc.priorFirst
			mustSave(t, s, ScanRecord{Target: "t", Findings: []model.Finding{prior}})

			current := base
			current.FirstSeen = tc.currentFirst
			current.LastSeen = tc.currentLast
			secondID := mustSave(t, s, ScanRecord{
				Target:    "t",
				StartedAt: tc.currentLast,
				Findings:  []model.Finding{current},
			})

			got, err := s.FindingsForScan(ctx, secondID)
			if err != nil {
				t.Fatalf("FindingsForScan: %v", err)
			}
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1", len(got))
			}
			if !got[0].FirstSeen.Equal(tc.wantFirst) {
				t.Errorf("FirstSeen = %v, want %v", got[0].FirstSeen, tc.wantFirst)
			}
			if !got[0].LastSeen.Equal(tc.wantLast) {
				t.Errorf("LastSeen = %v, want %v", got[0].LastSeen, tc.wantLast)
			}
		})
	}
}

func TestFirstSeenCarryForwardSurvivesReopen(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "osprey.db")
	early := time.Date(2025, 7, 1, 0, 0, 0, 0, time.UTC)
	late := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)

	finding := model.Finding{
		ID:          "persisted",
		Source:      model.SourceNative,
		RuleID:      "privesc/iam-create-policy-version",
		Severity:    model.SeverityCritical,
		ResourceARN: "arn:aws:iam::123456789012:user/dev",
	}

	first := finding
	first.FirstSeen, first.LastSeen = early, early

	s1 := openAt(t, path)
	firstID := mustSave(t, s1, ScanRecord{Target: "t", StartedAt: early, Findings: []model.Finding{first}})
	if err := s1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2 := openAt(t, path)

	// Reopening must not have dropped the earlier scan.
	kept, err := s2.FindingsForScan(context.Background(), firstID)
	if err != nil {
		t.Fatalf("FindingsForScan after reopen: %v", err)
	}
	if len(kept) != 1 || !kept[0].FirstSeen.Equal(early) {
		t.Fatalf("reopen lost data: %+v", kept)
	}

	second := finding
	second.FirstSeen, second.LastSeen = late, late
	secondID := mustSave(t, s2, ScanRecord{Target: "t", StartedAt: late, Findings: []model.Finding{second}})

	got, err := s2.FindingsForScan(context.Background(), secondID)
	if err != nil {
		t.Fatalf("FindingsForScan: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
	if !got[0].FirstSeen.Equal(early) {
		t.Errorf("FirstSeen = %v, want %v carried across the reopen", got[0].FirstSeen, early)
	}
	if !got[0].LastSeen.Equal(late) {
		t.Errorf("LastSeen = %v, want %v", got[0].LastSeen, late)
	}
}

func buildGraph(t *testing.T) *graph.Graph {
	t.Helper()
	g := graph.New()
	g.AddNode(graph.Node{
		ID:     "arn:aws:iam::123456789012:role/app",
		Kind:   graph.NodePrincipal,
		Type:   "AWS::IAM::Role",
		Name:   "app",
		Region: "global",
		Attrs:  map[string]string{"instance_profile": "app-profile", "path": "/service/"},
	})
	g.AddNode(graph.Node{
		ID:    "arn:aws:iam::123456789012:policy/admin",
		Kind:  graph.NodePolicy,
		Name:  "admin",
		Attrs: map[string]string{}, // empty-but-present must not become nil
	})
	g.AddNode(graph.Node{
		ID:     "arn:aws:ec2:eu-west-1:123456789012:instance/i-1",
		Kind:   graph.NodeResource,
		Type:   "AWS::EC2::Instance",
		Region: "eu-west-1",
	})
	g.AddEdge(graph.Edge{
		From:    "arn:aws:iam::123456789012:role/app",
		To:      "arn:aws:iam::123456789012:policy/admin",
		Kind:    graph.EdgeGrants,
		Actions: []string{"iam:PassRole", "ec2:RunInstances", "*"},
		Attrs:   map[string]string{"effect": "Allow"},
	})
	g.AddEdge(graph.Edge{
		From: "arn:aws:ec2:eu-west-1:123456789012:instance/i-1",
		To:   graph.Internet,
		Kind: graph.EdgeExposes,
	})
	g.AddEdge(graph.Edge{
		From:    "arn:aws:iam::123456789012:role/app",
		To:      "arn:aws:iam::123456789012:role/app",
		Kind:    graph.EdgeCanAssume,
		Actions: []string{}, // empty-but-present slice
	})
	return g
}

func snapshotNodes(g *graph.Graph) map[string]graph.Node {
	out := make(map[string]graph.Node, g.NodeCount())
	for n := range g.Nodes() {
		out[n.ID] = *n
	}
	return out
}

func TestGraphRoundTrip(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	ctx := context.Background()
	scanID := mustSave(t, s, ScanRecord{Target: "aws-account:123456789012"})

	want := buildGraph(t)
	if err := s.SaveGraph(ctx, scanID, want); err != nil {
		t.Fatalf("SaveGraph: %v", err)
	}

	got, err := s.LoadGraph(ctx, scanID)
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}

	if got.NodeCount() != want.NodeCount() {
		t.Errorf("NodeCount = %d, want %d", got.NodeCount(), want.NodeCount())
	}
	if got.EdgeCount() != want.EdgeCount() {
		t.Errorf("EdgeCount = %d, want %d", got.EdgeCount(), want.EdgeCount())
	}
	// DeepEqual is the right comparison here: it distinguishes a nil attribute
	// map from an allocated empty one, which is exactly the fidelity claim.
	wantNodes, gotNodes := snapshotNodes(want), snapshotNodes(got)
	for id, wn := range wantNodes {
		gn, ok := gotNodes[id]
		if !ok {
			t.Errorf("node %q missing after reload", id)
			continue
		}
		if !reflect.DeepEqual(wn, gn) {
			t.Errorf("node %q = %#v, want %#v", id, gn, wn)
		}
	}
	for id := range gotNodes {
		if _, ok := wantNodes[id]; !ok {
			t.Errorf("node %q invented on reload", id)
		}
	}
	wantEdges, gotEdges := slices.Collect(want.Edges()), slices.Collect(got.Edges())
	if !reflect.DeepEqual(wantEdges, gotEdges) {
		t.Errorf("edges = %#v\nwant %#v", gotEdges, wantEdges)
	}

	// The property the rule engine actually queries must survive the round trip.
	if !got.IsInternetExposed("arn:aws:ec2:eu-west-1:123456789012:instance/i-1") {
		t.Error("internet exposure lost on reload")
	}
	if !got.HasEdge("arn:aws:iam::123456789012:role/app",
		"arn:aws:iam::123456789012:policy/admin", graph.EdgeGrants) {
		t.Error("grants edge lost on reload")
	}
}

func TestSaveGraphReplacesPreviousGraph(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	ctx := context.Background()
	scanID := mustSave(t, s, ScanRecord{Target: "t"})

	if err := s.SaveGraph(ctx, scanID, buildGraph(t)); err != nil {
		t.Fatalf("SaveGraph: %v", err)
	}

	replacement := graph.New()
	replacement.AddEdge(graph.Edge{From: "a", To: "b", Kind: graph.EdgeTrusts})
	if err := s.SaveGraph(ctx, scanID, replacement); err != nil {
		t.Fatalf("SaveGraph replace: %v", err)
	}

	got, err := s.LoadGraph(ctx, scanID)
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}
	if got.NodeCount() != 2 || got.EdgeCount() != 1 {
		t.Fatalf("re-save merged instead of replaced: %d nodes, %d edges",
			got.NodeCount(), got.EdgeCount())
	}
	if !got.HasEdge("a", "b", graph.EdgeTrusts) {
		t.Error("replacement edge missing")
	}
}

func TestLoadGraphWithoutStoredGraph(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	scanID := mustSave(t, s, ScanRecord{Target: "t"})

	g, err := s.LoadGraph(context.Background(), scanID)
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}
	if g == nil {
		t.Fatal("LoadGraph returned a nil graph")
	}
	if g.NodeCount() != 0 || g.EdgeCount() != 0 {
		t.Errorf("expected an empty graph, got %d nodes / %d edges", g.NodeCount(), g.EdgeCount())
	}
}

func TestPseudonyms(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	ctx := context.Background()

	tests := []struct {
		pseudonym, real string
	}{
		{"res-a1b2c3", "arn:aws:s3:::customer-invoices"},
		{"res-000000", ""},
		{"acct-9f8e7d", "123456789012"},
	}
	for _, tc := range tests {
		if err := s.PutPseudonym(ctx, tc.pseudonym, tc.real); err != nil {
			t.Fatalf("PutPseudonym(%q): %v", tc.pseudonym, err)
		}
	}
	for _, tc := range tests {
		real, ok, err := s.ResolvePseudonym(ctx, tc.pseudonym)
		if err != nil {
			t.Fatalf("ResolvePseudonym(%q): %v", tc.pseudonym, err)
		}
		if !ok {
			t.Errorf("ResolvePseudonym(%q) missing", tc.pseudonym)
			continue
		}
		if real != tc.real {
			t.Errorf("ResolvePseudonym(%q) = %q, want %q", tc.pseudonym, real, tc.real)
		}
	}

	// An unknown pseudonym is a miss, not an error.
	real, ok, err := s.ResolvePseudonym(ctx, "res-unknown")
	if err != nil {
		t.Fatalf("ResolvePseudonym miss returned error: %v", err)
	}
	if ok || real != "" {
		t.Errorf("ResolvePseudonym miss = (%q, %v), want (\"\", false)", real, ok)
	}

	// Re-mapping a pseudonym overwrites rather than failing the unique index.
	if err := s.PutPseudonym(ctx, "res-a1b2c3", "arn:aws:s3:::renamed"); err != nil {
		t.Fatalf("PutPseudonym overwrite: %v", err)
	}
	if real, ok, err = s.ResolvePseudonym(ctx, "res-a1b2c3"); err != nil || !ok {
		t.Fatalf("ResolvePseudonym after overwrite: ok = %v, err = %v", ok, err)
	}
	if real != "arn:aws:s3:::renamed" {
		t.Errorf("overwrite not applied, got %q", real)
	}

	if err := s.PutPseudonym(ctx, "", "x"); err == nil {
		t.Error("PutPseudonym accepted an empty pseudonym")
	}
}

func TestSaltStableAcrossReopen(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "nested", "osprey.db")
	ctx := context.Background()

	s1 := openAt(t, path)
	first, err := s1.Salt(ctx)
	if err != nil {
		t.Fatalf("Salt: %v", err)
	}
	if len(first) != saltLen {
		t.Fatalf("Salt length = %d, want %d", len(first), saltLen)
	}
	if bytes.Equal(first, make([]byte, saltLen)) {
		t.Fatal("Salt is all zeroes; it was not generated")
	}

	again, err := s1.Salt(ctx)
	if err != nil {
		t.Fatalf("Salt (second call): %v", err)
	}
	if !bytes.Equal(first, again) {
		t.Fatalf("Salt changed within one session: %x then %x", first, again)
	}

	// The caller gets a copy, so scribbling on it cannot poison the cache.
	clobber := append([]byte(nil), again...)
	for i := range again {
		again[i] ^= 0xff
	}
	third, err := s1.Salt(ctx)
	if err != nil {
		t.Fatalf("Salt (third call): %v", err)
	}
	if !bytes.Equal(third, clobber) {
		t.Errorf("mutating a returned salt changed the cached salt: %x, want %x", third, clobber)
	}

	if err := s1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2 := openAt(t, path)
	reopened, err := s2.Salt(ctx)
	if err != nil {
		t.Fatalf("Salt after reopen: %v", err)
	}
	if !bytes.Equal(first, reopened) {
		t.Fatalf("Salt after reopen = %x, want %x", reopened, first)
	}
}

func TestSaltDiffersBetweenDatabases(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	a, err := newStore(t).Salt(ctx)
	if err != nil {
		t.Fatalf("Salt: %v", err)
	}
	b, err := newStore(t).Salt(ctx)
	if err != nil {
		t.Fatalf("Salt: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatalf("two fresh databases share a salt: %x", a)
	}
}

// Pragmas are set in the DSN precisely so they apply to every pooled
// connection, not just the one that ran a setup statement. Opening several
// connections and asserting on each proves that.
func TestPragmasApplyToEveryPooledConnection(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	ctx := context.Background()

	tests := []struct {
		pragma string
		want   string
	}{
		{"journal_mode", "wal"},
		{"foreign_keys", "1"},
		{"busy_timeout", "5000"},
	}

	// Hold connections open so the pool is forced to create fresh ones.
	const conns = 3
	held := make([]*sql.Conn, 0, conns)
	for range conns {
		c, err := s.db.Conn(ctx)
		if err != nil {
			t.Fatalf("Conn: %v", err)
		}
		t.Cleanup(func() { c.Close() })
		held = append(held, c)
	}

	for i, c := range held {
		for _, tc := range tests {
			var got string
			if err := c.QueryRowContext(ctx, "PRAGMA "+tc.pragma).Scan(&got); err != nil {
				t.Fatalf("conn %d: PRAGMA %s: %v", i, tc.pragma, err)
			}
			if !strings.EqualFold(got, tc.want) {
				t.Errorf("conn %d: PRAGMA %s = %q, want %q", i, tc.pragma, got, tc.want)
			}
		}
	}
}

// Deleting a scan must take its findings and graph with it; otherwise pruning
// scan history would leave orphaned rows that later queries would resurrect.
func TestDeletingAScanCascades(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	ctx := context.Background()
	scanID := mustSave(t, s, ScanRecord{
		Target: "t",
		Findings: []model.Finding{{
			ID: "cascade", Source: model.SourceProwler, RuleID: "r", Severity: model.SeverityLow,
		}},
	})
	if err := s.SaveGraph(ctx, scanID, buildGraph(t)); err != nil {
		t.Fatalf("SaveGraph: %v", err)
	}

	if _, err := s.db.ExecContext(ctx, `DELETE FROM scans WHERE id = ?`, scanID); err != nil {
		t.Fatalf("delete scan: %v", err)
	}

	findings, err := s.FindingsForScan(ctx, scanID)
	if err != nil {
		t.Fatalf("FindingsForScan: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("findings survived the scan deletion: %+v", findings)
	}
	g, err := s.LoadGraph(ctx, scanID)
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}
	if g.NodeCount() != 0 || g.EdgeCount() != 0 {
		t.Errorf("graph survived the scan deletion: %d nodes / %d edges",
			g.NodeCount(), g.EdgeCount())
	}
}

// A partial scan whose reasons are lost is a scan nobody can interpret: the UI
// can only say "results are incomplete" and stop. The errors must survive the
// round trip with the run.
func TestScanErrorsRoundTrip(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	ctx := context.Background()
	want := []model.ScannerError{
		{Scanner: "iam", Stage: "collect", Err: "AccessDenied for iam:GetAccountAuthorizationDetails"},
		{Scanner: "trivy", Stage: "image:1234.dkr.ecr.eu-west-1.amazonaws.com/api:v3",
			Err: "exited 1", Stderr: "MANIFEST_UNKNOWN\n"},
	}
	scanID := mustSave(t, s, ScanRecord{
		Target:     "000000000000",
		StartedAt:  time.Date(2026, 8, 28, 9, 0, 0, 0, time.UTC),
		FinishedAt: time.Date(2026, 8, 28, 9, 1, 0, 0, time.UTC),
		Partial:    true,
		Findings: []model.Finding{{
			ID: "f1", Source: model.SourceTrivy, RuleID: "AWS-0107", Severity: model.SeverityHigh,
		}},
		Errors: want,
	})

	rec, ok, err := s.ScanRecordByID(ctx, scanID)
	if err != nil || !ok {
		t.Fatalf("ScanRecordByID = %v, %v", ok, err)
	}
	if !rec.Partial {
		t.Error("partial flag was not persisted")
	}
	if !slices.Equal(rec.Errors, want) {
		t.Errorf("errors = %+v, want %+v", rec.Errors, want)
	}

	latest, ok, err := s.LatestScan(ctx)
	if err != nil || !ok {
		t.Fatalf("LatestScan = %v, %v", ok, err)
	}
	if !slices.Equal(latest.Errors, want) {
		t.Errorf("LatestScan errors = %+v, want %+v", latest.Errors, want)
	}

	// Deleting the scan must not leave its errors behind to be attached to a
	// later run that reuses the id.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM scans WHERE id = ?`, scanID); err != nil {
		t.Fatalf("delete scan: %v", err)
	}
	remaining, err := s.ErrorsForScan(ctx, scanID)
	if err != nil {
		t.Fatalf("ErrorsForScan: %v", err)
	}
	if len(remaining) != 0 {
		t.Errorf("errors survived the scan deletion: %+v", remaining)
	}
}

func TestScanRecordByIDUnknown(t *testing.T) {
	t.Parallel()

	_, ok, err := newStore(t).ScanRecordByID(context.Background(), 404)
	if err != nil {
		t.Fatalf("ScanRecordByID: %v", err)
	}
	if ok {
		t.Error("an unknown scan id reported a record")
	}
}
