package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/engine"
	"github.com/nitzama1/osprey/internal/model"
)

// fakeOutcome is what a successful scan produces, without touching AWS. The
// scan seam (Server.scan, type ScanFunc) is what makes this substitutable.
func fakeOutcome() awsscan.Outcome {
	started := time.Date(2026, 8, 28, 9, 0, 0, 0, time.UTC)
	var result model.Result
	result.StartedAt = started
	result.FinishedAt = started.Add(time.Minute)
	result.Findings = seedFindings(started)

	return awsscan.Outcome{
		AccountID: "111122223333",
		Region:    "us-east-1",
		Graph:     seedGraph(),
		Analysis:  engine.Output{Result: result},
	}
}

// pollJob polls until the job leaves the running state, mirroring what the GUI
// does. It fails rather than hanging: a job that never settles is a bug in the
// server, not a slow test.
func pollJob(t *testing.T, srv *Server, jobID string) Job {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for {
		rec := request(t, srv, http.MethodGet, "/api/jobs/"+jobID, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET job: status = %d, body %s", rec.Code, rec.Body.String())
		}
		var job Job
		if err := json.Unmarshal(rec.Body.Bytes(), &job); err != nil {
			t.Fatalf("decode job %q: %v", rec.Body.String(), err)
		}
		if job.State != jobRunning {
			return job
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s never left the running state: %+v", jobID, job)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func startScan(t *testing.T, srv *Server, body string) string {
	t.Helper()

	rec := request(t, srv, http.MethodPost, "/api/scans", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /api/scans: status = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	got := decodeBody[struct {
		JobID string `json:"job_id"`
	}](t, rec)
	if len(got.JobID) != 32 {
		t.Fatalf("job_id = %q, want 32 hex characters from crypto/rand", got.JobID)
	}
	return got.JobID
}

func TestJobLifecycleRunningToDone(t *testing.T) {
	release := make(chan struct{})
	var gotOpts awsscan.Options

	srv, _ := newServer(t, func(ctx context.Context, opts awsscan.Options, progress awsscan.Progress) (awsscan.Outcome, error) {
		gotOpts = opts
		progress("identity", "verifying credentials")
		progress("collect", "iam ok (0 warnings)")
		// The scan must outlive the request that started it. By the time this
		// unblocks, the 202 has long been written and its context cancelled;
		// a scan derived from the request context would be dead here.
		<-release
		if err := ctx.Err(); err != nil {
			return awsscan.Outcome{}, fmt.Errorf("scan context was cancelled with the request: %w", err)
		}
		progress("analyze", "correlating")
		return fakeOutcome(), nil
	})

	jobID := startScan(t, srv, `{"profile":"aws-qa","region":"us-east-1"}`)

	// While blocked, the job is visible and running.
	rec := request(t, srv, http.MethodGet, "/api/jobs/"+jobID, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET job while running: status = %d", rec.Code)
	}
	if running := decodeBody[Job](t, rec); running.State != jobRunning {
		t.Errorf("state = %q while the scan is blocked, want %q", running.State, jobRunning)
	}

	close(release)
	job := pollJob(t, srv, jobID)

	if job.State != jobDone {
		t.Fatalf("state = %q, error %q; want %q", job.State, job.Error, jobDone)
	}
	if job.Stage != "done" || job.Error != "" {
		t.Errorf("job = %+v, want stage done and no error", job)
	}
	if job.ScanID <= 0 {
		t.Fatalf("scan_id = %d, want the id of the persisted scan", job.ScanID)
	}
	if gotOpts.Profile != "aws-qa" || gotOpts.Region != "us-east-1" {
		t.Errorf("scan options = %+v, want the posted profile and region", gotOpts)
	}
	// Progress must survive for the poller, in order.
	want := []string{
		"identity: verifying credentials",
		"collect: iam ok (0 warnings)",
		"analyze: correlating",
		"analyze: recording scan",
	}
	for i, line := range want {
		if i >= len(job.Progress) || job.Progress[i] != line {
			t.Fatalf("progress = %v, want it to start with %v", job.Progress, want)
		}
	}

	// The scan was persisted, so it is now listable and reportable — the whole
	// point of running it.
	list := request(t, srv, http.MethodGet, "/api/scans", "")
	if !strings.Contains(list.Body.String(), `"target":"111122223333"`) {
		t.Errorf("scan list does not contain the persisted scan: %s", list.Body.String())
	}
	rep := request(t, srv, http.MethodGet, fmt.Sprintf("/api/scans/%d/report", job.ScanID), "")
	if rep.Code != http.StatusOK {
		t.Errorf("report for persisted scan: status = %d, body %s", rep.Code, rep.Body.String())
	}
}

func TestJobLifecycleError(t *testing.T) {
	srv, _ := newServer(t, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		return awsscan.Outcome{}, errors.New("operation error STS: GetCallerIdentity, expired credentials")
	})

	job := pollJob(t, srv, startScan(t, srv, `{"profile":"stale"}`))

	if job.State != jobError {
		t.Fatalf("state = %q, want %q", job.State, jobError)
	}
	// The error text is the entire explanation the user gets, so it must reach
	// them intact rather than as "scan failed".
	if !strings.Contains(job.Error, "expired credentials") {
		t.Errorf("error = %q, want the underlying cause verbatim", job.Error)
	}
	if job.ScanID != 0 {
		t.Errorf("scan_id = %d, want 0 for a failed scan", job.ScanID)
	}
}

func TestStartScanAcceptsEmptyBody(t *testing.T) {
	srv, _ := newServer(t, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		return fakeOutcome(), nil
	})

	// No body at all means "use the default credential chain and its region",
	// which is the zero-configuration path the CLI offers.
	job := pollJob(t, srv, startScan(t, srv, ""))
	if job.State != jobDone {
		t.Fatalf("state = %q, error %q; want done", job.State, job.Error)
	}
}

func TestStartScanRejectsUnknownFields(t *testing.T) {
	srv, _ := newServer(t, nil)

	rec := request(t, srv, http.MethodPost, "/api/scans", `{"profile":"p","regions":"typo"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for an unknown field", rec.Code)
	}
	if got := decodeBody[errorBody](t, rec); !strings.Contains(got.Error, "regions") {
		t.Errorf("error = %q, want it to name the offending field", got.Error)
	}
}

func TestUnknownJobIs404(t *testing.T) {
	srv, _ := newServer(t, nil)

	rec := request(t, srv, http.MethodGet, "/api/jobs/deadbeef", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if got := decodeBody[errorBody](t, rec); got.Error == "" {
		t.Error("404 body carries no error message")
	}
}

func TestJobIDsAreUnique(t *testing.T) {
	m := newJobManager(0)

	seen := make(map[string]struct{}, 64)
	for range 64 {
		job, err := m.start()
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		if _, dup := seen[job.ID]; dup {
			t.Fatalf("duplicate job id %q", job.ID)
		}
		seen[job.ID] = struct{}{}
	}
}

func TestJobMapIsCapped(t *testing.T) {
	const max = 4
	m := newJobManager(max)

	var ids []string
	for i := range 40 {
		job, err := m.start()
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		ids = append(ids, job.ID)
		m.finish(job.ID, int64(i+1), "done")
	}

	m.mu.Lock()
	retained, ordered := len(m.jobs), len(m.order)
	m.mu.Unlock()

	if retained != max || ordered != max {
		t.Fatalf("retained %d jobs and %d order entries, want %d of each", retained, ordered, max)
	}
	// The survivors are the newest: those are the ones a client may still be
	// polling.
	for _, id := range ids[len(ids)-max:] {
		if _, ok := m.get(id); !ok {
			t.Errorf("job %q was evicted, want the newest %d retained", id, max)
		}
	}
	for _, id := range ids[:len(ids)-max] {
		if _, ok := m.get(id); ok {
			t.Errorf("job %q survived, want the oldest settled jobs evicted", id)
		}
	}
}

func TestRunningJobsAreNeverEvicted(t *testing.T) {
	const max = 2
	m := newJobManager(max)

	// A scan in flight must not become a 404 the user cannot interpret just
	// because newer jobs arrived.
	inFlight, err := m.start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	for i := range 20 {
		job, err := m.start()
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		m.finish(job.ID, int64(i+1), "done")
	}

	got, ok := m.get(inFlight.ID)
	if !ok {
		t.Fatal("the running job was evicted")
	}
	if got.State != jobRunning {
		t.Errorf("state = %q, want %q", got.State, jobRunning)
	}
}

func TestProgressLinesAreBounded(t *testing.T) {
	m := newJobManager(0)

	job, err := m.start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	for i := range maxProgressLines * 2 {
		m.progress(job.ID, "collect", fmt.Sprintf("resource %d", i))
	}

	got, ok := m.get(job.ID)
	if !ok {
		t.Fatal("job vanished")
	}
	if len(got.Progress) != maxProgressLines {
		t.Errorf("progress = %d lines, want the cap of %d", len(got.Progress), maxProgressLines)
	}
	// The live stage and detail keep advancing even once the log is full.
	if got.Detail != fmt.Sprintf("resource %d", maxProgressLines*2-1) {
		t.Errorf("detail = %q, want the most recent milestone", got.Detail)
	}
}

func TestJobSnapshotDoesNotAliasLiveProgress(t *testing.T) {
	m := newJobManager(0)

	job, err := m.start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	m.progress(job.ID, "collect", "iam")

	snapshot, _ := m.get(job.ID)
	m.progress(job.ID, "collect", "exposure")

	// A handler must not be marshalling a slice the scanning goroutine is
	// still appending to.
	if len(snapshot.Progress) != 1 {
		t.Errorf("snapshot progress = %v, want the single line captured at read time", snapshot.Progress)
	}
}

// A scan outlives the view that started it, and the console has to be able to
// find it again after a navigation, a reload, or being reopened in another
// window. Without an enumerable job list, a client with no remembered id can
// only show the user an idle form over a scan that is still running — which is
// indistinguishable from the scan having been killed.
func TestListJobsLetsAClientReattach(t *testing.T) {
	release := make(chan struct{})
	srv, _ := newServer(t, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		<-release
		return fakeOutcome(), nil
	})

	jobID := startScan(t, srv, `{"profile":"aws-qa"}`)

	rec := request(t, srv, http.MethodGet, "/api/jobs", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/jobs: status = %d", rec.Code)
	}
	listed := decodeBody[struct {
		Jobs []Job `json:"jobs"`
	}](t, rec)

	if len(listed.Jobs) != 1 {
		t.Fatalf("listed %d jobs, want the one in flight: %+v", len(listed.Jobs), listed.Jobs)
	}
	running := listed.Jobs[0]
	if running.ID != jobID || running.State != jobRunning {
		t.Errorf("listed job = %+v, want %s running", running, jobID)
	}
	// The list is for finding a job, not for reading it: progress belongs to
	// the per-job endpoint the client follows up with.
	if running.Progress != nil {
		t.Errorf("list carries progress lines: %v", running.Progress)
	}

	close(release)
	if job := pollJob(t, srv, jobID); job.State != jobDone {
		t.Fatalf("job did not finish: %+v", job)
	}

	rec = request(t, srv, http.MethodGet, "/api/jobs", "")
	settled := decodeBody[struct {
		Jobs []Job `json:"jobs"`
	}](t, rec)
	if len(settled.Jobs) != 1 || settled.Jobs[0].State != jobDone || settled.Jobs[0].ScanID <= 0 {
		t.Errorf("listed jobs after completion = %+v, want one done job naming its scan", settled.Jobs)
	}
}

// Newest first: a client adopting "the running scan" must not find a stale one
// ahead of the scan the user just started.
func TestListJobsIsNewestFirst(t *testing.T) {
	m := newJobManager(0)

	first, err := m.start()
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.start()
	if err != nil {
		t.Fatal(err)
	}

	listed := m.list()
	if len(listed) != 2 {
		t.Fatalf("listed %d jobs, want 2", len(listed))
	}
	if listed[0].ID != second.ID || listed[1].ID != first.ID {
		t.Errorf("order = %s, %s; want the newest job first", listed[0].ID, listed[1].ID)
	}
}

func TestListJobsEmpty(t *testing.T) {
	srv, _ := newServer(t, nil)

	rec := request(t, srv, http.MethodGet, "/api/jobs", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	// An empty list, never null: the client iterates it without a guard.
	if body := strings.TrimSpace(rec.Body.String()); body != `{"jobs":[]}` {
		t.Errorf("body = %s, want an empty array", body)
	}
}
