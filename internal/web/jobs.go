package web

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
)

// Job states. A job is created running and leaves that state exactly once.
const (
	jobRunning = "running"
	jobDone    = "done"
	jobError   = "error"
)

const (
	// defaultMaxJobs bounds retained job records. The GUI polls the job it
	// started and forgets it; without a cap a server left running for weeks
	// would accumulate one record per scan forever.
	defaultMaxJobs = 32
	// maxProgressLines bounds one job's log. Collection emits a bounded number
	// of milestones today, but a future collector that reported per-resource
	// progress must not be able to grow a job record without limit.
	maxProgressLines = 500
)

// Job is one background scan as the API reports it. Values are copied out of
// the manager before serialization, so a handler never marshals a struct the
// scanning goroutine is still writing to.
type Job struct {
	ID       string   `json:"id"`
	State    string   `json:"state"`
	Stage    string   `json:"stage"`
	Detail   string   `json:"detail"`
	Progress []string `json:"progress"`
	ScanID   int64    `json:"scan_id"`
	Error    string   `json:"error"`
}

// jobManager holds live and recently-finished jobs. Every field is guarded by
// mu; nothing here is safe to touch without it.
type jobManager struct {
	mu    sync.Mutex
	jobs  map[string]*Job
	order []string // creation order, oldest first, for pruning
	max   int
}

func newJobManager(max int) *jobManager {
	if max <= 0 {
		max = defaultMaxJobs
	}
	return &jobManager{jobs: make(map[string]*Job), max: max}
}

// start registers a new running job.
func (m *jobManager) start() (Job, error) {
	id, err := newJobID()
	if err != nil {
		return Job{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	job := &Job{
		ID:       id,
		State:    jobRunning,
		Stage:    "identity",
		Detail:   "starting",
		Progress: []string{},
	}
	m.jobs[id] = job
	m.order = append(m.order, id)
	m.pruneLocked()
	return *job, nil
}

// get returns a snapshot of one job. The progress slice is cloned: handing the
// live slice to a handler would let the encoder read it while the scanning
// goroutine appends.
func (m *jobManager) get(id string) (Job, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	job, ok := m.jobs[id]
	if !ok {
		return Job{}, false
	}
	snapshot := *job
	snapshot.Progress = append(make([]string, 0, len(job.Progress)), job.Progress...)
	return snapshot, true
}

// list returns every retained job, newest first. Progress lines are dropped:
// the list exists so a client that lost track of a scan can find it again, and
// a caller that wants the feed follows up on the one job it cares about.
//
// This is what makes a scan survive the console being navigated away from,
// reloaded, or reopened in another window. The scan itself never depended on a
// client — it runs on a context deliberately detached from the request — but
// without a way to enumerate jobs, a client with no remembered id could not
// prove that and would show the user nothing.
func (m *jobManager) list() []Job {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]Job, 0, len(m.order))
	for i := len(m.order) - 1; i >= 0; i-- {
		job, ok := m.jobs[m.order[i]]
		if !ok {
			continue
		}
		snapshot := *job
		snapshot.Progress = nil
		out = append(out, snapshot)
	}
	return out
}

// progress records one collection milestone. It is called from the scanning
// goroutine, which is why every mutation is behind the mutex.
func (m *jobManager) progress(id, stage, detail string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	job, ok := m.jobs[id]
	if !ok {
		return
	}
	job.Stage = stage
	job.Detail = detail
	if len(job.Progress) < maxProgressLines {
		job.Progress = append(job.Progress, stage+": "+detail)
	}
}

// finish marks a job successful and links the scan it recorded.
func (m *jobManager) finish(id string, scanID int64, detail string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	job, ok := m.jobs[id]
	if !ok {
		return
	}
	job.State = jobDone
	job.Stage = "done"
	job.Detail = detail
	job.ScanID = scanID
	if len(job.Progress) < maxProgressLines {
		job.Progress = append(job.Progress, "done: "+detail)
	}
}

// fail marks a job failed. The error text is the whole explanation the user
// gets, so it is preserved verbatim rather than summarized.
func (m *jobManager) fail(id string, cause error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	job, ok := m.jobs[id]
	if !ok {
		return
	}
	job.State = jobError
	job.Error = cause.Error()
	job.Detail = cause.Error()
	if len(job.Progress) < maxProgressLines {
		job.Progress = append(job.Progress, "error: "+cause.Error())
	}
}

// pruneLocked drops the oldest settled jobs until the retained count fits the
// cap. Running jobs are never evicted: the GUI is polling them, and dropping
// one would turn a scan in flight into a 404 the user cannot interpret. A
// pathological caller could therefore hold more than max records, but only by
// keeping that many scans genuinely in flight.
func (m *jobManager) pruneLocked() {
	if len(m.jobs) <= m.max {
		return
	}
	kept := m.order[:0]
	over := len(m.jobs) - m.max
	for _, id := range m.order {
		job, ok := m.jobs[id]
		if !ok {
			continue
		}
		if over > 0 && job.State != jobRunning {
			delete(m.jobs, id)
			over--
			continue
		}
		kept = append(kept, id)
	}
	m.order = kept
}

// newJobID returns an unguessable identifier. Guessability matters even on
// loopback: a job ID is the handle to a scan's progress and result, and the
// browser is a shared execution environment.
func newJobID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("web: generate job id: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}
