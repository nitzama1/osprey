package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// StderrTailLimit caps how much scanner stderr osprey retains. A failing
// scanner can be arbitrarily chatty — Prowler prints a Python traceback per
// failing check — and the whole thing would otherwise be held in memory and
// then embedded in a report. Only the tail is kept: the last lines are the
// ones that explain the exit status.
const StderrTailLimit = 64 << 10

// Command is one external scanner invocation. It is a value type so adapters
// can build it, hand it to a Runner, and let tests assert on it.
type Command struct {
	// Path is the absolute path of the pinned binary, never a shell string.
	Path string
	Args []string
	// Dir is the working directory; empty means the parent's.
	Dir string
	// Env entries are appended to the parent environment.
	Env []string
}

// String renders the invocation for error messages. It is not shell-quoted and
// must not be fed back to a shell.
func (c Command) String() string {
	if len(c.Args) == 0 {
		return c.Path
	}
	var b strings.Builder
	b.Grow(len(c.Path) + len(c.Args)*8)
	b.WriteString(c.Path)
	for _, a := range c.Args {
		b.WriteByte(' ')
		b.WriteString(a)
	}
	return b.String()
}

// Output is what one invocation produced. Stdout is the full stream, because
// that is the JSON osprey has to parse; Stderr is only the retained tail.
type Output struct {
	Stdout []byte
	Stderr string
	// ExitCode is the process exit status, or -1 when the process could not be
	// started or was killed before reporting one.
	ExitCode int
	// StderrTruncated reports that stderr exceeded StderrTailLimit and older
	// bytes were dropped.
	StderrTruncated bool
}

// ExitError reports a scanner that ran to completion but exited non-zero. It
// carries everything the caller needs to record a model.ScannerError and mark
// the scan partial, so no caller has to re-derive the exit status.
type ExitError struct {
	Cmd      string
	ExitCode int
	Stderr   string
	err      error
}

func (e *ExitError) Error() string {
	msg := "scanner: " + e.Cmd + " exited " + strconv.Itoa(e.ExitCode)
	if e.Stderr != "" {
		return msg + ": " + lastLine(e.Stderr)
	}
	return msg
}

func (e *ExitError) Unwrap() error { return e.err }

// lastLine returns the final non-empty line of s, which is where command-line
// tools put the reason they gave up.
func lastLine(s string) string {
	s = strings.TrimRight(s, "\r\n \t")
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSpace(s)
}

// Runner executes scanner commands. Adapters hold one instead of calling
// os/exec directly so their argument construction and output plumbing can be
// exercised without a real scanner binary on the machine.
type Runner interface {
	Run(ctx context.Context, cmd Command) (Output, error)
}

// ExecRunner is the production Runner: os/exec with stdout and stderr captured
// separately and stderr bounded.
type ExecRunner struct{}

var _ Runner = ExecRunner{}

func (ExecRunner) Run(ctx context.Context, cmd Command) (Output, error) {
	c := exec.CommandContext(ctx, cmd.Path, cmd.Args...)
	c.Dir = cmd.Dir
	if len(cmd.Env) > 0 {
		c.Env = append(os.Environ(), cmd.Env...)
	}

	var stdout bytes.Buffer
	stderr := newTailBuffer(StderrTailLimit)
	c.Stdout = &stdout
	c.Stderr = stderr

	runErr := c.Run()

	out := Output{
		Stdout:          stdout.Bytes(),
		Stderr:          stderr.String(),
		StderrTruncated: stderr.dropped,
	}
	if runErr == nil {
		return out, nil
	}

	out.ExitCode = -1
	// A cancelled context is the caller's decision, not a scanner failure, so
	// it is reported as itself rather than as a spurious exit status.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return out, fmt.Errorf("scanner: %s: %w", cmd.Path, ctxErr)
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		out.ExitCode = exitErr.ExitCode()
		return out, &ExitError{
			Cmd:      cmd.String(),
			ExitCode: out.ExitCode,
			Stderr:   out.Stderr,
			err:      runErr,
		}
	}
	return out, fmt.Errorf("scanner: start %s: %w", cmd.Path, runErr)
}

// tailBuffer is a fixed-size io.Writer that keeps only the last limit bytes.
// It grows to limit at most once and then reuses that backing array as a ring,
// so an endlessly noisy subprocess costs a bounded amount of memory and no
// further allocation.
type tailBuffer struct {
	buf   []byte
	limit int
	// pos is the next write offset once the ring is full.
	pos int
	// full reports that buf has reached limit and writes now wrap.
	full bool
	// dropped reports that at least one byte was discarded.
	dropped bool
}

func newTailBuffer(limit int) *tailBuffer { return &tailBuffer{limit: limit} }

func (t *tailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if t.limit <= 0 || n == 0 {
		return n, nil
	}

	// One write larger than the window supersedes everything buffered so far.
	if n >= t.limit {
		// Anything already buffered is about to be overwritten wholesale.
		superseded := t.full || len(t.buf) > 0
		if cap(t.buf) < t.limit {
			t.buf = make([]byte, t.limit)
		}
		t.buf = t.buf[:t.limit]
		copy(t.buf, p[n-t.limit:])
		t.full = true
		t.pos = 0
		if n > t.limit || superseded {
			t.dropped = true
		}
		return n, nil
	}

	if !t.full {
		t.buf = append(t.buf, p...)
		if len(t.buf) < t.limit {
			return n, nil
		}
		if overflow := len(t.buf) - t.limit; overflow > 0 {
			copy(t.buf, t.buf[overflow:])
			t.dropped = true
		}
		t.buf = t.buf[:t.limit]
		t.full = true
		t.pos = 0
		return n, nil
	}

	t.dropped = true
	written := copy(t.buf[t.pos:], p)
	if written < n {
		copy(t.buf, p[written:])
		t.pos = n - written
		return n, nil
	}
	t.pos += written
	if t.pos == t.limit {
		t.pos = 0
	}
	return n, nil
}

// String returns the retained tail in write order.
func (t *tailBuffer) String() string {
	if !t.full {
		return string(t.buf)
	}
	out := make([]byte, 0, t.limit)
	out = append(out, t.buf[t.pos:]...)
	out = append(out, t.buf[:t.pos]...)
	return string(out)
}
