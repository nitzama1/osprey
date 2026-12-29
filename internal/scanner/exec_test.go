package scanner

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// shell drives the exec runner with /bin/sh so the tests exercise real process
// plumbing without depending on any third-party scanner binary.
func shell(t *testing.T, script string) Command {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("exec runner tests drive /bin/sh")
	}
	return Command{Path: "/bin/sh", Args: []string{"-c", script}}
}

// fakeRunner records invocations and synthesizes output so adapter argument
// construction and parser wiring can be tested without a scanner binary.
type fakeRunner struct {
	cmds []Command
	fn   func(cmd Command) (Output, error)
}

func (r *fakeRunner) Run(_ context.Context, cmd Command) (Output, error) {
	r.cmds = append(r.cmds, cmd)
	if r.fn == nil {
		return Output{}, nil
	}
	return r.fn(cmd)
}

// flagValue returns the argument following flag, as a scanner CLI would parse it.
func flagValue(args []string, flag string) string {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func TestExecRunnerCapturesStreamsAndExitCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		script      string
		wantStdout  string
		wantStderr  string
		wantCode    int
		wantExitErr bool
	}{
		{
			name:       "separate streams on success",
			script:     `printf '{"ok":true}'; printf 'warming up\n' 1>&2`,
			wantStdout: `{"ok":true}`,
			wantStderr: "warming up\n",
		},
		{
			name:        "non-zero exit carries code and stderr",
			script:      `printf 'partial output'; printf 'botocore.exceptions.NoCredentialsError\n' 1>&2; exit 7`,
			wantStdout:  "partial output",
			wantStderr:  "botocore.exceptions.NoCredentialsError\n",
			wantCode:    7,
			wantExitErr: true,
		},
		{
			name:        "exit 1 with empty streams",
			script:      `exit 1`,
			wantCode:    1,
			wantExitErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, err := ExecRunner{}.Run(context.Background(), shell(t, tc.script))
			if string(out.Stdout) != tc.wantStdout {
				t.Errorf("stdout = %q, want %q", out.Stdout, tc.wantStdout)
			}
			if out.Stderr != tc.wantStderr {
				t.Errorf("stderr = %q, want %q", out.Stderr, tc.wantStderr)
			}
			if out.ExitCode != tc.wantCode {
				t.Errorf("exit code = %d, want %d", out.ExitCode, tc.wantCode)
			}
			if out.StderrTruncated {
				t.Error("stderr reported truncated for a tiny stream")
			}

			var exitErr *ExitError
			if !tc.wantExitErr {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if !errors.As(err, &exitErr) {
				t.Fatalf("error = %v (%T), want *ExitError", err, err)
			}
			if exitErr.ExitCode != tc.wantCode {
				t.Errorf("ExitError.ExitCode = %d, want %d", exitErr.ExitCode, tc.wantCode)
			}
			if exitErr.Stderr != tc.wantStderr {
				t.Errorf("ExitError.Stderr = %q, want %q", exitErr.Stderr, tc.wantStderr)
			}
			if !strings.Contains(exitErr.Error(), "/bin/sh") {
				t.Errorf("ExitError.Error() = %q, want it to name the command", exitErr.Error())
			}
		})
	}
}

func TestExecRunnerBoundsStderr(t *testing.T) {
	t.Parallel()

	const lines = 2000
	line := strings.Repeat("a", 63) + "\n"
	cmd := shell(t, `i=0; while [ $i -lt `+strconv.Itoa(lines)+` ]; do printf '%s\n' '`+strings.Repeat("a", 63)+`' 1>&2; i=$((i+1)); done; exit 4`)

	out, err := ExecRunner{}.Run(context.Background(), cmd)
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode != 4 {
		t.Fatalf("error = %v, want *ExitError with code 4", err)
	}
	if len(out.Stderr) != StderrTailLimit {
		t.Fatalf("retained stderr = %d bytes, want exactly the %d byte window", len(out.Stderr), StderrTailLimit)
	}
	if !out.StderrTruncated {
		t.Error("StderrTruncated = false, want true after dropping bytes")
	}
	full := strings.Repeat(line, lines)
	if want := full[len(full)-StderrTailLimit:]; out.Stderr != want {
		t.Error("retained stderr is not the tail of the stream")
	}
}

func TestExecRunnerMissingBinary(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "prowler")
	out, err := ExecRunner{}.Run(context.Background(), Command{Path: missing})
	if err == nil {
		t.Fatal("expected an error for a binary that is not installed")
	}
	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		t.Fatalf("a process that never started reported an exit status: %v", err)
	}
	if out.ExitCode != -1 {
		t.Errorf("exit code = %d, want -1", out.ExitCode)
	}
}

func TestExecRunnerContextCancellation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, err := ExecRunner{}.Run(ctx, shell(t, `sleep 30`))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want context.DeadlineExceeded", err)
	}
	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		t.Error("a cancelled scan was reported as a scanner failure")
	}
}

func TestTailBuffer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		limit       int
		writes      []string
		want        string
		wantDropped bool
	}{
		{name: "under limit", limit: 8, writes: []string{"ab", "cd"}, want: "abcd"},
		{name: "exactly limit", limit: 4, writes: []string{"ab", "cd"}, want: "abcd"},
		{name: "overflow across writes", limit: 4, writes: []string{"abc", "de"}, want: "bcde", wantDropped: true},
		{name: "single oversized write", limit: 4, writes: []string{"abcdefg"}, want: "defg", wantDropped: true},
		{name: "oversized write supersedes buffer", limit: 4, writes: []string{"xy", "abcd"}, want: "abcd", wantDropped: true},
		{name: "ring wraps repeatedly", limit: 5, writes: []string{"abc", "de", "fg", "hi"}, want: "efghi", wantDropped: true},
		{name: "zero limit discards", limit: 0, writes: []string{"abc"}, want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tb := newTailBuffer(tc.limit)
			for _, w := range tc.writes {
				n, err := tb.Write([]byte(w))
				if err != nil || n != len(w) {
					t.Fatalf("Write(%q) = %d, %v", w, n, err)
				}
			}
			if got := tb.String(); got != tc.want {
				t.Errorf("tail = %q, want %q", got, tc.want)
			}
			if tb.dropped != tc.wantDropped {
				t.Errorf("dropped = %v, want %v", tb.dropped, tc.wantDropped)
			}
		})
	}
}
