package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/buildinfo"
	"github.com/nitzama1/osprey/internal/entitle"
	"github.com/nitzama1/osprey/internal/store"
)

// runCLI executes the real command tree against a fresh database and returns
// stdout and stderr separately, because which stream a notice lands on is part
// of the contract: `osprey scan aws --json` has to stay machine-readable.
func runCLI(t *testing.T, dbPath string, args ...string) (stdout, stderr string, err error) {
	t.Helper()

	// A token in the developer's own environment must not decide the outcome
	// of a trial test.
	t.Setenv("OSPREY_LICENSE", "")

	var out, errOut bytes.Buffer
	cmd := newRootCommand()
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(append([]string{"--db", dbPath}, args...))
	err = cmd.Execute()
	return out.String(), errOut.String(), err
}

// seedTrialStart writes the trial clock as if the install had first run
// daysAgo days ago. This is the only state the trial has, so it is the only
// thing a test needs to fake.
func seedTrialStart(t *testing.T, dbPath string, daysAgo int) {
	t.Helper()

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	start := time.Now().UTC().AddDate(0, 0, -daysAgo).Format(time.RFC3339)
	if err := st.PutMeta(context.Background(), entitle.MetaKeyTrialStarted, []byte(start)); err != nil {
		t.Fatalf("seed trial clock: %v", err)
	}
}

func trialStarted(t *testing.T, dbPath string) bool {
	t.Helper()

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	_, ok, err := st.GetMeta(context.Background(), entitle.MetaKeyTrialStarted)
	if err != nil {
		t.Fatalf("read trial clock: %v", err)
	}
	return ok
}

func tempDB(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "osprey.db")
}

// withPaywall switches the dormant trial back on for one test, so the paywall
// that FreeForNow turns off keeps its tests while it waits to be turned on
// again. None of these tests run in parallel: runCLI calls t.Setenv.
func withPaywall(t *testing.T) {
	t.Helper()
	freeForNow = false
	t.Cleanup(func() { freeForNow = entitle.FreeForNow })
}

// An install that ran an earlier, paid build can carry a trial row that ran out.
// While osprey is free that row must not stop anything: every gated command gets
// past the gate to its own failure, and none of them talks about a trial.
func TestFreeBuildIgnoresATrialThatRanOut(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string // the command's own failure, proving the gate let it through
	}{
		{name: "scan", args: []string{"scan", "aws", "--profile", "osprey-test-absent-profile"}, want: "osprey-test-absent-profile"},
		{name: "import", args: []string{"import"}, want: "nothing to import"},
		{name: "ai review", args: []string{"ai", "review"}, want: "account"},
		{name: "tools install", args: []string{"tools", "install", "osprey-test-absent-engine"}, want: "osprey-test-absent-engine"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := tempDB(t)
			seedTrialStart(t, db, 40)

			_, stderr, err := runCLI(t, db, tc.args...)
			if errors.Is(err, entitle.ErrNotEntitled) {
				t.Fatalf("a free build refused %v: %v", tc.args, err)
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want the command's own %q failure", err, tc.want)
			}
			if strings.Contains(stderr, "Trial") {
				t.Errorf("stderr = %q, want no trial wording from a free build", stderr)
			}
		})
	}
}

// A free build must not start a countdown: if it wrote the row, restoring the
// price later would find every existing install's trial already spent.
func TestFreeBuildNeverStartsTheTrialClock(t *testing.T) {
	db := tempDB(t)

	if _, stderr, _ := runCLI(t, db, "import"); strings.Contains(stderr, "Trial") {
		t.Errorf("stderr = %q, want no trial notice", stderr)
	}
	if trialStarted(t, db) {
		t.Error("a gated command in a free build recorded a trial start")
	}

	stdout, _, err := runCLI(t, db, "license")
	if err != nil {
		t.Fatalf("license: %v", err)
	}
	if !strings.Contains(stdout, "state     free") || strings.Contains(stdout, "trial") {
		t.Errorf("stdout = %q, want state free and no trial row", stdout)
	}
}

// Every gated command must refuse once the trial is spent, and must say which
// capability was blocked so the message is actionable.
func TestGatedCommandsRefuseAnExhaustedTrial(t *testing.T) {
	withPaywall(t)
	cases := []struct {
		name string
		args []string
		// capability is the phrase entitle.Require names in the error.
		capability string
	}{
		{
			name: "scan",
			// The profile does not exist: if the gate let this through, the
			// AWS SDK would fail with a credential error instead, which is
			// how this test proves no AWS call was attempted.
			args:       []string{"scan", "aws", "--profile", "osprey-test-absent-profile"},
			capability: "scanning an account",
		},
		{
			name:       "import",
			args:       []string{"import", "--prowler", "/nonexistent/prowler.json"},
			capability: "correlating scanner output",
		},
		{
			name:       "worker",
			args:       []string{"worker", "--once"},
			capability: "the scheduled worker",
		},
		{
			name:       "ai review",
			args:       []string{"ai", "review"},
			capability: "AI review",
		},
		{
			name: "tools install",
			// A name no pin carries: past the gate this would report an
			// unknown engine, so ErrNotEntitled is proof the gate ran before
			// anything was fetched. The console refuses the same download.
			args:       []string{"tools", "install", "osprey-test-absent-engine"},
			capability: "installing a scanner engine",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := tempDB(t)
			seedTrialStart(t, db, 40)

			_, _, err := runCLI(t, db, tc.args...)
			if !errors.Is(err, entitle.ErrNotEntitled) {
				t.Fatalf("error = %v, want entitle.ErrNotEntitled", err)
			}
			if !strings.Contains(err.Error(), tc.capability) {
				t.Errorf("error %q does not name the blocked capability %q", err, tc.capability)
			}
		})
	}
}

// The same commands must reach their own argument handling while the trial is
// live. They still fail here — there is no Prowler file and no AI account — but
// the failure must be theirs, not the gate's.
func TestGatedCommandsRunWhileTheTrialIsLive(t *testing.T) {
	withPaywall(t)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "import",
			args: []string{"import"},
			want: "nothing to import",
		},
		{
			name: "ai review",
			args: []string{"ai", "review"},
			want: "account",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := tempDB(t)
			seedTrialStart(t, db, 3)

			_, _, err := runCLI(t, db, tc.args...)
			if errors.Is(err, entitle.ErrNotEntitled) {
				t.Fatalf("gate blocked a live trial: %v", err)
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want the command's own %q failure", err, tc.want)
			}
		})
	}
}

// The trial notice is a courtesy, not data. It goes to stderr so that piping
// stdout into jq keeps working on the run that happens to start the trial.
func TestTrialStartNoticeGoesToStderrOnly(t *testing.T) {
	withPaywall(t)
	db := tempDB(t)

	stdout, stderr, err := runCLI(t, db, "import")
	if errors.Is(err, entitle.ErrNotEntitled) {
		t.Fatalf("a fresh install was refused: %v", err)
	}
	if !strings.Contains(stderr, "Trial started: 30 days") {
		t.Errorf("stderr = %q, want the trial-start notice", stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want it untouched by the notice", stdout)
	}
	if !trialStarted(t, db) {
		t.Error("a gated command ran without recording the trial start")
	}
}

// Starting is a one-time event: the clock is authoritative once written, so the
// second run must not announce a second trial.
func TestTrialStartNoticeAppearsOnce(t *testing.T) {
	withPaywall(t)
	db := tempDB(t)

	if _, stderr, _ := runCLI(t, db, "import"); !strings.Contains(stderr, "Trial started") {
		t.Fatalf("first run stderr = %q, want the notice", stderr)
	}
	if _, stderr, _ := runCLI(t, db, "import"); strings.Contains(stderr, "Trial started") {
		t.Errorf("second run announced the trial again: %q", stderr)
	}
}

// The last week warns, so a purchase can be approved before work stops.
func TestTrialWarnsInItsLastWeek(t *testing.T) {
	withPaywall(t)
	db := tempDB(t)
	seedTrialStart(t, db, 25)

	stdout, stderr, _ := runCLI(t, db, "import")
	if !strings.Contains(stderr, "Trial ends in 5 days") {
		t.Errorf("stderr = %q, want a 5-day warning", stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want it untouched by the warning", stdout)
	}
}

// Mid-trial there is nothing new to say, and a notice on every run would become
// scenery that nobody reads by the time it matters.
func TestTrialIsQuietInTheMiddle(t *testing.T) {
	withPaywall(t)
	db := tempDB(t)
	seedTrialStart(t, db, 3)

	_, stderr, _ := runCLI(t, db, "import")
	if strings.Contains(stderr, "Trial") {
		t.Errorf("stderr = %q, want no trial notice with 27 days left", stderr)
	}
}

// Asking what you are entitled to must not spend it: `license show` reports the
// trial without starting the clock.
func TestLicenseShowReportsTheTrialWithoutStartingIt(t *testing.T) {
	withPaywall(t)
	db := tempDB(t)

	stdout, _, err := runCLI(t, db, "license", "show")
	if err != nil {
		t.Fatalf("license show with no token: %v", err)
	}
	if !strings.Contains(stdout, "state     trial") {
		t.Errorf("stdout = %q, want the trial state", stdout)
	}
	if !strings.Contains(stdout, "30 days left") {
		t.Errorf("stdout = %q, want the full window reported", stdout)
	}
	if trialStarted(t, db) {
		t.Error("license show started the trial as a side effect")
	}
}

// `osprey license` alone is the question everyone actually asks, so it answers
// instead of printing usage.
func TestBareLicenseCommandPrintsTheStatus(t *testing.T) {
	db := tempDB(t)

	stdout, _, err := runCLI(t, db, "license")
	if err != nil {
		t.Fatalf("bare license command: %v", err)
	}
	if !strings.Contains(stdout, "state") || strings.Contains(stdout, "Usage:") {
		t.Errorf("stdout = %q, want a status rather than a usage dump", stdout)
	}
}

// An expired trial still gets a straight answer, including the date it ended.
func TestLicenseShowReportsAnExpiredTrial(t *testing.T) {
	withPaywall(t)
	db := tempDB(t)
	seedTrialStart(t, db, 40)

	stdout, _, err := runCLI(t, db, "license", "show")
	if err != nil {
		t.Fatalf("license show on an expired trial: %v", err)
	}
	if !strings.Contains(stdout, "state     expired") {
		t.Errorf("stdout = %q, want the expired state", stdout)
	}
	ended := time.Now().UTC().AddDate(0, 0, -10).Format("2006-01-02")
	if !strings.Contains(stdout, ended) {
		t.Errorf("stdout = %q, want the end date %s", stdout, ended)
	}
}

// A token that cannot be used must be reported as such, next to the trial that
// is carrying the install in the meantime. An unsigned development build cannot
// verify anything, which is exactly this case.
func TestLicenseShowExplainsAnUnusableToken(t *testing.T) {
	db := tempDB(t)

	stdout, _, err := runCLI(t, db, "license", "show", "--token", "not-a-real-token")
	if err != nil {
		t.Fatalf("license show with a bad token: %v", err)
	}
	if !strings.Contains(stdout, "problem") {
		t.Errorf("stdout = %q, want the reason the token is unusable", stdout)
	}
	if !strings.Contains(stdout, "source    flag") {
		t.Errorf("stdout = %q, want the token source reported", stdout)
	}
}

// Reading history is never gated: an expired trial must still be able to look
// at the scans it already paid for with its own time.
func TestUngatedCommandsSurviveAnExpiredTrial(t *testing.T) {
	withPaywall(t)
	for _, args := range [][]string{
		{"report"},
		{"rules"},
		{"config", "show"},
		{"license", "show"},
		{"version"},
		// Reading what is on this machine spends nothing; only the download
		// two lines away in tools.go is gated.
		{"tools", "list"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			db := tempDB(t)
			seedTrialStart(t, db, 40)

			if _, _, err := runCLI(t, db, args...); errors.Is(err, entitle.ErrNotEntitled) {
				t.Errorf("%v was gated: %v", args, err)
			}
		})
	}
}

// `osprey version` is what support asks a customer to paste, so it has to tell
// a release whose signing key was mangled by the pipeline from a development
// build with no key at all. While it only tested for the empty string, a
// mangled key printed nothing here and rejected every valid token elsewhere as
// "unsigned development build" — the one command that could have named the real
// fault instead claimed a healthy build.
func TestVersionNamesAnUnusableSigningKey(t *testing.T) {
	previous := buildinfo.LicensePublicKey
	t.Cleanup(func() { buildinfo.LicensePublicKey = previous })

	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate a signing key: %v", err)
	}

	for _, tt := range []struct {
		name string
		key  string
		want string
	}{
		{"no key compiled in", "", "no license public key is compiled in"},
		{"not base64", "not-base64!!", "decode embedded license public key"},
		{"wrong length", base64.StdEncoding.EncodeToString([]byte("short")), "want 32"},
		{"a usable key", base64.StdEncoding.EncodeToString(pub), ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			buildinfo.LicensePublicKey = tt.key

			stdout, _, err := runCLI(t, tempDB(t), "version")
			if err != nil {
				t.Fatalf("version: %v", err)
			}
			switch {
			case tt.want == "" && strings.Contains(stdout, "license"):
				t.Errorf("stdout = %q, want no licence complaint for a usable key", stdout)
			case tt.want != "" && !strings.Contains(stdout, tt.want):
				t.Errorf("stdout = %q, want it to name %q", stdout, tt.want)
			}
		})
	}
}

// The environment wins over the stored setting, because an environment set by a
// deployment must not be silently overridden by a laptop's database.
func TestInstalledTokenPrefersTheEnvironment(t *testing.T) {
	db := tempDB(t)
	st, err := store.Open(db)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	t.Setenv("OSPREY_LICENSE", "from-env")
	token, source := installedToken(context.Background(), st)
	if token != "from-env" || source != "environment" {
		t.Errorf("token/source = %q/%q, want from-env/environment", token, source)
	}

	t.Setenv("OSPREY_LICENSE", "")
	if token, source = installedToken(context.Background(), st); token != "" || source != "" {
		t.Errorf("token/source = %q/%q, want empty with nothing installed", token, source)
	}
}
