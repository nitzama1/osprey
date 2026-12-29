package web

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/buildinfo"
	"github.com/nitzama1/osprey/internal/entitle"
	"github.com/nitzama1/osprey/internal/license"
	"github.com/nitzama1/osprey/internal/settings"
	"github.com/nitzama1/osprey/internal/store"
)

// withPaywall switches the dormant trial back on for one test, so the paywall
// that FreeForNow turns off keeps its tests while it waits to be turned on
// again. Nothing in this package runs in parallel, so the swap cannot leak into
// another test.
func withPaywall(t *testing.T) {
	t.Helper()
	freeForNow = false
	t.Cleanup(func() { freeForNow = entitle.FreeForNow })
}

// While osprey is free the console must neither refuse nor start a countdown.
// The exhausted row stands for an install that ran an earlier, paid build: its
// stale clock must not stop a scan, and a fresh install must not get a row that
// would make restoring the price find every existing trial already spent.
func TestFreeConsoleNeitherRefusesNorStartsTheTrial(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	srv, st := newServer(t, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		<-release
		return fakeOutcome(), nil
	})

	if rec := request(t, srv, http.MethodPost, "/api/scans", ""); rec.Code != http.StatusAccepted {
		t.Fatalf("scan on a fresh install: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok, err := st.GetMeta(context.Background(), entitle.MetaKeyTrialStarted); err != nil || ok {
		t.Errorf("a free scan started the trial clock (found = %v, err = %v)", ok, err)
	}

	exhaustTrial(t, st)
	if rec := request(t, srv, http.MethodPost, "/api/scans", ""); rec.Code != http.StatusAccepted {
		t.Fatalf("scan over a trial that ran out: %d %s", rec.Code, rec.Body.String())
	}

	got := decodeBody[entitle.Status](t, request(t, srv, http.MethodGet, "/api/license", ""))
	if got.State != entitle.StateFree {
		t.Errorf("state = %q, want free", got.State)
	}
	if len(got.Features) != len(license.AllFeatures()) {
		t.Errorf("features = %v, want every feature", got.Features)
	}
	if !got.TrialStarted.IsZero() || !got.TrialEnds.IsZero() || got.DaysLeft != 0 {
		t.Errorf("a free status carries trial wording: %+v", got)
	}
}

// exhaustTrial back-dates the first-use row so the trial is over. The clock is
// one row in the local database precisely because there is no activation
// server, which is what makes this the honest way to simulate an expiry.
func exhaustTrial(t *testing.T, st *store.Store) {
	t.Helper()

	started := time.Now().UTC().Add(-time.Duration(entitle.TrialDays+1) * 24 * time.Hour)
	if err := st.PutMeta(context.Background(), entitle.MetaKeyTrialStarted,
		[]byte(started.Format(time.RFC3339))); err != nil {
		t.Fatalf("seed the trial clock: %v", err)
	}
}

// licensedServer builds a server that holds a real, signed, unexpired licence:
// a key pair is generated here, the public half is injected the way a release
// build injects it, and the token is stored through the settings endpoint the
// console uses. The trial is exhausted as well, so a request that succeeds
// proves the licence carried it and not leftover trial time.
func licensedServer(t *testing.T, scan ScanFunc) (*Server, *store.Store, string) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate a signing key: %v", err)
	}
	now := time.Now().UTC()
	token, err := license.Issue(priv, license.License{
		Licensee:  "Test Co",
		Tier:      "pro",
		Seats:     3,
		IssuedAt:  now.Add(-24 * time.Hour),
		ExpiresAt: now.Add(365 * 24 * time.Hour),
		Features:  license.AllFeatures(),
	})
	if err != nil {
		t.Fatalf("issue a licence: %v", err)
	}

	previous := buildinfo.LicensePublicKey
	buildinfo.LicensePublicKey = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { buildinfo.LicensePublicKey = previous })

	srv, st := newServer(t, scan)
	exhaustTrial(t, st)

	body, err := json.Marshal(map[string]any{"license": map[string]any{"token": token}})
	if err != nil {
		t.Fatal(err)
	}
	if rec := request(t, srv, http.MethodPut, "/api/settings", string(body)); rec.Code != http.StatusOK {
		t.Fatalf("store the licence: %d %s", rec.Code, rec.Body.String())
	}
	return srv, st, token
}

// A settings row the console cannot parse must not decide the entitlement. The
// CLI has always treated an unreadable row as "no stored token" and carried on
// (cmd/osprey/entitlement.go installedToken); the console used to propagate the
// JSON error, so a half-written row 500'd /api/license and every gated
// mutation on an install whose licence sits in $OSPREY_LICENSE and is valid --
// locking a paying customer out of the console while their CLI kept scanning.
func TestACorruptSettingsRowDoesNotHideAnEnvironmentLicence(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate a signing key: %v", err)
	}
	now := time.Now().UTC()
	token, err := license.Issue(priv, license.License{
		Licensee:  "Test Co",
		Tier:      "pro",
		Seats:     1,
		IssuedAt:  now.Add(-24 * time.Hour),
		ExpiresAt: now.Add(365 * 24 * time.Hour),
		Features:  license.AllFeatures(),
	})
	if err != nil {
		t.Fatalf("issue a licence: %v", err)
	}
	previous := buildinfo.LicensePublicKey
	buildinfo.LicensePublicKey = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { buildinfo.LicensePublicKey = previous })
	t.Setenv("OSPREY_LICENSE", token)

	srv, st := newServer(t, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		return awsscan.Outcome{}, nil
	})
	exhaustTrial(t, st)
	// Half a JSON object: what a truncated write or a hand edit leaves behind.
	if err := st.PutMeta(context.Background(), settings.Key, []byte(`{"scan":{`)); err != nil {
		t.Fatalf("corrupt the settings row: %v", err)
	}

	got := decodeBody[entitle.Status](t, request(t, srv, http.MethodGet, "/api/license", ""))
	if got.State != entitle.StateLicensed {
		t.Errorf("state = %q, want licensed from the environment token", got.State)
	}
	if got.Source != "environment" {
		t.Errorf("source = %q, want environment", got.Source)
	}
	if rec := request(t, srv, http.MethodPost, "/api/scans",
		`{"profile":"default","region":"us-east-1"}`); rec.Code != http.StatusAccepted {
		t.Errorf("POST /api/scans = %d, want 202: %s", rec.Code, rec.Body.String())
	}
}

// An unreadable settings row has to be something the user can get out of. Both
// halves of the escape used to answer 500: the page could not render its
// current values, and the save that would overwrite the bad row read it first
// and failed identically, so the only cure was a SQLite client.
func TestACorruptSettingsRowCanBeRepairedFromTheConsole(t *testing.T) {
	srv, st := newServer(t, nil)
	if err := st.PutMeta(context.Background(), settings.Key, []byte(`{"scan":{`)); err != nil {
		t.Fatalf("corrupt the settings row: %v", err)
	}

	got := decodeBody[settingsView](t, request(t, srv, http.MethodGet, "/api/settings", ""))
	if got.Problem == "" {
		t.Error("GET /api/settings hid the unreadable row instead of naming it")
	}
	if got.Console.Port != settings.Default().Console.Port {
		t.Errorf("console port = %d, want the built-in default %d",
			got.Console.Port, settings.Default().Console.Port)
	}

	saved := decodeBody[settingsView](t, request(t, srv, http.MethodPut, "/api/settings",
		`{"scan":{"region":"eu-west-1"}}`))
	if saved.Problem != "" {
		t.Errorf("the save still reports a problem: %q", saved.Problem)
	}
	if saved.Scan.Region != "eu-west-1" {
		t.Errorf("region = %q, want the value just saved", saved.Scan.Region)
	}

	after := decodeBody[settingsView](t, request(t, srv, http.MethodGet, "/api/settings", ""))
	if after.Problem != "" || after.Scan.Region != "eu-west-1" {
		t.Errorf("after the repair: problem %q, region %q", after.Problem, after.Scan.Region)
	}
}

// Every mutation that spends the product's value refuses an install with no
// licence and no trial time left, with the status that means "this is about
// paying" rather than a generic refusal.
func TestGatedMutationsRefuseAnExhaustedTrial(t *testing.T) {
	withPaywall(t)
	tests := map[string]struct {
		method, target, body string
		capability           string
	}{
		"scan": {http.MethodPost, "/api/scans", `{"profile":"default","region":"us-east-1"}`,
			"scanning an account"},
		"review": {http.MethodPost, "/api/scans/1/review", "", "AI review"},
		"chat": {http.MethodPost, "/api/ai/chat", `{"messages":[{"role":"user","content":"hi"}]}`,
			"the assistant"},
		"install": {http.MethodPost, "/api/tools/trivy/install", "",
			"installing a scanner engine"},
		"autopilot": {http.MethodPut, "/api/ai/autopilot", `{"enabled":true}`, "autopilot"},
		// A ping is one billed round trip like any other, and the gate runs
		// before the account lookup, so a 404 here would mean the gate is gone.
		"account test": {http.MethodPost, "/api/ai/accounts/acc-1/test", "",
			"testing an AI account"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			srv, st := newServer(t, nil)
			exhaustTrial(t, st)
			// A provider client that must never be reached: the refusal happens
			// before anything costs money.
			fake := useChatClient(t, &fakeChatClient{content: finalTurn})

			rec := request(t, srv, tc.method, tc.target, tc.body)
			if rec.Code != http.StatusPaymentRequired {
				t.Fatalf("status = %d, want 402: %s", rec.Code, rec.Body.String())
			}
			got := decodeBody[errorBody](t, rec)
			if !strings.Contains(got.Error, tc.capability) {
				t.Errorf("error = %q, want it to name %q", got.Error, tc.capability)
			}
			if !strings.Contains(got.Error, "license") {
				t.Errorf("error = %q, want it to say what would fix this", got.Error)
			}
			if fake.calls != 0 {
				t.Errorf("the provider was called %d times behind a 402", fake.calls)
			}
		})
	}
}

// Nothing changes behind a 402: a refused scan leaves no job, and a refused
// autopilot switch leaves the schedule off.
func TestARefusedMutationChangesNothing(t *testing.T) {
	withPaywall(t)
	srv, st := newServer(t, nil)
	exhaustTrial(t, st)

	if rec := request(t, srv, http.MethodPost, "/api/scans", ""); rec.Code != http.StatusPaymentRequired {
		t.Fatalf("POST /api/scans: %d %s", rec.Code, rec.Body.String())
	}
	jobs := decodeBody[struct {
		Jobs []Job `json:"jobs"`
	}](t, request(t, srv, http.MethodGet, "/api/jobs", ""))
	if len(jobs.Jobs) != 0 {
		t.Errorf("a refused scan left %d jobs behind", len(jobs.Jobs))
	}

	if rec := request(t, srv, http.MethodPut, "/api/ai/autopilot",
		`{"enabled":true,"interval":"6h"}`); rec.Code != http.StatusPaymentRequired {
		t.Fatalf("PUT autopilot: %d %s", rec.Code, rec.Body.String())
	}
	stored, err := settings.Load(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	if stored.AI.Autopilot.Enabled {
		t.Error("a refused request enabled autopilot anyway")
	}
	if stored.AI.Autopilot.Interval.Duration() == 6*time.Hour {
		t.Error("a refused request saved the interval it carried")
	}
}

// The same requests run under a licence, with the trial long gone. This is what
// proves the gate consults the licence and not merely the clock.
func TestGatedMutationsRunUnderALicence(t *testing.T) {
	t.Run("scan", func(t *testing.T) {
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		srv, _, _ := licensedServer(t, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
			<-release
			return fakeOutcome(), nil
		})

		rec := request(t, srv, http.MethodPost, "/api/scans",
			`{"profile":"default","region":"us-east-1"}`)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status = %d, want 202: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("chat", func(t *testing.T) {
		srv, st, _ := licensedServer(t, nil)
		scanID := seedScan(t, st)
		useChatClient(t, &fakeChatClient{content: finalTurn})
		seedChatAccount(t, srv, "work", "sk-unused", true)

		code, body := chat(t, srv, `{"messages":[{"role":"user","content":"how bad is it?"}],`+
			`"scan_id":`+strconv.FormatInt(scanID, 10)+`}`)
		if code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", code, body)
		}
	})

	t.Run("review", func(t *testing.T) {
		srv, st, _ := licensedServer(t, nil)
		scanID := seedScan(t, st)

		// With no AI account configured the licensed answer is the
		// configuration complaint, not 402 — and stopping there is deliberate:
		// a started review would call a real provider, which no test here may
		// do. What is under test is that the entitlement gate let the request
		// through.
		rec := request(t, srv, http.MethodPost,
			"/api/scans/"+strconv.FormatInt(scanID, 10)+"/review", "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400 from the account check: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "no AI account selected") {
			t.Errorf("body = %s, want the account complaint", rec.Body.String())
		}
	})

	t.Run("install", func(t *testing.T) {
		srv, _, _ := licensedServer(t, nil)

		// An unpinned engine name, so the licensed path is proved without
		// downloading tens of megabytes in a unit test.
		rec := request(t, srv, http.MethodPost, "/api/tools/checkov/install", "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404 past the gate: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("autopilot", func(t *testing.T) {
		srv, _, _ := licensedServer(t, nil)
		id := seedChatAccount(t, srv, "work", "sk-unused", true)

		rec := request(t, srv, http.MethodPut, "/api/ai/autopilot",
			`{"enabled":true,"account_id":"`+id+`","interval":"6h"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
		}
	})
}

// A licence is reported as a licence, with no trial wording anywhere near it,
// and the token that proves it never comes back out.
func TestLicenseStatusUnderALicence(t *testing.T) {
	srv, _, token := licensedServer(t, nil)

	rec := request(t, srv, http.MethodGet, "/api/license", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), token) {
		t.Fatalf("GET /api/license echoed the token: %s", rec.Body.String())
	}

	got := decodeBody[entitle.Status](t, rec)
	if got.State != entitle.StateLicensed || !got.Licensed {
		t.Fatalf("state = %q, licensed = %v, want a licensed install", got.State, got.Licensed)
	}
	if got.Licensee != "Test Co" || got.Tier != "pro" || got.Seats != 3 {
		t.Errorf("licence details = %+v", got)
	}
	if got.Source != "settings" {
		t.Errorf("source = %q, want settings", got.Source)
	}
	// A paying customer must never be shown trial wording.
	if !got.TrialStarted.IsZero() || !got.TrialEnds.IsZero() {
		t.Errorf("a licensed status carries trial dates: %+v", got)
	}
	if len(got.Features) == 0 {
		t.Errorf("features = %v, want what the token grants", got.Features)
	}
}

// The trial is reported in full on a fresh database, and looking at the licence
// page does not spend it: the console polls this endpoint.
func TestLicenseOnAFreshDatabaseReportsTheTrial(t *testing.T) {
	withPaywall(t)
	srv, st := newServer(t, nil)

	got := decodeBody[entitle.Status](t, request(t, srv, http.MethodGet, "/api/license", ""))
	if got.State != entitle.StateTrial {
		t.Errorf("state = %q, want trial", got.State)
	}
	if got.DaysLeft != entitle.TrialDays {
		t.Errorf("days_left = %d, want %d", got.DaysLeft, entitle.TrialDays)
	}
	if got.Licensed || got.Source != "" || got.Problem != "" {
		t.Errorf("a fresh install reports a licence problem: %+v", got)
	}
	// The page iterates this without a guard.
	if got.Features == nil {
		t.Error("features is null, want an empty array")
	}

	if _, ok, err := st.GetMeta(context.Background(), entitle.MetaKeyTrialStarted); err != nil || ok {
		t.Errorf("GET /api/license started the trial (found = %v, err = %v)", ok, err)
	}
}

// Starting a scan is a first use of the product, so that is where the clock
// starts — and it starts once.
func TestStartingAScanStartsTheTrialOnce(t *testing.T) {
	withPaywall(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	srv, st := newServer(t, func(context.Context, awsscan.Options, awsscan.Progress) (awsscan.Outcome, error) {
		<-release
		return fakeOutcome(), nil
	})

	if rec := request(t, srv, http.MethodPost, "/api/scans", ""); rec.Code != http.StatusAccepted {
		t.Fatalf("first scan: %d %s", rec.Code, rec.Body.String())
	}
	first, ok, err := st.GetMeta(context.Background(), entitle.MetaKeyTrialStarted)
	if err != nil || !ok {
		t.Fatalf("the scan did not start the trial (found = %v, err = %v)", ok, err)
	}

	if rec := request(t, srv, http.MethodPost, "/api/scans", ""); rec.Code != http.StatusAccepted {
		t.Fatalf("second scan: %d %s", rec.Code, rec.Body.String())
	}
	second, _, err := st.GetMeta(context.Background(), entitle.MetaKeyTrialStarted)
	if err != nil {
		t.Fatal(err)
	}
	// Rewriting the row on every scan would hand the user an endless trial.
	if string(first) != string(second) {
		t.Errorf("the trial start moved from %q to %q", first, second)
	}
}

// An expired trial still reads its own history. Locking someone out of the data
// they already collected would be ransom, not licensing.
func TestReadOnlyEndpointsSurviveAnExpiredTrial(t *testing.T) {
	withPaywall(t)
	srv, st := newServer(t, nil)
	scanID := seedScan(t, st)
	exhaustTrial(t, st)
	id := strconv.FormatInt(scanID, 10)

	for _, target := range []string{
		"/api/health",
		"/api/license",
		"/api/settings",
		"/api/rules",
		"/api/tools",
		"/api/scans",
		"/api/scans/" + id + "/report",
		"/api/scans/" + id + "/graph",
		"/api/scans/" + id + "/reviews",
		"/api/ai/accounts",
		"/api/jobs",
	} {
		rec := request(t, srv, http.MethodGet, target, "")
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s: status = %d, want 200 for an expired trial: %s",
				target, rec.Code, rec.Body.String())
		}
	}

	// And it is told plainly where it stands.
	got := decodeBody[entitle.Status](t, request(t, srv, http.MethodGet, "/api/license", ""))
	if got.State != entitle.StateExpired || got.DaysLeft != 0 {
		t.Errorf("state = %q, days_left = %d, want an expired trial", got.State, got.DaysLeft)
	}
	if got.TrialEnds.IsZero() {
		t.Error("an expired status does not say when the trial ended")
	}
}

// Turning autopilot off must work whatever the entitlement says: an expired
// trial that could not cancel its own schedule would be a trap.
func TestAutopilotCanBeDisabledWithoutEntitlement(t *testing.T) {
	withPaywall(t)
	srv, st := newServer(t, nil)
	id := seedChatAccount(t, srv, "work", "sk-unused", true)
	if rec := request(t, srv, http.MethodPut, "/api/ai/autopilot",
		`{"enabled":true,"account_id":"`+id+`","interval":"6h"}`); rec.Code != http.StatusOK {
		t.Fatalf("enable while the trial runs: %d %s", rec.Code, rec.Body.String())
	}
	exhaustTrial(t, st)

	if rec := request(t, srv, http.MethodPut, "/api/ai/autopilot",
		`{"enabled":true}`); rec.Code != http.StatusPaymentRequired {
		t.Fatalf("re-enable: status = %d, want 402: %s", rec.Code, rec.Body.String())
	}
	if rec := request(t, srv, http.MethodPut, "/api/ai/autopilot",
		`{"enabled":false}`); rec.Code != http.StatusOK {
		t.Fatalf("disable: status = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	stored, err := settings.Load(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	if stored.AI.Autopilot.Enabled {
		t.Error("autopilot is still enabled after an allowed disable")
	}
}

// An unrelated setting is not a gated capability: an expired trial must still be
// able to change its configuration, including pasting in the licence that fixes
// the expiry.
func TestSettingsRemainWritableWithAnExpiredTrial(t *testing.T) {
	withPaywall(t)
	srv, st := newServer(t, nil)
	exhaustTrial(t, st)

	if rec := request(t, srv, http.MethodPut, "/api/settings",
		`{"license":{"token":"a-token-pasted-after-expiry"}}`); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	stored, err := settings.Load(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	if stored.License.Token != "a-token-pasted-after-expiry" {
		t.Errorf("the token was not stored: %q", stored.License.Token)
	}
}
