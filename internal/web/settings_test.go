package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/entitle"
	"github.com/nitzama1/osprey/internal/settings"
)

func TestGetSettingsReturnsDefaults(t *testing.T) {
	srv, _ := newServer(t, nil)

	rec := request(t, srv, http.MethodGet, "/api/settings", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	got := decodeBody[settingsView](t, rec)

	if got.Console.Port != settings.DefaultConsolePort {
		t.Errorf("console port = %d, want %d", got.Console.Port, settings.DefaultConsolePort)
	}
	// The page renders this without a guard.
	if got.Scan.TerraformDirs == nil {
		t.Error("terraform_dirs is null, want an empty array")
	}
	// Defaults are published so the page can show what an empty field means.
	if got.Defaults.WorkerInterval == "" || got.Defaults.MaxImages == 0 {
		t.Errorf("defaults not reported: %+v", got.Defaults)
	}
}

func TestPutSettingsPersists(t *testing.T) {
	srv, st := newServer(t, nil)

	rec := request(t, srv, http.MethodPut, "/api/settings",
		`{"scan":{"region":"eu-west-1","with_trivy":true,"max_images":7,"engine_timeout":"45s"}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}

	stored, err := settings.Load(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Scan.Region != "eu-west-1" || !stored.Scan.WithTrivy || stored.Scan.MaxImages != 7 {
		t.Errorf("stored = %+v", stored.Scan)
	}
	if stored.Scan.EngineTimeout.String() != "45s" {
		t.Errorf("engine timeout = %s", stored.Scan.EngineTimeout)
	}
}

// The page is never given the secrets, so it cannot send them back. An omitted
// field has to mean "leave it alone" or saving the scan section would wipe the
// webhook in the worker section.
func TestPutSettingsLeavesOmittedSecretsAlone(t *testing.T) {
	srv, st := newServer(t, nil)

	if rec := request(t, srv, http.MethodPut, "/api/settings",
		`{"worker":{"slack_webhook":"https://hooks.example.test/keep"}}`); rec.Code != http.StatusOK {
		t.Fatalf("seeding the webhook: %d %s", rec.Code, rec.Body.String())
	}

	// A later save that says nothing about the webhook.
	if rec := request(t, srv, http.MethodPut, "/api/settings",
		`{"scan":{"region":"us-east-1"}}`); rec.Code != http.StatusOK {
		t.Fatalf("second save: %d %s", rec.Code, rec.Body.String())
	}

	stored, err := settings.Load(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Worker.SlackWebhook != "https://hooks.example.test/keep" {
		t.Errorf("webhook = %q, want it untouched", stored.Worker.SlackWebhook)
	}

	// An explicit empty string is how the user clears one.
	if rec := request(t, srv, http.MethodPut, "/api/settings",
		`{"worker":{"slack_webhook":""}}`); rec.Code != http.StatusOK {
		t.Fatalf("clearing: %d %s", rec.Code, rec.Body.String())
	}
	stored, _ = settings.Load(context.Background(), st)
	if stored.Worker.SlackWebhook != "" {
		t.Errorf("webhook = %q, want it cleared", stored.Worker.SlackWebhook)
	}
}

// A settings page that renders a webhook URL has published it to every
// screenshot and screen share of that page.
func TestSettingsNeverReturnSecrets(t *testing.T) {
	srv, _ := newServer(t, nil)

	const secret = "https://hooks.example.test/T0/B0/xoxb-do-not-echo"
	if rec := request(t, srv, http.MethodPut, "/api/settings",
		`{"worker":{"slack_webhook":"`+secret+`"},"license":{"token":"tok-do-not-echo"}}`); rec.Code != http.StatusOK {
		t.Fatalf("save: %d %s", rec.Code, rec.Body.String())
	}

	for _, target := range []string{"/api/settings", "/api/license"} {
		body := request(t, srv, http.MethodGet, target, "").Body.String()
		for _, leak := range []string{"xoxb-do-not-echo", "tok-do-not-echo"} {
			if strings.Contains(body, leak) {
				t.Errorf("GET %s leaked a secret: %s", target, body)
			}
		}
	}

	got := decodeBody[settingsView](t, request(t, srv, http.MethodGet, "/api/settings", ""))
	if !got.Worker.SlackWebhookSet || !got.License.TokenSet {
		t.Errorf("stored secrets are not reported as set: %+v", got)
	}
}

func TestPutSettingsRejectsInvalid(t *testing.T) {
	srv, _ := newServer(t, nil)

	tests := map[string]string{
		"region":   `{"scan":{"region":"nowhere"}}`,
		"absolute": `{"scan":{"terraform_dirs":["relative/path"]}}`,
		"https":    `{"worker":{"slack_webhook":"http://hooks.example.test/x"}}`,
		"duration": `{"worker":{"interval":"soon"}}`,
		"port":     `{"console":{"port":70000}}`,
	}
	for want, body := range tests {
		rec := request(t, srv, http.MethodPut, "/api/settings", body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", want, rec.Code)
			continue
		}
		// The message is the whole remedy the user gets in a form.
		if got := decodeBody[errorBody](t, rec); !strings.Contains(got.Error, want) {
			t.Errorf("%s: error = %q, does not name the problem", want, got.Error)
		}
	}
}

// A scan started from the console has to run with the configuration the user
// saved, or the page is decorative for everything the request body does not
// carry.
func TestStartScanUsesStoredSettings(t *testing.T) {
	got := make(chan awsscan.Options, 1)
	srv, _ := newServer(t, func(_ context.Context, opts awsscan.Options, _ awsscan.Progress) (awsscan.Outcome, error) {
		got <- opts
		return fakeOutcome(), nil
	})

	if rec := request(t, srv, http.MethodPut, "/api/settings",
		`{"scan":{"max_images":4,"engine_timeout":"30s","terraform_dirs":["/infra/prod"]},`+
			`"tools":{"trivy_path":"/opt/trivy"}}`); rec.Code != http.StatusOK {
		t.Fatalf("save: %d %s", rec.Code, rec.Body.String())
	}

	startScan(t, srv, `{"profile":"aws-qa"}`)
	opts := <-got

	if opts.Profile != "aws-qa" {
		t.Errorf("profile = %q, want the one in the request", opts.Profile)
	}
	if opts.MaxImages != 4 || opts.EngineTimeout.String() != "30s" {
		t.Errorf("caps = %d images / %s, want the stored ones", opts.MaxImages, opts.EngineTimeout)
	}
	if len(opts.TerraformDirs) != 1 || opts.TerraformDirs[0] != "/infra/prod" {
		t.Errorf("terraform dirs = %v, want the stored one", opts.TerraformDirs)
	}
	if opts.ToolPaths["trivy"] != "/opt/trivy" {
		t.Errorf("tool paths = %v, want the stored trivy path", opts.ToolPaths)
	}
}

// What the request does carry still wins: a directory chosen for one scan must
// not be merged with the standing list.
func TestStartScanRequestOverridesStoredDirs(t *testing.T) {
	got := make(chan awsscan.Options, 1)
	srv, _ := newServer(t, func(_ context.Context, opts awsscan.Options, _ awsscan.Progress) (awsscan.Outcome, error) {
		got <- opts
		return fakeOutcome(), nil
	})

	if rec := request(t, srv, http.MethodPut, "/api/settings",
		`{"scan":{"terraform_dirs":["/infra/prod"]}}`); rec.Code != http.StatusOK {
		t.Fatalf("save: %d", rec.Code)
	}

	startScan(t, srv, `{"terraform_dirs":["/tmp/once"]}`)
	opts := <-got

	if len(opts.TerraformDirs) != 1 || opts.TerraformDirs[0] != "/tmp/once" {
		t.Errorf("terraform dirs = %v, want only the requested one", opts.TerraformDirs)
	}
}

func TestToolsReportState(t *testing.T) {
	srv, _ := newServer(t, nil)

	rec := request(t, srv, http.MethodGet, "/api/tools", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	got := decodeBody[struct {
		Tools []toolView `json:"tools"`
	}](t, rec)

	if len(got.Tools) < 2 {
		t.Fatalf("listed %d tools, want the pinned engines", len(got.Tools))
	}
	for _, tool := range got.Tools {
		if tool.Name == "" || tool.Version == "" || tool.State == "" {
			t.Errorf("incomplete tool row: %+v", tool)
		}
		// Prowler is PyPI-distributed: osprey cannot fetch it, and offering a
		// button that cannot work would be a lie.
		if tool.Name == "prowler" && tool.Installable {
			t.Error("prowler is reported as installable by osprey")
		}
		if tool.Name == "trivy" && !tool.Installable {
			t.Error("trivy is reported as not installable")
		}
	}
}

func TestInstallUnknownTool(t *testing.T) {
	srv, _ := newServer(t, nil)

	rec := request(t, srv, http.MethodPost, "/api/tools/checkov/install", "")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 for a tool that is not pinned", rec.Code)
	}
}

// An unsigned development build cannot verify a licence, and must say so rather
// than reporting the token as invalid — which would blame the user's token. The
// install still gets its trial: the evaluation time is owed either way.
func TestLicenseStatusOnADevelopmentBuild(t *testing.T) {
	withPaywall(t)
	srv, _ := newServer(t, nil)

	if rec := request(t, srv, http.MethodPut, "/api/settings",
		`{"license":{"token":"whatever"}}`); rec.Code != http.StatusOK {
		t.Fatalf("save: %d", rec.Code)
	}

	got := decodeBody[entitle.Status](t, request(t, srv, http.MethodGet, "/api/license", ""))
	if got.Licensed {
		t.Error("a development build reported a valid license")
	}
	if !strings.Contains(got.Problem, "development build") {
		t.Errorf("problem = %q, want it to name the build, not the token", got.Problem)
	}
	if got.Source != "settings" {
		t.Errorf("source = %q, want settings", got.Source)
	}
	// An unusable token must not cost the user their evaluation.
	if got.State != entitle.StateTrial || got.DaysLeft != entitle.TrialDays {
		t.Errorf("state = %q, days_left = %d, want a full trial alongside the problem",
			got.State, got.DaysLeft)
	}
}

// An AI account's key is the one secret in this configuration that is worth
// money to steal. It goes in and never comes back.
func TestAIAccountKeyIsNeverReturned(t *testing.T) {
	srv, _ := newServer(t, nil)

	const key = "sk-do-not-echo-this-key"
	rec := request(t, srv, http.MethodPost, "/api/ai/accounts",
		`{"name":"work","provider":"openai","model":"gpt-test","tier":"frontier","enabled":true,"api_key":"`+key+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), key) {
		t.Fatalf("the create response echoed the key: %s", rec.Body.String())
	}

	listed := request(t, srv, http.MethodGet, "/api/ai/accounts", "")
	if strings.Contains(listed.Body.String(), key) {
		t.Errorf("the account list echoed the key: %s", listed.Body.String())
	}

	got := decodeBody[struct {
		Accounts []accountView `json:"accounts"`
	}](t, listed)
	if len(got.Accounts) != 1 {
		t.Fatalf("listed %d accounts, want 1", len(got.Accounts))
	}
	if !got.Accounts[0].APIKeySet {
		t.Error("a stored key is not reported as set")
	}
	if got.Accounts[0].ID == "" {
		t.Error("the server did not assign an id")
	}
}

// The page is never given the key, so an update that says nothing about it must
// keep the stored one — otherwise renaming an account would silently break it.
func TestUpdatingAnAIAccountKeepsItsKey(t *testing.T) {
	srv, st := newServer(t, nil)

	rec := request(t, srv, http.MethodPost, "/api/ai/accounts",
		`{"name":"work","provider":"openai","model":"gpt-test","tier":"frontier","enabled":true,"api_key":"sk-keep-me"}`)
	created := decodeBody[struct {
		Accounts []accountView `json:"accounts"`
	}](t, rec)
	id := created.Accounts[0].ID

	if rec := request(t, srv, http.MethodPut, "/api/ai/accounts/"+id, `{"name":"renamed"}`); rec.Code != http.StatusOK {
		t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
	}

	stored, err := settings.Load(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	account, ok := stored.Account(id)
	if !ok {
		t.Fatal("the account disappeared")
	}
	if account.Name != "renamed" {
		t.Errorf("name = %q", account.Name)
	}
	if account.APIKey != "sk-keep-me" {
		t.Errorf("the key was lost on rename: %q", account.APIKey)
	}
}

// Deleting the account autopilot runs as must switch autopilot off, not leave
// it pointing at nothing and failing every pass with a confusing message.
func TestDeletingTheAutopilotAccountDisablesIt(t *testing.T) {
	srv, st := newServer(t, nil)

	rec := request(t, srv, http.MethodPost, "/api/ai/accounts",
		`{"name":"work","provider":"ollama","model":"llama3.1","tier":"local-large","enabled":true}`)
	created := decodeBody[struct {
		Accounts []accountView `json:"accounts"`
	}](t, rec)
	id := created.Accounts[0].ID

	if rec := request(t, srv, http.MethodPut, "/api/ai/autopilot",
		`{"enabled":true,"account_id":"`+id+`","interval":"6h"}`); rec.Code != http.StatusOK {
		t.Fatalf("enable autopilot: %d %s", rec.Code, rec.Body.String())
	}
	if rec := request(t, srv, http.MethodDelete, "/api/ai/accounts/"+id, ""); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}

	stored, err := settings.Load(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	if stored.AI.Autopilot.Enabled || stored.AI.Autopilot.AccountID != "" {
		t.Errorf("autopilot survived its account: %+v", stored.AI.Autopilot)
	}
}

// A tight schedule against a metered API is the one setting here that spends
// real money by accident.
func TestAutopilotIntervalHasAFloor(t *testing.T) {
	srv, _ := newServer(t, nil)

	rec := request(t, srv, http.MethodPut, "/api/ai/autopilot", `{"interval":"30s"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for a 30s AI schedule", rec.Code)
	}
	if got := decodeBody[errorBody](t, rec); !strings.Contains(got.Error, "minimum") {
		t.Errorf("error = %q, want it to name the floor", got.Error)
	}
}
