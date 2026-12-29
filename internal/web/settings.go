package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/nitzama1/osprey/internal/awsscan"
	"github.com/nitzama1/osprey/internal/scanner"
	"github.com/nitzama1/osprey/internal/settings"
)

// toolInstallTimeout bounds a download triggered from the console. Trivy's
// release asset is tens of megabytes; a minute is generous on a slow link and
// short enough that a wedged mirror does not hold a request open forever.
const toolInstallTimeout = 2 * time.Minute

// settingsView is the API's shape for the configuration. It differs from the
// stored form in exactly one way — secrets are replaced by a "set" flag — so a
// reader of this struct can see at a glance what leaves the machine.
type settingsView struct {
	Scan struct {
		Profile       string   `json:"profile"`
		Region        string   `json:"region"`
		WithProwler   bool     `json:"with_prowler"`
		WithTrivy     bool     `json:"with_trivy"`
		TerraformDirs []string `json:"terraform_dirs"`
		MaxImages     int      `json:"max_images"`
		EngineTimeout string   `json:"engine_timeout"`
	} `json:"scan"`
	Tools struct {
		ProwlerPath string `json:"prowler_path"`
		TrivyPath   string `json:"trivy_path"`
	} `json:"tools"`
	Worker struct {
		Interval           string `json:"interval"`
		PollInterval       string `json:"poll_interval"`
		CloudTrailDisabled bool   `json:"cloudtrail_disabled"`
		SlackWebhookSet    bool   `json:"slack_webhook_set"`
		TeamsWebhookSet    bool   `json:"teams_webhook_set"`
	} `json:"worker"`
	Console struct {
		Port int `json:"port"`
	} `json:"console"`
	License struct {
		TokenSet bool `json:"token_set"`
		// FromEnvironment reports that $OSPREY_LICENSE is set, which wins over
		// the stored token. Without this the page would show a token the
		// process is not actually using.
		FromEnvironment bool `json:"from_environment"`
	} `json:"license"`
	// Defaults spell out what an empty field falls back to, so the page can
	// show "6h" as placeholder text rather than leaving the user guessing.
	Defaults struct {
		ConsolePort        int    `json:"console_port"`
		WorkerInterval     string `json:"worker_interval"`
		WorkerPollInterval string `json:"worker_poll_interval"`
		MaxImages          int    `json:"max_images"`
	} `json:"defaults"`
	// Problem is set when the stored row could not be read, in which case every
	// value above is a built-in default. It is a field rather than an HTTP
	// error because a 500 here used to be unescapable: the page could not
	// render, and the PUT that would overwrite the bad row read it first and
	// failed the same way, so the only cure was a SQLite client.
	Problem string `json:"problem,omitempty"`
}

func viewOf(s settings.Settings) settingsView {
	var v settingsView

	v.Scan.Profile = s.Scan.Profile
	v.Scan.Region = s.Scan.Region
	v.Scan.WithProwler = s.Scan.WithProwler
	v.Scan.WithTrivy = s.Scan.WithTrivy
	// Never null: the page iterates this without a guard.
	v.Scan.TerraformDirs = s.Scan.TerraformDirs
	if v.Scan.TerraformDirs == nil {
		v.Scan.TerraformDirs = []string{}
	}
	v.Scan.MaxImages = s.Scan.MaxImages
	v.Scan.EngineTimeout = s.Scan.EngineTimeout.String()

	v.Tools.ProwlerPath = s.Tools.ProwlerPath
	v.Tools.TrivyPath = s.Tools.TrivyPath

	v.Worker.Interval = s.Worker.Interval.String()
	v.Worker.PollInterval = s.Worker.PollInterval.String()
	v.Worker.CloudTrailDisabled = s.Worker.CloudTrailDisabled
	v.Worker.SlackWebhookSet = s.Worker.SlackWebhook != ""
	v.Worker.TeamsWebhookSet = s.Worker.TeamsWebhook != ""

	v.Console.Port = s.Console.Port
	v.License.TokenSet = s.License.Token != ""
	v.License.FromEnvironment = os.Getenv("OSPREY_LICENSE") != ""

	v.Defaults.ConsolePort = settings.DefaultConsolePort
	v.Defaults.WorkerInterval = settings.DefaultWorkerInterval.String()
	v.Defaults.WorkerPollInterval = settings.DefaultWorkerPollInterval.String()
	v.Defaults.MaxImages = awsscan.DefaultMaxImages
	return v
}

// settingsUpdate is the PUT body. Secrets are pointers so the page can leave
// them alone: absent means "keep what is stored", "" means "clear it", and a
// value replaces it. A plain string could not express the first case, and the
// page would have to re-send a secret it is never given.
type settingsUpdate struct {
	Scan struct {
		Profile       *string   `json:"profile"`
		Region        *string   `json:"region"`
		WithProwler   *bool     `json:"with_prowler"`
		WithTrivy     *bool     `json:"with_trivy"`
		TerraformDirs *[]string `json:"terraform_dirs"`
		MaxImages     *int      `json:"max_images"`
		EngineTimeout *string   `json:"engine_timeout"`
	} `json:"scan"`
	Tools struct {
		ProwlerPath *string `json:"prowler_path"`
		TrivyPath   *string `json:"trivy_path"`
	} `json:"tools"`
	Worker struct {
		Interval           *string `json:"interval"`
		PollInterval       *string `json:"poll_interval"`
		CloudTrailDisabled *bool   `json:"cloudtrail_disabled"`
		SlackWebhook       *string `json:"slack_webhook"`
		TeamsWebhook       *string `json:"teams_webhook"`
	} `json:"worker"`
	Console struct {
		Port *int `json:"port"`
	} `json:"console"`
	License struct {
		Token *string `json:"token"`
	} `json:"license"`
}

// apply folds the update onto the stored settings.
func (u settingsUpdate) apply(s settings.Settings) (settings.Settings, error) {
	assign(&s.Scan.Profile, u.Scan.Profile)
	assign(&s.Scan.Region, u.Scan.Region)
	assign(&s.Scan.WithProwler, u.Scan.WithProwler)
	assign(&s.Scan.WithTrivy, u.Scan.WithTrivy)
	assign(&s.Scan.TerraformDirs, u.Scan.TerraformDirs)
	assign(&s.Scan.MaxImages, u.Scan.MaxImages)
	assign(&s.Tools.ProwlerPath, u.Tools.ProwlerPath)
	assign(&s.Tools.TrivyPath, u.Tools.TrivyPath)
	assign(&s.Worker.CloudTrailDisabled, u.Worker.CloudTrailDisabled)
	assign(&s.Worker.SlackWebhook, u.Worker.SlackWebhook)
	assign(&s.Worker.TeamsWebhook, u.Worker.TeamsWebhook)
	assign(&s.Console.Port, u.Console.Port)
	assign(&s.License.Token, u.License.Token)

	for _, d := range []struct {
		name  string
		raw   *string
		field *settings.Duration
	}{
		{"engine timeout", u.Scan.EngineTimeout, &s.Scan.EngineTimeout},
		{"worker interval", u.Worker.Interval, &s.Worker.Interval},
		{"worker poll interval", u.Worker.PollInterval, &s.Worker.PollInterval},
	} {
		if d.raw == nil {
			continue
		}
		parsed, err := parseDuration(*d.raw)
		if err != nil {
			return s, fmt.Errorf("%s: %w", d.name, err)
		}
		*d.field = parsed
	}
	return s, nil
}

func assign[T any](dst *T, src *T) {
	if src != nil {
		*dst = *src
	}
}

func parseDuration(raw string) (settings.Duration, error) {
	var d settings.Duration
	if err := d.UnmarshalJSON([]byte(`"` + raw + `"`)); err != nil {
		return 0, err
	}
	return d, nil
}

// loadSettings reads the stored configuration, and reports an unreadable row as
// a problem string rather than as a failure.
//
// A row that will not parse is a state the user has to be able to leave. While
// this returned an error, GET /api/settings and the PUT that would overwrite
// the row both answered 500, so the Settings page could neither render nor save
// and the only way out was a SQLite client — and every gated endpoint was
// refusing too, because they all start here. Defaults plus a stated problem is
// what the product will use from now on anyway; saying so and letting the next
// save replace the row is the honest handling.
func (s *Server) loadSettings(ctx context.Context) (settings.Settings, string) {
	current, err := settings.Load(ctx, s.store)
	if err == nil {
		return current, ""
	}
	return settings.Default(), err.Error() +
		" — the values shown are the built-in defaults, and saving here replaces the unreadable row"
}

// GET /api/settings
func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	current, problem := s.loadSettings(r.Context())
	view := viewOf(current)
	view.Problem = problem
	writeJSON(w, http.StatusOK, view)
}

// PUT /api/settings
//
// The body is a patch: every field is optional, and an omitted one keeps its
// stored value. That is what lets the page save one section without holding —
// or being told — the secrets in another.
func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var update settingsUpdate
	if err := decodeJSONBody(r, &update); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	ctx := r.Context()
	// The patch applies over the defaults when the row is unreadable, which is
	// what makes this endpoint the cure rather than another casualty.
	current, _ := s.loadSettings(ctx)

	next, err := update.apply(current)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	next.Normalize()
	if err := next.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := settings.Save(ctx, s.store, next); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, viewOf(next))
}

// toolView is one pinned engine and whether this machine can run it.
type toolView struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source"`
	// State is one of: ready, off-pin, not-installed, not-downloaded, error.
	State string `json:"state"`
	Path  string `json:"path"`
	// Detail explains a state that is not "ready", including the command that
	// installs a tool osprey cannot fetch itself.
	Detail string `json:"detail"`
	// Installable reports whether osprey can provision it — false for an
	// engine that upstream publishes only to a language package manager.
	Installable bool `json:"installable"`
}

// GET /api/tools
func (s *Server) handleTools(w http.ResponseWriter, r *http.Request) {
	pins, err := scanner.Pins()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	stored, _ := s.loadSettings(r.Context())
	// No downloader: reporting state must never install anything. A page load
	// that pulled 50 MB would be a surprising thing for a GET to do.
	provider := &scanner.Provider{
		Tools: &scanner.Manager{},
		Paths: toolPathOverrides(stored),
	}

	views := make([]toolView, 0, len(pins))
	for _, name := range scanner.PinNames() {
		views = append(views, describeTool(r.Context(), provider, pins[name]))
	}
	writeJSON(w, http.StatusOK, struct {
		Tools []toolView `json:"tools"`
	}{Tools: views})
}

// POST /api/tools/{name}/install
//
// Gated before the name is resolved: downloading a scanner engine is part of
// running a scan, so the question "may this install do that at all" is settled
// before the request's details matter.
func (s *Server) handleInstallTool(w http.ResponseWriter, r *http.Request) {
	if !s.requireEntitlement(w, r, "installing a scanner engine") {
		return
	}

	name := r.PathValue("name")
	spec, err := scanner.Pin(name)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	stored, _ := s.loadSettings(r.Context())

	ctx, cancel := context.WithTimeout(r.Context(), toolInstallTimeout)
	defer cancel()

	provider := &scanner.Provider{
		Tools: &scanner.Manager{Downloader: scanner.HTTPDownloader{}},
		Paths: toolPathOverrides(stored),
	}
	view := describeTool(ctx, provider, spec)
	if view.State != "ready" && view.State != "off-pin" {
		// The provisioning failure is the response: it carries the offline
		// install instructions, which are the only thing the user can act on.
		writeJSON(w, http.StatusConflict, view)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// describeTool resolves one engine and reports what it found. The provider
// decides whether that means downloading: this function is used by both the
// read-only listing and the install action.
func describeTool(ctx context.Context, p scanner.Provisioner, spec scanner.ToolSpec) toolView {
	view := toolView{
		Name:        spec.Name,
		Version:     spec.Version,
		Source:      string(spec.Source),
		Installable: spec.Source != scanner.SourceSystem,
	}

	path, err := p.Provision(ctx, spec)

	var drift *scanner.VersionMismatchError
	if errors.As(err, &drift) {
		view.Path = drift.Path
		view.State = "off-pin"
		view.Detail = fmt.Sprintf("%s is installed; osprey pins %s", drift.Got, drift.Want)
		if drift.Breaking() {
			view.State = "error"
			view.Detail = fmt.Sprintf("%s is a different major version to the pinned %s, so its output format is not the one osprey parses",
				drift.Got, drift.Want)
		}
		return view
	}

	var missing *scanner.NotInstalledError
	var unavailable *scanner.InstallUnavailableError
	switch {
	case errors.As(err, &missing):
		view.State = "not-installed"
		view.Detail = missing.Error()
	case errors.As(err, &unavailable):
		view.State = "not-downloaded"
		view.Detail = unavailable.Error()
	case err != nil:
		view.State = "error"
		view.Detail = err.Error()
	default:
		view.State = "ready"
		view.Path = path
	}
	return view
}

func toolPathOverrides(s settings.Settings) map[string]string {
	paths := make(map[string]string, 2)
	if s.Tools.ProwlerPath != "" {
		paths[scanner.ToolNameProwler] = s.Tools.ProwlerPath
	}
	if s.Tools.TrivyPath != "" {
		paths[scanner.ToolNameTrivy] = s.Tools.TrivyPath
	}
	if len(paths) == 0 {
		return nil
	}
	return paths
}

// GET /api/license
//
// The body is entitle.Status verbatim: its json tags are the wire contract, and
// a second shape here would be one more thing to keep in step with the
// TypeScript. It carries no part of the token, so the settings page can render
// the whole entitlement without ever holding the secret that proves it.
//
// Resolve, not Begin: the console polls this endpoint, and a page load must not
// start someone's trial.
func (s *Server) handleLicense(w http.ResponseWriter, r *http.Request) {
	status, err := s.entitlement(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, status)
}

// licenseTokenFrom resolves the token and says where it came from. The
// environment wins: a token set by a deployment must not be silently overridden
// by whatever a laptop's database happens to hold.
func licenseTokenFrom(s settings.Settings) (token, source string) {
	if env := strings.TrimSpace(os.Getenv("OSPREY_LICENSE")); env != "" {
		return env, "environment"
	}
	if s.License.Token != "" {
		return s.License.Token, "settings"
	}
	return "", ""
}
