// Package settings is osprey's persisted configuration: the defaults a user
// sets once instead of retyping as flags.
//
// It lives in the local database rather than a config file, for the same reason
// everything else does — there is exactly one piece of state on this machine,
// and a second file would be a second thing to find, back up and disagree with.
//
// Precedence is fixed and applies everywhere: an explicit flag beats a stored
// setting, which beats the built-in default. A setting the user cannot override
// at the command line would make the CLI lie about what it is going to do, and
// a setting the GUI silently ignored would make the page decorative.
package settings

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/nitzama1/osprey/internal/ai"
)

// Key names the settings row in the store's meta table.
const Key = "settings"

// Built-in defaults. They are the values every osprey command has always used,
// restated here so the settings page can show what "unset" actually means.
const (
	DefaultConsolePort        = 7777
	DefaultWorkerInterval     = 6 * time.Hour
	DefaultWorkerPollInterval = 5 * time.Minute
	// DefaultAutopilotInterval is deliberately slower than the worker's rescan.
	// Every run costs tokens, and an account's attack surface does not change
	// often enough to be worth paying for hourly.
	DefaultAutopilotInterval = 24 * time.Hour
	// MinAutopilotInterval is the floor. A tight loop against a metered API is
	// the one configuration mistake here that costs real money, so it cannot be
	// made by typing a small number into a form.
	MinAutopilotInterval = 15 * time.Minute
	// DefaultMonthlyTokenBudget is roughly thirty frontier-priced reviews at
	// the per-scan budget in docs/03-ai-llm-strategy.md §2.
	DefaultMonthlyTokenBudget = 6_000_000
)

// Store is the persistence this package needs: the meta key/value table.
type Store interface {
	GetMeta(ctx context.Context, key string) ([]byte, bool, error)
	PutMeta(ctx context.Context, key string, value []byte) error
}

// Settings is the whole persisted configuration. Every field here changes what
// some command actually does; nothing is recorded that only the settings page
// would read back.
type Settings struct {
	Scan    Scan    `json:"scan"`
	Tools   Tools   `json:"tools"`
	Worker  Worker  `json:"worker"`
	Console Console `json:"console"`
	License License `json:"license"`
	AI      AI      `json:"ai"`
}

// AI is the configured model accounts and the schedule they run on.
type AI struct {
	Accounts  []ai.Account `json:"accounts"`
	Autopilot Autopilot    `json:"autopilot"`
}

// Autopilot is unattended AI review: osprey scans and analyses on a schedule so
// the user does not have to.
//
// What runs is fixed Go — scan, build pseudonymized units, ask the model,
// record the verdict, optionally alert. The model chooses nothing. That is not
// a limitation to be lifted later: the units contain text an attacker can
// write, so a model that selected actions would be an attacker's remote
// control over a tool holding cloud credentials.
type Autopilot struct {
	Enabled bool `json:"enabled"`
	// AccountID names which configured account does the reviewing.
	AccountID string `json:"account_id"`
	// Interval is how often it runs; zero selects DefaultAutopilotInterval.
	Interval Duration `json:"interval"`
	// ScanFirst runs a fresh scan before analysing. Off means it reviews
	// whatever the last recorded scan was, which is what a user wants when the
	// worker is already scanning on its own schedule.
	ScanFirst bool `json:"scan_first"`
	// Alert sends the verdict to the configured webhooks.
	Alert bool `json:"alert"`
	// MonthlyTokenBudget stops an unattended loop from spending without limit.
	// Zero means DefaultMonthlyTokenBudget; negative means no cap, which the
	// user has to choose deliberately.
	MonthlyTokenBudget int `json:"monthly_token_budget"`
}

// EffectiveInterval is the cadence to schedule autopilot on: the stored value,
// the default when it is unset, and never below MinAutopilotInterval.
//
// The floor is applied here as well as in Validate because Validate only runs
// on the way in. The settings row is one JSON blob and its durations are
// human-readable so it can be edited with a sqlite3 client — which is a
// documented convenience, and also a way to store "1m" that no save would have
// accepted. Every run costs tokens, so the consumer clamps rather than trusts.
func (a Autopilot) EffectiveInterval() time.Duration {
	interval := a.Interval.Duration()
	if interval <= 0 {
		return DefaultAutopilotInterval
	}
	if interval < MinAutopilotInterval {
		return MinAutopilotInterval
	}
	return interval
}

// Scan holds the defaults for `osprey scan aws` and for a scan started from the
// console.
type Scan struct {
	// Profile is the AWS named profile; empty means the SDK credential chain.
	Profile string `json:"profile"`
	// Region is the region collectors and Prowler are pinned to.
	Region string `json:"region"`
	// WithProwler and WithTrivy turn the external engines on by default.
	WithProwler bool `json:"with_prowler"`
	WithTrivy   bool `json:"with_trivy"`
	// TerraformDirs are scanned with `trivy config` on every pass.
	TerraformDirs []string `json:"terraform_dirs"`
	// MaxImages caps images handed to Trivy; 0 uses the built-in cap and a
	// negative value removes it.
	MaxImages int `json:"max_images"`
	// EngineTimeout overrides the per-invocation deadline for external
	// engines. Empty uses each engine's own budget.
	EngineTimeout Duration `json:"engine_timeout"`
}

// Tools locates engines osprey does not install itself.
type Tools struct {
	ProwlerPath string `json:"prowler_path"`
	TrivyPath   string `json:"trivy_path"`
}

// Worker holds the unattended-mode defaults.
type Worker struct {
	Interval     Duration `json:"interval"`
	PollInterval Duration `json:"poll_interval"`
	// CloudTrailDisabled turns off the high-risk event poll.
	CloudTrailDisabled bool `json:"cloudtrail_disabled"`
	// SlackWebhook and TeamsWebhook are secrets: anyone holding one can post
	// to the channel. They are never returned by the API in full.
	SlackWebhook string `json:"slack_webhook"`
	TeamsWebhook string `json:"teams_webhook"`
}

// Console holds the local UI's defaults.
type Console struct {
	// Port is the first port `osprey serve` and `osprey app` try.
	Port int `json:"port"`
}

// License holds the Pro token. It is stored here so a user who never touches a
// terminal can enter one; $OSPREY_LICENSE still wins, because an environment
// set by a deployment must not be silently overridden by a laptop's database.
type License struct {
	Token string `json:"token"`
}

// Duration is a time.Duration that serializes as a human string ("6h", "45s"),
// because the settings row is meant to be readable with sqlite3 and editable by
// hand when a GUI is not available.
type Duration time.Duration

func (d Duration) String() string {
	if d == 0 {
		return ""
	}
	return time.Duration(d).String()
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.String())
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	var text string
	if err := json.Unmarshal(b, &text); err != nil {
		// Accept a plain number of nanoseconds too, so a value written by an
		// older build still loads.
		var ns int64
		if numErr := json.Unmarshal(b, &ns); numErr != nil {
			return fmt.Errorf("settings: duration must be a string like \"6h\": %w", err)
		}
		*d = Duration(ns)
		return nil
	}
	if strings.TrimSpace(text) == "" {
		*d = 0
		return nil
	}
	parsed, err := time.ParseDuration(text)
	if err != nil {
		return fmt.Errorf("settings: %q is not a duration (try 30m, 6h): %w", text, err)
	}
	*d = Duration(parsed)
	return nil
}

// Duration returns the value as a time.Duration.
func (d Duration) Duration() time.Duration { return time.Duration(d) }

// Default is the configuration of a machine that has never been configured.
func Default() Settings {
	return Settings{
		Worker: Worker{
			Interval:     Duration(DefaultWorkerInterval),
			PollInterval: Duration(DefaultWorkerPollInterval),
		},
		Console: Console{Port: DefaultConsolePort},
		AI: AI{
			Accounts: []ai.Account{},
			Autopilot: Autopilot{
				Interval:           Duration(DefaultAutopilotInterval),
				ScanFirst:          true,
				Alert:              true,
				MonthlyTokenBudget: DefaultMonthlyTokenBudget,
			},
		},
	}
}

// AutopilotAccount returns the account autopilot runs as.
func (s Settings) AutopilotAccount() (ai.Account, bool) {
	return s.Account(s.AI.Autopilot.AccountID)
}

// Account finds a configured account by id.
func (s Settings) Account(id string) (ai.Account, bool) {
	for _, a := range s.AI.Accounts {
		if a.ID == id {
			return a, true
		}
	}
	return ai.Account{}, false
}

// profileName matches the characters AWS allows in a profile name, and region
// the shape of every region id in every partition.
var (
	profileName = regexp.MustCompile(`^[\w.@=+-]{1,64}$`)
	regionName  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d$`)
)

// Validate rejects settings that would fail later, in a place where the error
// is harder to connect to the value that caused it — a bad region surfaces as
// an SDK error mid-scan, and a relative Terraform path resolves against
// whatever directory the worker happened to start in.
func (s *Settings) Validate() error {
	if s.Scan.Profile != "" && !profileName.MatchString(s.Scan.Profile) {
		return fmt.Errorf("settings: %q is not a valid AWS profile name", s.Scan.Profile)
	}
	if s.Scan.Region != "" && !regionName.MatchString(s.Scan.Region) {
		return fmt.Errorf("settings: %q is not an AWS region id (for example eu-west-1)", s.Scan.Region)
	}
	for i, dir := range s.Scan.TerraformDirs {
		if strings.TrimSpace(dir) == "" {
			return fmt.Errorf("settings: terraform directory %d is empty", i+1)
		}
		// A worker and a CLI run start in different directories; only an
		// absolute path means the same thing to both.
		if !filepath.IsAbs(dir) {
			return fmt.Errorf("settings: terraform directory %q must be an absolute path", dir)
		}
	}
	if s.Scan.EngineTimeout < 0 {
		return fmt.Errorf("settings: engine timeout cannot be negative")
	}
	for name, path := range map[string]string{"prowler": s.Tools.ProwlerPath, "trivy": s.Tools.TrivyPath} {
		if path != "" && !filepath.IsAbs(path) {
			return fmt.Errorf("settings: %s path %q must be absolute", name, path)
		}
	}
	if s.Worker.Interval < 0 || s.Worker.PollInterval < 0 {
		return fmt.Errorf("settings: worker intervals cannot be negative")
	}
	if err := validWebhook("slack", s.Worker.SlackWebhook); err != nil {
		return err
	}
	if err := validWebhook("teams", s.Worker.TeamsWebhook); err != nil {
		return err
	}
	if s.Console.Port != 0 && (s.Console.Port < 1 || s.Console.Port > 65535) {
		return fmt.Errorf("settings: console port %d is outside 1-65535", s.Console.Port)
	}
	return s.validateAI()
}

func (s *Settings) validateAI() error {
	seen := make(map[string]bool, len(s.AI.Accounts))
	names := make(map[string]bool, len(s.AI.Accounts))
	for i := range s.AI.Accounts {
		account := &s.AI.Accounts[i]
		if account.ID == "" {
			return fmt.Errorf("settings: AI account %q has no id", account.Name)
		}
		if seen[account.ID] {
			return fmt.Errorf("settings: two AI accounts share the id %q", account.ID)
		}
		seen[account.ID] = true

		// Names appear in recorded reviews and in alerts; two accounts called
		// "openai" would make an audit trail unreadable.
		lower := strings.ToLower(account.Name)
		if names[lower] {
			return fmt.Errorf("settings: two AI accounts are called %q", account.Name)
		}
		names[lower] = true

		if err := account.Validate(); err != nil {
			return fmt.Errorf("settings: AI account %q: %w", account.Name, err)
		}
	}

	auto := s.AI.Autopilot
	if auto.Interval < 0 {
		return fmt.Errorf("settings: autopilot interval cannot be negative")
	}
	if auto.Interval > 0 && auto.Interval.Duration() < MinAutopilotInterval {
		return fmt.Errorf("settings: autopilot interval %s is below the %s minimum: every run costs tokens",
			auto.Interval, MinAutopilotInterval)
	}
	if !auto.Enabled {
		return nil
	}
	if auto.AccountID == "" {
		return fmt.Errorf("settings: autopilot is enabled but no AI account is selected")
	}
	account, ok := s.Account(auto.AccountID)
	if !ok {
		return fmt.Errorf("settings: autopilot names AI account %q, which does not exist", auto.AccountID)
	}
	if !account.Enabled {
		return fmt.Errorf("settings: autopilot runs as %q, which is disabled", account.Name)
	}
	return nil
}

// validWebhook insists on HTTPS. A webhook URL is a bearer credential, and
// posting one over plaintext hands both the credential and the finding text to
// anything on the path.
func validWebhook(name, raw string) error {
	if raw == "" {
		return nil
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("settings: %s webhook is not a URL: %w", name, err)
	}
	if parsed.Scheme != "https" || parsed.Host == "" {
		return fmt.Errorf("settings: %s webhook must be an https:// URL", name)
	}
	return nil
}

// Normalize trims the incidental whitespace a form submits and drops empty
// repeated values, so two settings that mean the same thing compare equal.
func (s *Settings) Normalize() {
	s.Scan.Profile = strings.TrimSpace(s.Scan.Profile)
	s.Scan.Region = strings.TrimSpace(s.Scan.Region)
	s.Tools.ProwlerPath = strings.TrimSpace(s.Tools.ProwlerPath)
	s.Tools.TrivyPath = strings.TrimSpace(s.Tools.TrivyPath)
	s.Worker.SlackWebhook = strings.TrimSpace(s.Worker.SlackWebhook)
	s.Worker.TeamsWebhook = strings.TrimSpace(s.Worker.TeamsWebhook)
	s.License.Token = strings.TrimSpace(s.License.Token)

	for i := range s.AI.Accounts {
		account := &s.AI.Accounts[i]
		account.Name = strings.TrimSpace(account.Name)
		account.Model = strings.TrimSpace(account.Model)
		account.BaseURL = strings.TrimSpace(strings.TrimRight(account.BaseURL, "/"))
		account.APIKey = strings.TrimSpace(account.APIKey)
	}

	dirs := make([]string, 0, len(s.Scan.TerraformDirs))
	for _, dir := range s.Scan.TerraformDirs {
		if dir = strings.TrimSpace(dir); dir != "" {
			dirs = append(dirs, filepath.Clean(dir))
		}
	}
	s.Scan.TerraformDirs = dirs
}

// Load reads the stored settings, returning defaults when nothing has been
// saved. A corrupt row is an error rather than a silent reset: overwriting a
// user's configuration because it failed to parse is how configuration is lost.
func Load(ctx context.Context, st Store) (Settings, error) {
	raw, ok, err := st.GetMeta(ctx, Key)
	if err != nil {
		return Default(), err
	}
	if !ok || len(raw) == 0 {
		return Default(), nil
	}

	// Start from the defaults so a row written by an older build — one that
	// had no console port, say — keeps sensible values for the new fields.
	loaded := Default()
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return Default(), fmt.Errorf("settings: stored configuration is not valid JSON: %w", err)
	}
	return loaded, nil
}

// Save validates and persists settings.
func Save(ctx context.Context, st Store, s Settings) error {
	s.Normalize()
	if err := s.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("settings: encode: %w", err)
	}
	return st.PutMeta(ctx, Key, raw)
}
