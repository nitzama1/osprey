package settings

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// memStore is the meta table, in memory.
type memStore struct {
	rows map[string][]byte
	err  error
}

func newMemStore() *memStore { return &memStore{rows: map[string][]byte{}} }

func (m *memStore) GetMeta(_ context.Context, key string) ([]byte, bool, error) {
	if m.err != nil {
		return nil, false, m.err
	}
	v, ok := m.rows[key]
	return v, ok, nil
}

func (m *memStore) PutMeta(_ context.Context, key string, value []byte) error {
	if m.err != nil {
		return m.err
	}
	m.rows[key] = value
	return nil
}

func TestLoadReturnsDefaultsOnAnEmptyStore(t *testing.T) {
	t.Parallel()

	got, err := Load(context.Background(), newMemStore())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Console.Port != DefaultConsolePort {
		t.Errorf("console port = %d, want %d", got.Console.Port, DefaultConsolePort)
	}
	if got.Worker.Interval.Duration() != DefaultWorkerInterval {
		t.Errorf("worker interval = %s, want %s", got.Worker.Interval, DefaultWorkerInterval)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	t.Parallel()

	st := newMemStore()
	want := Default()
	want.Scan.Profile = "audit"
	want.Scan.Region = "eu-west-1"
	want.Scan.WithProwler = true
	want.Scan.TerraformDirs = []string{"/infra/prod"}
	want.Scan.MaxImages = 10
	want.Scan.EngineTimeout = Duration(90 * time.Second)
	want.Worker.SlackWebhook = "https://hooks.example.test/x"
	want.License.Token = "token-abc"

	if err := Save(context.Background(), st, want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := Load(context.Background(), st)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got.Scan.Profile != "audit" || got.Scan.Region != "eu-west-1" || !got.Scan.WithProwler {
		t.Errorf("scan = %+v", got.Scan)
	}
	if got.Scan.EngineTimeout.Duration() != 90*time.Second {
		t.Errorf("engine timeout = %s, want 1m30s", got.Scan.EngineTimeout)
	}
	if got.Worker.SlackWebhook != want.Worker.SlackWebhook || got.License.Token != "token-abc" {
		t.Errorf("secrets did not survive the round trip: %+v", got)
	}

	// Durations are stored readable, so the row can be inspected and repaired
	// with sqlite3 when there is no GUI to hand.
	raw, _, _ := st.GetMeta(context.Background(), Key)
	if !strings.Contains(string(raw), `"engine_timeout":"1m30s"`) {
		t.Errorf("stored JSON does not carry a human duration: %s", raw)
	}
}

// A row written by an older build lacks the fields added since. Those must come
// back as their defaults, not as zero values that mean something else — a zero
// console port would make the console unable to pick a port at all.
func TestLoadFillsMissingFieldsWithDefaults(t *testing.T) {
	t.Parallel()

	st := newMemStore()
	st.rows[Key] = []byte(`{"scan":{"profile":"audit"}}`)

	got, err := Load(context.Background(), st)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Scan.Profile != "audit" {
		t.Errorf("profile = %q", got.Scan.Profile)
	}
	if got.Console.Port != DefaultConsolePort {
		t.Errorf("console port = %d, want the default %d", got.Console.Port, DefaultConsolePort)
	}
	if got.Worker.PollInterval.Duration() != DefaultWorkerPollInterval {
		t.Errorf("poll interval = %s, want the default", got.Worker.PollInterval)
	}
}

// Overwriting a configuration because it failed to parse is how configuration
// is lost. It is reported instead.
func TestLoadRejectsCorruptRow(t *testing.T) {
	t.Parallel()

	st := newMemStore()
	st.rows[Key] = []byte(`{"scan":`)

	if _, err := Load(context.Background(), st); err == nil {
		t.Fatal("a corrupt settings row loaded without error")
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		mutate  func(*Settings)
		wantErr string
	}{
		{name: "empty is valid", mutate: func(*Settings) {}},
		{name: "region", mutate: func(s *Settings) { s.Scan.Region = "west" }, wantErr: "region"},
		{name: "good region", mutate: func(s *Settings) { s.Scan.Region = "ap-southeast-2" }},
		{name: "profile", mutate: func(s *Settings) { s.Scan.Profile = "has space" }, wantErr: "profile"},
		{
			name:    "relative terraform dir",
			mutate:  func(s *Settings) { s.Scan.TerraformDirs = []string{"infra"} },
			wantErr: "absolute",
		},
		{
			name:   "absolute terraform dir",
			mutate: func(s *Settings) { s.Scan.TerraformDirs = []string{"/infra"} },
		},
		{
			name:    "relative tool path",
			mutate:  func(s *Settings) { s.Tools.TrivyPath = "bin/trivy" },
			wantErr: "absolute",
		},
		{
			// A webhook is a bearer credential; plaintext hands it to the path.
			name:    "plaintext webhook",
			mutate:  func(s *Settings) { s.Worker.SlackWebhook = "http://hooks.example.test/x" },
			wantErr: "https",
		},
		{
			name:   "https webhook",
			mutate: func(s *Settings) { s.Worker.TeamsWebhook = "https://hooks.example.test/x" },
		},
		{name: "port", mutate: func(s *Settings) { s.Console.Port = 70000 }, wantErr: "port"},
		{
			name:    "negative interval",
			mutate:  func(s *Settings) { s.Worker.Interval = Duration(-time.Second) },
			wantErr: "negative",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := Default()
			tc.mutate(&s)
			err := s.Validate()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("Validate = %v, want no error", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("Validate accepted %+v", s)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Errorf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestNormalize(t *testing.T) {
	t.Parallel()

	s := Default()
	s.Scan.Profile = "  audit  "
	s.Scan.TerraformDirs = []string{" /infra/prod/ ", "", "   "}
	s.License.Token = " tok "

	s.Normalize()

	if s.Scan.Profile != "audit" || s.License.Token != "tok" {
		t.Errorf("whitespace survived: %+v", s.Scan)
	}
	if len(s.Scan.TerraformDirs) != 1 || s.Scan.TerraformDirs[0] != "/infra/prod" {
		t.Errorf("terraform dirs = %q, want one cleaned path", s.Scan.TerraformDirs)
	}
}

// Validate rejects a too-tight interval on the way in, but the settings row is
// one hand-editable JSON blob and Load does not validate — by design, so an
// unreadable or unusual row cannot stop the product from running. The consumer
// therefore clamps: every autopilot run costs tokens, and a stored "1m" would
// otherwise schedule a one-minute loop against a metered API.
func TestAutopilotEffectiveIntervalNeverGoesBelowTheFloor(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		stored time.Duration
		want   time.Duration
	}{
		{"unset takes the default", 0, DefaultAutopilotInterval},
		{"negative takes the default", -time.Hour, DefaultAutopilotInterval},
		{"a hand-edited minute is clamped", time.Minute, MinAutopilotInterval},
		{"one second below the floor is clamped", MinAutopilotInterval - time.Second, MinAutopilotInterval},
		{"the floor itself is kept", MinAutopilotInterval, MinAutopilotInterval},
		{"a slower cadence is kept", 12 * time.Hour, 12 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			a := Autopilot{Interval: Duration(tc.stored)}
			if got := a.EffectiveInterval(); got != tc.want {
				t.Errorf("EffectiveInterval() = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestDurationJSON(t *testing.T) {
	t.Parallel()

	tests := map[string]time.Duration{
		`"6h"`:        6 * time.Hour,
		`"90s"`:       90 * time.Second,
		`""`:          0,
		`"1h30m"`:     90 * time.Minute,
		`60000000000`: time.Minute, // a plain nanosecond count from an older build
	}
	for input, want := range tests {
		var d Duration
		if err := json.Unmarshal([]byte(input), &d); err != nil {
			t.Errorf("Unmarshal(%s): %v", input, err)
			continue
		}
		if d.Duration() != want {
			t.Errorf("Unmarshal(%s) = %s, want %s", input, d, want)
		}
	}

	var bad Duration
	if err := json.Unmarshal([]byte(`"soon"`), &bad); err == nil {
		t.Error("\"soon\" parsed as a duration")
	}
	// The error has to suggest the format, because the field is free text in a
	// form and "invalid duration" alone does not say what a valid one is.
	if err := json.Unmarshal([]byte(`"soon"`), &bad); err != nil && !strings.Contains(err.Error(), "30m") {
		t.Errorf("error %q does not show an example", err)
	}
}
