package entitle

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nitzama1/osprey/internal/license"
)

// fakeMeta is the trial clock without a database. It counts writes because
// "Resolve never writes" and "Begin writes once" are the two properties that
// keep a trial from restarting forever.
type fakeMeta struct {
	rows map[string][]byte
	gets int
	puts int
	err  error // returned by GetMeta, to prove errors are not swallowed
}

func newMeta() *fakeMeta { return &fakeMeta{rows: map[string][]byte{}} }

func (m *fakeMeta) GetMeta(_ context.Context, key string) ([]byte, bool, error) {
	m.gets++
	if m.err != nil {
		return nil, false, m.err
	}
	v, ok := m.rows[key]
	return v, ok, nil
}

func (m *fakeMeta) PutMeta(_ context.Context, key string, value []byte) error {
	m.puts++
	m.rows[key] = value
	return nil
}

func keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

// mint signs a real token, so no test asserts against a hand-built string that
// license.Verify would never accept.
func mint(t *testing.T, priv ed25519.PrivateKey, expires time.Time) string {
	t.Helper()
	token, err := license.Issue(priv, license.License{
		Licensee:  "Acme Consulting <ops@acme.example>",
		Tier:      "pro",
		Seats:     3,
		IssuedAt:  expires.AddDate(-1, 0, 0),
		ExpiresAt: expires,
		Features:  []string{license.FeatureWebUI, license.FeatureLLM},
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	return token
}

func at(t time.Time) func() time.Time { return func() time.Time { return t } }

// A free install is never refused and never touches the clock: not on a fresh
// database, where a write would start a countdown nobody is told about, and not
// over a row an earlier paid build left behind, where reading it would let a
// stale clock refuse work that has no price.
func TestFreeNeverRefusesAndNeverTouchesTheClock(t *testing.T) {
	now := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	for name, rows := range map[string]map[string][]byte{
		"fresh":              {},
		"trial that ran out": {MetaKeyTrialStarted: []byte(now.Add(-90 * day).Format(time.RFC3339))},
		"unreadable row":     {MetaKeyTrialStarted: []byte("garbage")},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMeta()
			for k, v := range rows {
				m.rows[k] = v
			}

			got, started, err := Begin(context.Background(), m, Options{Free: true, Now: at(now)})
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			if got.State != StateFree || started {
				t.Fatalf("state = %q, started = %v, want free and nothing started", got.State, started)
			}
			if err := Require(got, "scanning an account"); err != nil {
				t.Errorf("Require refused a free install: %v", err)
			}
			if !slices.Equal(got.Features, license.AllFeatures()) {
				t.Errorf("features = %v, want every feature", got.Features)
			}
			if m.gets != 0 || m.puts != 0 {
				t.Errorf("the trial clock was touched: %d reads, %d writes", m.gets, m.puts)
			}
			if !got.TrialEnds.IsZero() || got.DaysLeft != 0 || got.Problem != "" {
				t.Errorf("a free status carries trial state: %+v", got)
			}
		})
	}
}

// A token that verifies still reports as a licence while osprey is free, so a
// customer can check the token they hold before the price comes back.
func TestFreeStillReportsAVerifiedLicence(t *testing.T) {
	pub, priv := keypair(t)
	// The wall clock, not a fixed date: license.Verify checks expiry against it.
	now := time.Now().UTC().Truncate(time.Second)

	got, err := Resolve(context.Background(), newMeta(), Options{
		Token: mint(t, priv, now.AddDate(0, 1, 0)), PublicKey: pub, Now: at(now), Free: true,
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got.State != StateLicensed || got.Licensee == "" {
		t.Errorf("state = %q, licensee = %q, want the licence reported", got.State, got.Licensee)
	}
}

func TestResolveTokenPaths(t *testing.T) {
	pub, priv := keypair(t)
	otherPub, _ := keypair(t)

	now := time.Now().UTC().Truncate(time.Second)
	valid := mint(t, priv, now.AddDate(0, 0, 90))
	lapsed := mint(t, priv, now.AddDate(0, 0, -5))

	tests := []struct {
		name        string
		pub         ed25519.PublicKey
		token       string
		wantState   State
		wantDays    int
		wantProblem string // substring
		wantReads   int    // meta reads, to prove a licence ignores the clock
	}{
		{
			name:      "valid token is licensed and never reads the trial clock",
			pub:       pub,
			token:     valid,
			wantState: StateLicensed,
			wantDays:  90,
		},
		{
			name:        "expired token falls through to the trial",
			pub:         pub,
			token:       lapsed,
			wantState:   StateTrial,
			wantDays:    TrialDays,
			wantProblem: "expired",
			wantReads:   1,
		},
		{
			name:        "malformed token falls through to the trial",
			pub:         pub,
			token:       "half-a-token",
			wantState:   StateTrial,
			wantDays:    TrialDays,
			wantProblem: "malformed",
			wantReads:   1,
		},
		{
			name:        "wrong key falls through to the trial",
			pub:         otherPub,
			token:       valid,
			wantState:   StateTrial,
			wantDays:    TrialDays,
			wantProblem: "signature",
			wantReads:   1,
		},
		{
			name:        "unsigned build cannot verify a present token",
			pub:         nil,
			token:       valid,
			wantState:   StateTrial,
			wantDays:    TrialDays,
			wantProblem: "unsigned development build",
			wantReads:   1,
		},
		{
			name:      "no token at all runs the trial without complaint",
			pub:       pub,
			token:     "",
			wantState: StateTrial,
			wantDays:  TrialDays,
			wantReads: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMeta()
			got, err := Resolve(context.Background(), m, Options{
				Token:     tt.token,
				Source:    "settings",
				PublicKey: tt.pub,
				Now:       at(now),
			})
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if got.State != tt.wantState {
				t.Errorf("State = %q, want %q", got.State, tt.wantState)
			}
			if got.Licensed != (tt.wantState == StateLicensed) {
				t.Errorf("Licensed = %v for state %q", got.Licensed, got.State)
			}
			if !got.Active() {
				t.Errorf("Active() = false for state %q", got.State)
			}
			if got.DaysLeft != tt.wantDays {
				t.Errorf("DaysLeft = %d, want %d", got.DaysLeft, tt.wantDays)
			}
			// Status answers what is allowed now, so a running trial reports
			// the same grant a licence does; only the token path reports the
			// token's own list.
			wantFeatures := license.AllFeatures()
			if tt.wantState == StateLicensed {
				wantFeatures = []string{license.FeatureWebUI, license.FeatureLLM}
			}
			if !slices.Equal(got.Features, wantFeatures) {
				t.Errorf("Features = %v, want %v", got.Features, wantFeatures)
			}
			if tt.wantProblem == "" && got.Problem != "" {
				t.Errorf("Problem = %q, want none", got.Problem)
			}
			if tt.wantProblem != "" && !strings.Contains(got.Problem, tt.wantProblem) {
				t.Errorf("Problem = %q, want it to mention %q", got.Problem, tt.wantProblem)
			}
			if m.gets != tt.wantReads {
				t.Errorf("meta reads = %d, want %d", m.gets, tt.wantReads)
			}
			// Resolve reports; it must never spend a day of the trial.
			if m.puts != 0 {
				t.Errorf("Resolve wrote to meta %d times, want 0", m.puts)
			}
			if got.Source != "settings" {
				t.Errorf("Source = %q, want %q", got.Source, "settings")
			}
		})
	}
}

func TestResolveLicensedCarriesTheGrant(t *testing.T) {
	pub, priv := keypair(t)
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.AddDate(0, 0, 30)

	got, err := Resolve(context.Background(), newMeta(), Options{
		Token:     mint(t, priv, expires),
		Source:    "environment",
		PublicKey: pub,
		Now:       at(now),
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got.Licensee != "Acme Consulting <ops@acme.example>" || got.Tier != "pro" || got.Seats != 3 {
		t.Errorf("identity fields lost: %+v", got)
	}
	if !got.ExpiresAt.Equal(expires) {
		t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, expires)
	}
	if want := []string{license.FeatureWebUI, license.FeatureLLM}; !slices.Equal(got.Features, want) {
		t.Errorf("Features = %v, want the grant the token carries, %v", got.Features, want)
	}
	// A licence must show no trial wording at all.
	if !got.TrialStarted.IsZero() || !got.TrialEnds.IsZero() {
		t.Errorf("licensed status carries trial dates: %+v", got)
	}
}

func TestBeginStartsTheClockExactlyOnce(t *testing.T) {
	m := newMeta()
	first := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	got, started, err := Begin(context.Background(), m, Options{Now: at(first)})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if !started {
		t.Fatal("started = false on the run that recorded the clock")
	}
	if got.State != StateTrial || got.DaysLeft != TrialDays {
		t.Errorf("first run = %q with %d days, want trial with %d", got.State, got.DaysLeft, TrialDays)
	}
	if !got.TrialStarted.Equal(first) {
		t.Errorf("TrialStarted = %v, want %v", got.TrialStarted, first)
	}
	if want := first.Add(TrialDays * day); !got.TrialEnds.Equal(want) {
		t.Errorf("TrialEnds = %v, want %v", got.TrialEnds, want)
	}
	recorded := string(m.rows[MetaKeyTrialStarted])
	if recorded != first.Format(time.RFC3339) {
		t.Fatalf("recorded %q, want RFC3339 UTC %q", recorded, first.Format(time.RFC3339))
	}

	// Later runs must treat the row as authoritative: rewriting it would give
	// an unlimited trial to anyone who simply keeps using the product.
	later := first.Add(10 * day)
	got, started, err = Begin(context.Background(), m, Options{Now: at(later)})
	if err != nil {
		t.Fatalf("Begin again: %v", err)
	}
	if started {
		t.Error("started = true on a run that did not record the clock")
	}
	if !got.TrialStarted.Equal(first) {
		t.Errorf("TrialStarted moved to %v", got.TrialStarted)
	}
	if got.DaysLeft != TrialDays-10 {
		t.Errorf("DaysLeft = %d, want %d", got.DaysLeft, TrialDays-10)
	}
	if m.puts != 1 {
		t.Errorf("meta writes = %d, want exactly 1", m.puts)
	}
	if string(m.rows[MetaKeyTrialStarted]) != recorded {
		t.Errorf("trial row rewritten: %q", m.rows[MetaKeyTrialStarted])
	}
}

func TestBeginWithALicenceLeavesTheClockAlone(t *testing.T) {
	pub, priv := keypair(t)
	now := time.Now().UTC().Truncate(time.Second)
	m := newMeta()

	got, started, err := Begin(context.Background(), m, Options{
		Token:     mint(t, priv, now.AddDate(0, 0, 7)),
		PublicKey: pub,
		Now:       at(now),
	})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if got.State != StateLicensed || started {
		t.Errorf("state = %q started = %v, want licensed and not started", got.State, started)
	}
	if m.gets != 0 || m.puts != 0 {
		t.Errorf("licensed Begin touched meta: %d gets, %d puts", m.gets, m.puts)
	}
}

func TestTrialDaysLeftAtTheBoundaries(t *testing.T) {
	start := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name      string
		elapsed   time.Duration
		wantState State
		wantDays  int
	}{
		{"day 0", 0, StateTrial, 30},
		{"a minute in still shows the full window", time.Minute, StateTrial, 30},
		{"day 1 exactly", day, StateTrial, 29},
		{"day 29 and a half rounds up", 29*day + 12*time.Hour, StateTrial, 1},
		{"one second before the end", 30*day - time.Second, StateTrial, 1},
		{"day 30 exactly is over", 30 * day, StateExpired, 0},
		{"day 31 is over", 31 * day, StateExpired, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMeta()
			m.rows[MetaKeyTrialStarted] = []byte(start.Format(time.RFC3339))

			got, err := Resolve(context.Background(), m, Options{Now: at(start.Add(tt.elapsed))})
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if got.State != tt.wantState {
				t.Errorf("State = %q, want %q", got.State, tt.wantState)
			}
			if got.DaysLeft != tt.wantDays {
				t.Errorf("DaysLeft = %d, want %d", got.DaysLeft, tt.wantDays)
			}
			// An expired trial allows nothing, and says so with an empty list
			// rather than a stale grant.
			wantFeatures := []string{}
			if tt.wantState == StateTrial {
				wantFeatures = license.AllFeatures()
			}
			if !slices.Equal(got.Features, wantFeatures) {
				t.Errorf("Features = %v, want %v", got.Features, wantFeatures)
			}
			if got.Active() != (tt.wantState == StateTrial) {
				t.Errorf("Active() = %v for state %q", got.Active(), got.State)
			}
		})
	}
}

// A perpetual token is spelled with an expiry far in the future, because
// license.Verify refuses a zero one. time.Sub saturates past ~292 years, and
// the rounding in daysLeft used to wrap that negative: every API consumer read
// days_left as about -106751991 for the customer with the longest licence.
func TestDaysLeftSaturatesInsteadOfWrapping(t *testing.T) {
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	for _, tt := range []struct {
		name string
		end  time.Time
	}{
		{"a perpetual licence", time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)},
		{"the largest time Go can hold", time.Unix(1<<62, 0).UTC()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := daysLeft(now, tt.end); got <= 0 {
				t.Errorf("daysLeft = %d, want a positive number of days", got)
			}
		})
	}
}

func TestTrialDaysOptionOverridesTheDefault(t *testing.T) {
	start := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	m := newMeta()
	m.rows[MetaKeyTrialStarted] = []byte(start.Format(time.RFC3339))

	got, err := Resolve(context.Background(), m, Options{Now: at(start.Add(3 * day)), TrialDays: 7})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got.State != StateTrial || got.DaysLeft != 4 {
		t.Errorf("state = %q with %d days, want trial with 4", got.State, got.DaysLeft)
	}
}

func TestUnreadableTrialRowCountsAsFinished(t *testing.T) {
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	for _, stored := range []string{"", "tomorrow", "9999", "3000-13-45T00:00:00Z"} {
		t.Run("stored "+stored, func(t *testing.T) {
			m := newMeta()
			m.rows[MetaKeyTrialStarted] = []byte(stored)

			got, started, err := Begin(context.Background(), m, Options{Now: at(now)})
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			if got.State != StateExpired || got.Active() {
				t.Errorf("State = %q, want %q: a bogus timestamp must not buy time", got.State, StateExpired)
			}
			if got.DaysLeft != 0 {
				t.Errorf("DaysLeft = %d, want 0", got.DaysLeft)
			}
			if !strings.Contains(got.Problem, "unreadable") {
				t.Errorf("Problem = %q, want it to say the row is unreadable", got.Problem)
			}
			// Begin must not overwrite it either, or editing the row to garbage
			// would restart the trial.
			if started || m.puts != 0 {
				t.Errorf("started = %v with %d writes, want the row left alone", started, m.puts)
			}
		})
	}
}

func TestBrokenTokenAndBrokenRowReportBoth(t *testing.T) {
	pub, _ := keypair(t)
	m := newMeta()
	m.rows[MetaKeyTrialStarted] = []byte("not a timestamp")

	got, err := Resolve(context.Background(), m, Options{
		Token:     "nonsense",
		PublicKey: pub,
		Now:       at(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !strings.Contains(got.Problem, "malformed") || !strings.Contains(got.Problem, "unreadable") {
		t.Errorf("Problem = %q, want both the token and the trial row mentioned", got.Problem)
	}
}

func TestResolveReportsMetaFailures(t *testing.T) {
	m := newMeta()
	m.err = errors.New("database is locked")

	if _, err := Resolve(context.Background(), m, Options{}); err == nil {
		t.Fatal("Resolve swallowed a meta read failure")
	}
	if _, err := Resolve(context.Background(), nil, Options{}); err == nil {
		t.Fatal("Resolve with no meta store returned no error")
	}
}

func TestRequire(t *testing.T) {
	trialEnds := time.Date(2026, 3, 31, 0, 0, 0, 0, time.UTC)

	if err := Require(Status{State: StateTrial}, "running a scan"); err != nil {
		t.Errorf("Require on a running trial = %v, want nil", err)
	}
	if err := Require(Status{State: StateLicensed}, "running a scan"); err != nil {
		t.Errorf("Require on a licence = %v, want nil", err)
	}

	tests := []struct {
		name       string
		status     Status
		capability string
		wants      []string
	}{
		{
			name:       "expired trial names the capability and the date",
			status:     Status{State: StateExpired, TrialEnds: trialEnds},
			capability: "running a scan",
			wants:      []string{"running a scan", "2026-03-31", "Settings", "OSPREY_LICENSE"},
		},
		{
			name:       "no trial recorded says so",
			status:     Status{State: StateExpired},
			capability: "the scheduled worker",
			wants:      []string{"the scheduled worker", "no trial is running", "OSPREY_LICENSE"},
		},
		{
			name:       "an unusable token is named, not hidden",
			status:     Status{State: StateExpired, TrialEnds: trialEnds, Problem: "license: malformed token"},
			capability: "asking the model",
			wants:      []string{"asking the model", "license: malformed token"},
		},
		{
			name:       "an empty capability still reads as a sentence",
			status:     Status{State: StateExpired, TrialEnds: trialEnds},
			capability: "",
			wants:      []string{"this action needs a license"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Require(tt.status, tt.capability)
			if !errors.Is(err, ErrNotEntitled) {
				t.Fatalf("Require error = %v, want it to wrap ErrNotEntitled", err)
			}
			for _, want := range tt.wants {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("message %q does not mention %q", err.Error(), want)
				}
			}
			if strings.Contains(err.Error(), "!") {
				t.Errorf("message %q shouts at the user", err.Error())
			}
		})
	}
}

func TestStatusMarshalsFeaturesAsList(t *testing.T) {
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	got, err := Resolve(context.Background(), newMeta(), Options{Now: at(now)})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	body := string(b)
	for _, feature := range license.AllFeatures() {
		if !strings.Contains(body, feature) {
			t.Errorf("%q missing from a trial status: %s", feature, body)
		}
	}
	// omitzero keeps unset instants out of the payload rather than emitting
	// year zero, which the console would render as a date.
	for _, absent := range []string{"expires_at", "trial_started", "trial_ends", "problem", "licensee"} {
		if strings.Contains(body, absent) {
			t.Errorf("%q present in a fresh trial status: %s", absent, body)
		}
	}
	if !strings.Contains(body, `"state":"trial"`) || !strings.Contains(body, `"days_left":30`) {
		t.Errorf("fresh trial status = %s", body)
	}

	// An expired trial must marshal an empty list, never null: the console
	// iterates it.
	m := newMeta()
	m.rows[MetaKeyTrialStarted] = []byte(now.Add(-40 * day).Format(time.RFC3339))
	got, err = Resolve(context.Background(), m, Options{Now: at(now)})
	if err != nil {
		t.Fatalf("Resolve expired: %v", err)
	}
	b, err = json.Marshal(got)
	if err != nil {
		t.Fatalf("Marshal expired: %v", err)
	}
	if !strings.Contains(string(b), `"features":[]`) {
		t.Errorf("expired features marshalled as null or stale: %s", b)
	}
}
