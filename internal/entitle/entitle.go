// Package entitle decides whether this installation may use osprey: free for
// everyone (the current price), a verified license token, an unexpired 30-day
// trial, or neither.
//
// The trial clock is a single row in the local database, and nothing else. That
// is defeatable — delete the database and the 30 days start again — and it is
// deliberate. The product is sold on the promise that it never calls the vendor
// (see the license package comment and docs/02-architecture.md §5), so there is
// no activation server to remember an install, and a hidden marker file outside
// the database would be exactly as defeatable while being creepier. The token
// proves a purchase; the trial buys time to decide. Neither polices anything.
//
// What is gated is the work that costs money to run — scanning, correlating
// imported findings, the scheduled worker, anything that calls a model. What is
// never gated is reading data the user already collected: locking someone out
// of their own history would be ransom, not licensing.
package entitle

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nitzama1/osprey/internal/license"
)

// FreeForNow is osprey's current price: nothing. Every production surface
// resolves with Options.Free set from it, so every install gets every
// capability with no trial clock and no license key.
//
// The trial and the token check below are kept rather than deleted because the
// price is a decision on hold, not one reversed: restoring it is setting this to
// false, and nothing else has to be rebuilt or re-reviewed to do so.
const FreeForNow = true

// TrialDays is how long a fresh install works before it needs a token.
const TrialDays = 30

// MetaKeyTrialStarted is the meta row holding RFC3339 UTC first-use time.
const MetaKeyTrialStarted = "trial_started_at"

// day is the trial's unit. Trial instants are UTC, so a fixed 24 hours cannot
// be knocked sideways by a daylight-saving transition the way AddDate can.
const day = 24 * time.Hour

// maxDuration is what time.Duration saturates to, and what Sub returns for any
// gap wider than about 292 years. daysLeft needs the value by name to tell
// "saturated" from "genuinely that far away" before its rounding arithmetic
// wraps int64 negative.
const maxDuration = time.Duration(1<<63 - 1)

// State is the one word that decides whether the product runs.
type State string

const (
	StateFree     State = "free"     // no price: everything, no trial clock
	StateLicensed State = "licensed" // a verified, unexpired token
	StateTrial    State = "trial"    // no token, trial still running
	StateExpired  State = "expired"  // trial over, no usable token
)

// Status is the whole entitlement picture, and is what every surface renders.
// It is returned over HTTP verbatim, so the JSON tags are part of the console's
// contract and cannot be renamed on a whim.
type Status struct {
	State     State     `json:"state"`
	Licensed  bool      `json:"licensed"`
	Licensee  string    `json:"licensee,omitempty"`
	Tier      string    `json:"tier,omitempty"`
	Seats     int       `json:"seats,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	// Features is what is allowed right now, not what a token happens to list:
	// a running trial reports the full grant, an expired one reports nothing.
	Features []string `json:"features"`
	Source   string   `json:"source"` // "environment"|"settings"|""

	TrialStarted time.Time `json:"trial_started,omitzero"`
	TrialEnds    time.Time `json:"trial_ends,omitzero"`
	DaysLeft     int       `json:"days_left"`
	// Problem explains why a token, or a recorded trial start, is unusable. It
	// is set alongside a running trial rather than instead of it, so the
	// console can say "your token did not verify, and you have 4 days left".
	Problem string `json:"problem,omitempty"`
}

// Active reports whether the product may do gated work.
func (s Status) Active() bool {
	return s.State == StateFree || s.State == StateLicensed || s.State == StateTrial
}

// Meta is the trial clock's storage. *store.Store satisfies it; the interface
// exists so this package does not drag a database into every caller's tests.
type Meta interface {
	GetMeta(ctx context.Context, key string) ([]byte, bool, error)
	PutMeta(ctx context.Context, key string, value []byte) error
}

// Options is everything the decision depends on. The token is passed in rather
// than read here: settings and $OSPREY_LICENSE precedence belongs to the caller
// that already owns both.
type Options struct {
	Token     string            // from settings or environment; may be empty
	Source    string            // where Token came from, for Status.Source
	PublicKey ed25519.PublicKey // nil/empty in an unsigned development build
	Now       func() time.Time  // nil means time.Now
	TrialDays int               // 0 means TrialDays
	// Free grants everything to an install with no usable token and never
	// touches the trial clock. Production callers set it from FreeForNow; it is
	// a field rather than a read of the constant so the dormant trial stays
	// testable while it is switched off.
	Free bool
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

func (o Options) trialDays() int {
	if o.TrialDays > 0 {
		return o.TrialDays
	}
	return TrialDays
}

// Resolve reports the entitlement and NEVER starts a trial. Read-only surfaces
// (GET /api/license, `osprey license show`) use this, so merely looking at the
// license page cannot burn the first day of someone's evaluation.
func Resolve(ctx context.Context, m Meta, opts Options) (Status, error) {
	status, _, err := resolve(ctx, m, opts, false)
	return status, err
}

// Begin resolves and, when no token is usable and no trial has ever been
// recorded, starts one. started is true only on the run that recorded it, so a
// caller can say "your 30-day trial starts now" exactly once.
func Begin(ctx context.Context, m Meta, opts Options) (status Status, started bool, err error) {
	return resolve(ctx, m, opts, true)
}

func resolve(ctx context.Context, m Meta, opts Options, begin bool) (Status, bool, error) {
	now := opts.now()
	// Features is never nil: the console iterates it, and JSON null would make
	// that a crash rather than an empty list. It stays empty only where that is
	// the true answer - an expired trial allows nothing.
	status := Status{Features: []string{}, Source: strings.TrimSpace(opts.Source)}

	if token := strings.TrimSpace(opts.Token); token != "" {
		lic, problem := verify(opts.PublicKey, token, now)
		if problem == "" {
			// A paying customer must never see trial wording, and a corrupt
			// meta row must never break a paid install, so the trial clock is
			// neither read nor written on this path.
			status.State = StateLicensed
			status.Licensed = true
			status.Licensee = lic.Licensee
			status.Tier = lic.Tier
			status.Seats = lic.Seats
			status.ExpiresAt = lic.ExpiresAt
			if len(lic.Features) > 0 {
				status.Features = lic.Features
			}
			status.DaysLeft = daysLeft(now, lic.ExpiresAt)
			return status, false, nil
		}
		// A half-pasted or lapsed token falls through to the free grant or the
		// trial instead of failing closed: the time is owed either way, and
		// Problem carries the reason so the user can fix the token.
		status.Problem = problem
	}

	if opts.Free {
		// The trial clock is neither read nor written. An install that ran an
		// earlier, paid build may hold a trial row that ran out; reading it here
		// would let a stale clock refuse work that no longer has a price, and
		// writing one would start a countdown nobody is told about.
		status.State = StateFree
		status.Features = license.AllFeatures()
		return status, false, nil
	}

	if m == nil {
		return Status{}, false, errors.New("entitle: no meta store to read the trial clock from")
	}
	raw, ok, err := m.GetMeta(ctx, MetaKeyTrialStarted)
	if err != nil {
		return Status{}, false, fmt.Errorf("entitle: read trial clock: %w", err)
	}

	if !ok {
		if !begin {
			// Nothing recorded yet, so the trial has not been spent. Reporting
			// the full window is the honest answer; Begin is what commits it.
			status.State = StateTrial
			status.DaysLeft = opts.trialDays()
			status.Features = license.AllFeatures()
			return status, false, nil
		}
		start := now.Truncate(time.Second)
		if err := m.PutMeta(ctx, MetaKeyTrialStarted, []byte(start.Format(time.RFC3339))); err != nil {
			return Status{}, false, fmt.Errorf("entitle: start trial: %w", err)
		}
		fill(&status, start, now, opts.trialDays())
		return status, true, nil
	}

	// An existing row is authoritative and is never rewritten, by Begin or by
	// anyone else: rewriting it would restart the trial on every run.
	start, err := time.Parse(time.RFC3339, string(raw))
	if err != nil {
		// A row that will not parse is hostile input, not a crash and not a
		// windfall: treat it as a trial that has already ended, so editing the
		// timestamp to garbage cannot buy unlimited time.
		status.State = StateExpired
		status.DaysLeft = 0
		status.Problem = withProblem(status.Problem,
			"the recorded trial start time is unreadable, so the trial is treated as finished")
		return status, false, nil
	}
	fill(&status, start.UTC(), now, opts.trialDays())
	return status, false, nil
}

// fill writes the trial window onto a status that has no usable token. Status
// answers "what am I allowed to do right now", not "what does my token say", so
// a running trial grants everything a full licence does. The list comes from the
// license package: a copy here, or in the console, is exactly the drift the
// feature constants exist to prevent.
func fill(status *Status, start, now time.Time, days int) {
	status.TrialStarted = start
	status.TrialEnds = start.Add(time.Duration(days) * day)
	if now.Before(status.TrialEnds) {
		status.State = StateTrial
		status.DaysLeft = daysLeft(now, status.TrialEnds)
		status.Features = license.AllFeatures()
		return
	}
	status.State = StateExpired
	status.DaysLeft = 0
}

// verify turns a token into a license or into a sentence saying why it is not
// one. The sentences come from the license package where it has them, because
// it already distinguishes a paste error from a forgery from a lapsed key.
func verify(pub ed25519.PublicKey, token string, now time.Time) (license.License, string) {
	if len(pub) == 0 {
		// A development build has no key compiled in, so it cannot tell a real
		// token from a forged one. Saying "invalid" would blame the token.
		return license.License{}, "this is an unsigned development build: it cannot verify licenses"
	}
	lic, err := license.Verify(pub, token)
	if err != nil {
		return license.License{}, err.Error()
	}
	// license.Verify judges expiry against the wall clock. Re-check it against
	// this call's clock so the dates in Status cannot contradict its state.
	if lic.Expired(now) {
		return license.License{}, fmt.Sprintf("license: expired on %s", lic.ExpiresAt.UTC().Format(time.DateOnly))
	}
	return lic, ""
}

// daysLeft is the whole days between now and end, floored at 0. Part days round
// up: with twelve hours left the product still works, and saying "0 days" while
// it works is a lie. So a 30-day trial started 29.5 days ago reports 1, and
// only a genuinely finished window reports 0.
func daysLeft(now, end time.Time) int {
	if end.IsZero() || !end.After(now) {
		return 0
	}
	// Sub saturates at the largest Duration once the gap passes ~292 years, and
	// the rounding term below would then wrap it negative — so a token minted
	// with an expiry of 9999-12-31, the only way to spell "perpetual", would
	// report about -106751991 days left to every API consumer. Saturation is
	// the right answer here: a licence that outlives everyone reads as one with
	// the longest run this type can express.
	left := end.Sub(now)
	if left > maxDuration-day {
		return int(maxDuration / day)
	}
	return int((left + day - 1) / day)
}

// withProblem appends a reason without dropping an earlier one: a user with
// both a broken token and a broken trial row needs to be told about both.
func withProblem(existing, add string) string {
	if existing == "" {
		return add
	}
	return existing + "; " + add
}

// ErrNotEntitled is what every gated path returns when there is neither a
// license nor trial time left. Callers match it to choose an exit code or an
// HTTP 402.
//
// Its own text is never shown: Require returns an error that matches this
// sentinel through Is but carries its own sentence. Wrapping with %w would
// prefix every paywall message with a package name and say "needs a license"
// twice, and this is the one message a user reads at the moment they decide
// whether to pay.
var ErrNotEntitled = errors.New("no license and no trial time left")

// notEntitled carries the user-facing sentence while still matching
// ErrNotEntitled, so callers keep using errors.Is.
type notEntitled struct{ msg string }

func (e *notEntitled) Error() string { return e.msg }

func (e *notEntitled) Is(target error) bool { return target == ErrNotEntitled }

// Require returns nil when s.Active(). Otherwise it returns the sentence the
// user actually sees: what was blocked, when the time ran out, and the two ways
// to fix it.
func Require(s Status, capability string) error {
	if s.Active() {
		return nil
	}
	if capability = strings.TrimSpace(capability); capability == "" {
		capability = "this action"
	}
	when := "no trial is running on this machine"
	if !s.TrialEnds.IsZero() {
		when = "the trial ended on " + s.TrialEnds.UTC().Format(time.DateOnly)
	}
	msg := fmt.Sprintf("%s needs a license: %s", capability, when)
	if s.Problem != "" {
		// Without this a user whose token failed to verify would be told to add
		// a license they believe they already added.
		msg += " (" + s.Problem + ")"
	}
	return &notEntitled{msg: msg + ". Add a license key in Settings, or set OSPREY_LICENSE"}
}
