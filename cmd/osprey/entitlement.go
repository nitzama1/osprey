package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nitzama1/osprey/internal/entitle"
	"github.com/nitzama1/osprey/internal/settings"
	"github.com/nitzama1/osprey/internal/store"
)

// trialWarningDays is how early the trial starts saying goodbye. A week is
// enough notice to get a purchase approved, and short enough that the notice
// does not become part of the scenery.
const trialWarningDays = 7

// freeForNow is entitle.FreeForNow held in a variable for one reason: the tests
// of the dormant paywall switch it off for their own duration. Nothing in the
// program assigns it.
var freeForNow = entitle.FreeForNow

// requireEntitlement resolves the entitlement, starting the trial on first use,
// and returns an error naming the capability when there is none left.
//
// Notices go to stderr: a run whose stdout is being read by another tool must
// not gain a banner because a trial happens to be running out.
func requireEntitlement(cmd *cobra.Command, st *store.Store, capability string) error {
	ctx := cmd.Context()
	status, started, err := entitle.Begin(ctx, st, entitleOptions(ctx, st))
	if err != nil {
		return err
	}
	printEntitlementNotice(cmd.ErrOrStderr(), status, started)
	return entitle.Require(status, capability)
}

// gateEntitlement is requireEntitlement for a command that does not already
// hold the store open where the gate belongs. The store is opened only to read
// the trial clock, so it is closed again before the command does its work.
func gateEntitlement(cmd *cobra.Command, g *globalFlags, capability string) error {
	st, err := g.openStore()
	if err != nil {
		return err
	}
	defer st.Close()

	return requireEntitlement(cmd, st, capability)
}

// entitleOptions assembles the entitlement inputs the way the rest of the CLI
// resolves them, so the gate and `osprey license` can never disagree about
// which token is installed.
func entitleOptions(ctx context.Context, st *store.Store) entitle.Options {
	token, source := installedToken(ctx, st)
	// An unsigned development build has no key compiled in. That is not fatal
	// here: entitle reports it as the reason the token is unusable and falls
	// through to the trial, which is what a developer wants.
	pub, _ := embeddedPublicKey()
	return entitle.Options{Token: token, Source: source, PublicKey: pub, Free: freeForNow}
}

// installedToken returns the licence token and where it came from. The
// environment wins over the stored setting for the reason settings.License
// documents: an environment set by a deployment must not be silently
// overridden by a laptop's database.
func installedToken(ctx context.Context, st *store.Store) (token, source string) {
	if env := strings.TrimSpace(os.Getenv("OSPREY_LICENSE")); env != "" {
		return env, "environment"
	}
	// An unreadable settings row means "no token", not "refuse to run": the
	// trial still has to be able to decide.
	stored, err := settings.Load(ctx, st)
	if err != nil {
		return "", ""
	}
	if tok := strings.TrimSpace(stored.License.Token); tok != "" {
		return tok, "settings"
	}
	return "", ""
}

// printEntitlementNotice says something only when the news is new: the run that
// started the clock, and the last week of it. A licensed install is silent,
// because a paying customer has nothing to be told.
func printEntitlementNotice(w io.Writer, s entitle.Status, started bool) {
	switch {
	case started:
		fmt.Fprintf(w, "Trial started: %d days of osprey, ending %s.\n",
			entitle.TrialDays, day(s.TrialEnds))
	case s.State == entitle.StateTrial && s.DaysLeft <= trialWarningDays:
		fmt.Fprintf(w, "Trial ends in %s (%s). Run 'osprey license' for details.\n",
			plural(s.DaysLeft, "day"), day(s.TrialEnds))
	}
}

// printEntitlement renders the whole entitlement picture, aligned like
// `osprey config show`.
func printEntitlement(w io.Writer, s entitle.Status) {
	row := func(label, value string) { fmt.Fprintf(w, "%-8s  %s\n", label, value) }

	row("state", string(s.State))
	switch s.State {
	case entitle.StateLicensed:
		row("licensee", s.Licensee)
		if s.Tier != "" {
			row("tier", s.Tier)
		}
		if s.Seats > 0 {
			row("seats", fmt.Sprint(s.Seats))
		}
		if !s.ExpiresAt.IsZero() {
			row("expires", day(s.ExpiresAt))
		}
	case entitle.StateTrial:
		left := plural(s.DaysLeft, "day") + " left"
		if !s.TrialEnds.IsZero() {
			left += ", ends " + day(s.TrialEnds)
		}
		row("trial", left)
	case entitle.StateExpired:
		if s.TrialEnds.IsZero() {
			row("trial", "expired")
		} else {
			row("trial", "expired "+day(s.TrialEnds))
		}
	}

	if len(s.Features) > 0 {
		row("features", strings.Join(s.Features, ", "))
	}
	if s.Source != "" {
		row("source", s.Source)
	}
	// A token that was found but cannot be used is the single most confusing
	// state to be in, so the reason is always printed next to the state it
	// caused.
	if s.Problem != "" {
		row("problem", s.Problem)
	}
}

func day(t time.Time) string { return t.Format("2006-01-02") }

func plural(n int, unit string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", unit)
	}
	return fmt.Sprintf("%d %ss", n, unit)
}
