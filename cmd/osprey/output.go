package main

import (
	"fmt"
	"io"

	"github.com/nitzama1/osprey/internal/engine"
	"github.com/nitzama1/osprey/internal/model"
)

// severitiesDescending is the display order for every terminal summary: the
// thing most likely to get someone breached is printed first.
var severitiesDescending = [...]model.Severity{
	model.SeverityCritical,
	model.SeverityHigh,
	model.SeverityMedium,
	model.SeverityLow,
	model.SeverityInfo,
	model.SeverityUnknown,
}

// printSummary writes the terminal view of an analysis pass. It leads with
// correlated results rather than the raw finding count, because the raw count
// is exactly the number nobody can act on.
func printSummary(w io.Writer, out engine.Output) {
	counts := out.Result.CountBySeverity()

	fmt.Fprintf(w, "\n%d findings", len(out.Result.Findings))
	first := true
	for _, sev := range severitiesDescending {
		n := counts[sev]
		if n == 0 {
			continue
		}
		if first {
			fmt.Fprint(w, " (")
			first = false
		} else {
			fmt.Fprint(w, ", ")
		}
		fmt.Fprintf(w, "%d %s", n, sev)
	}
	if !first {
		fmt.Fprint(w, ")")
	}
	fmt.Fprintln(w)

	if out.Result.Partial {
		fmt.Fprintf(w, "\nWARNING: partial scan, %d collector failure(s):\n", len(out.Result.Errors))
		for _, e := range out.Result.Errors {
			fmt.Fprintf(w, "  - %s (%s): %s\n", e.Scanner, e.Stage, e.Err)
		}
	}

	if len(out.Paths) > 0 {
		fmt.Fprintf(w, "\nPrivilege-escalation paths (%d):\n", len(out.Paths))
		for i := range out.Paths {
			p := out.Paths[i]
			fmt.Fprintf(w, "  [%s] %s\n      %s -> %s\n", p.Severity, p.Technique, p.Principal, p.Target)
		}
	}

	if len(out.Matches) > 0 {
		fmt.Fprintf(w, "\nToxic combinations (%d):\n", len(out.Matches))
		for i := range out.Matches {
			m := out.Matches[i]
			fmt.Fprintf(w, "  [%s] %s (%s)\n", m.Severity, m.Title, m.RuleID)
			for _, ev := range m.Evidence {
				fmt.Fprintf(w, "      - %s\n", ev)
			}
		}
		return
	}

	fmt.Fprintln(w, "\nNo toxic combinations matched.")
}
