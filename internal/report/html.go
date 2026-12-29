package report

import (
	_ "embed" // for //go:embed of the report template

	"fmt"
	"html/template"
	"io"
	"time"

	"github.com/nitzama1/osprey/internal/model"
)

// templateSource is embedded rather than written to disk next to the binary so
// that a single static binary can render a report on a machine that has nothing
// else installed — and so the "zero external requests" guarantee is auditable
// by reading one file.
//
//go:embed template.html
var templateSource string

var htmlTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"sevLabel": sevLabel,
	"fmtTime":  fmtTime,
}).Parse(templateSource))

// htmlView is what the template sees: the normalized report plus the two
// derived values the template must not compute itself.
type htmlView struct {
	Report  Report
	Summary Summary
	Clean   bool
}

// WriteHTML renders the report as one self-contained HTML document: inline CSS,
// no scripts, no external references of any kind, so it opens over file:// on a
// disconnected machine and can be mailed as a single attachment.
func WriteHTML(w io.Writer, r Report) error {
	prepared := prepare(r)
	view := htmlView{
		Report:  prepared,
		Summary: summarize(prepared.Findings),
		// A blank page is a bug, not a clean bill of health: the template
		// renders an explicit empty state instead.
		Clean: len(prepared.Findings) == 0 && len(prepared.Combinations) == 0 && len(prepared.Paths) == 0,
	}
	if err := htmlTemplate.Execute(w, view); err != nil {
		return fmt.Errorf("report: write html: %w", err)
	}
	return nil
}

// emDash stands in for absent values; an empty table cell reads as a bug.
const emDash = "\u2014"

// severityLabels are uppercase so severity survives greyscale printing and
// colour-blind readers: the colour is decoration, the word is the signal.
var severityLabels = [...]string{
	model.SeverityUnknown:  "UNKNOWN",
	model.SeverityInfo:     "INFO",
	model.SeverityLow:      "LOW",
	model.SeverityMedium:   "MEDIUM",
	model.SeverityHigh:     "HIGH",
	model.SeverityCritical: "CRITICAL",
}

func sevLabel(s model.Severity) string {
	if int(s) >= len(severityLabels) {
		return severityLabels[model.SeverityUnknown]
	}
	return severityLabels[s]
}

// fmtTime renders timestamps in UTC: reports travel between machines and
// timezones, and a scan window is only comparable in one clock.
func fmtTime(t time.Time) string {
	if t.IsZero() {
		return emDash
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}
