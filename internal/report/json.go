package report

import (
	"encoding/json"
	"fmt"
	"io"
)

// jsonExport is the on-disk JSON shape: the report itself, inlined, behind a
// schema tag and a precomputed severity histogram so a consumer (the GitHub
// Action's fail-on gate, a spreadsheet, jq) does not have to re-tally findings
// to make a pass/fail decision.
//
// Field order in the output follows declaration order, and Report's promoted
// fields sort after the two leading fields, so the export is byte-stable for a
// given report.
type jsonExport struct {
	SchemaVersion string  `json:"schema_version"`
	Summary       Summary `json:"summary"`
	Report
}

// WriteJSON writes the OCSF-aligned JSON export: indented for review and diff,
// severities as their lowercase text form (model.Severity is a TextMarshaler),
// every list present as an array rather than null.
func WriteJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	// Findings carry scanner-authored text and raw JSON; escaping HTML in a
	// data export would corrupt it for non-HTML consumers.
	enc.SetEscapeHTML(false)

	prepared := prepare(r)
	if err := enc.Encode(jsonExport{
		SchemaVersion: SchemaVersion,
		Summary:       summarize(prepared.Findings),
		Report:        prepared,
	}); err != nil {
		return fmt.Errorf("report: write json: %w", err)
	}
	return nil
}
