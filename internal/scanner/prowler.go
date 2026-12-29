package scanner

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/nitzama1/osprey/internal/model"
)

// ToolNameProwler is both the adapter name and the directory name under
// ~/.osprey/tools, so the install layout stays osprey's decision.
const ToolNameProwler = "prowler"

// prowlerOutputName is the --output-filename osprey asks for. Prowler writes
// files rather than streaming OCSF to stdout, so the adapter hands it a private
// temp directory and reads the result back.
const prowlerOutputName = "osprey"

// prowlerFindingsExitCode is Prowler's documented "there are FAIL findings"
// status. It means the scan worked, so it must not be treated as a failure.
const prowlerFindingsExitCode = 3

// Prowler is the exec-only Prowler adapter. No Prowler code is linked into the
// binary; osprey runs the pinned upstream release and translates its OCSF
// output into normalized findings.
//
// The ToolSpec is injected rather than hardcoded: the pinned version, asset URL
// and per-platform digests belong to the release manifest that produced them,
// and a digest this package invented would be fiction.
type Prowler struct {
	spec   ToolSpec
	tools  Provisioner
	runner Runner
}

var _ Scanner = (*Prowler)(nil)

// NewProwler wires the adapter. A nil runner uses ExecRunner.
func NewProwler(spec ToolSpec, tools Provisioner, runner Runner) *Prowler {
	spec.Name = ToolNameProwler
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Prowler{spec: spec, tools: tools, runner: runner}
}

func (p *Prowler) Name() string    { return ToolNameProwler }
func (p *Prowler) Version() string { return p.spec.Version }

func (p *Prowler) EnsureInstalled(ctx context.Context) error {
	_, err := p.binary(ctx)
	return err
}

func (p *Prowler) binary(ctx context.Context) (string, error) {
	if p.tools == nil {
		return "", fmt.Errorf("scanner: %s adapter has no tool provisioner", ToolNameProwler)
	}
	return p.tools.Provision(ctx, p.spec)
}

// Run scans an AWS account. On a scanner failure it returns whatever findings
// were still parseable together with the error, so the caller can record a
// model.ScannerError and mark the scan partial without losing data.
func (p *Prowler) Run(ctx context.Context, target Target) ([]Finding, error) {
	if target.Kind != model.TargetAWSAccount {
		return nil, fmt.Errorf("scanner: %s cannot scan target kind %q", ToolNameProwler, target.Kind)
	}
	bin, err := p.binary(ctx)
	if err != nil {
		return nil, err
	}

	outDir, err := os.MkdirTemp("", "osprey-prowler-*")
	if err != nil {
		return nil, fmt.Errorf("scanner: create prowler output directory: %w", err)
	}
	defer os.RemoveAll(outDir)

	out, runErr := p.runner.Run(ctx, Command{Path: bin, Args: prowlerArgs(target, outDir)})
	if runErr != nil {
		var exitErr *ExitError
		if !errors.As(runErr, &exitErr) || exitErr.ExitCode != prowlerFindingsExitCode {
			// Output may still exist and be valid; report both.
			findings, parseErr := parseProwlerOutputDir(outDir)
			if parseErr != nil {
				return nil, runErr
			}
			return findings, runErr
		}
	}

	findings, err := parseProwlerOutputDir(outDir)
	if err != nil {
		if out.Stderr != "" {
			return nil, fmt.Errorf("%w (prowler stderr: %s)", err, lastLine(out.Stderr))
		}
		return nil, err
	}
	return findings, nil
}

func prowlerArgs(target Target, outDir string) []string {
	args := make([]string, 0, 10+len(target.Regions))
	args = append(args,
		"aws",
		"--output-formats", "json-ocsf",
		"--output-directory", outDir,
		"--output-filename", prowlerOutputName,
	)
	if target.Profile != "" {
		args = append(args, "--profile", target.Profile)
	}
	if len(target.Regions) > 0 {
		args = append(args, "--region")
		args = append(args, target.Regions...)
	}
	return args
}

// parseProwlerOutputDir locates the OCSF artifact Prowler wrote. The exact
// suffix has moved between releases, so the file is discovered rather than
// assumed.
func parseProwlerOutputDir(dir string) ([]model.Finding, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "*.ocsf.json"))
	if err != nil {
		return nil, fmt.Errorf("scanner: locate prowler output: %w", err)
	}
	if len(matches) == 0 {
		if matches, err = filepath.Glob(filepath.Join(dir, "*.json")); err != nil {
			return nil, fmt.Errorf("scanner: locate prowler output: %w", err)
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("scanner: prowler produced no OCSF output in %s", dir)
	}

	f, err := os.Open(matches[0])
	if err != nil {
		return nil, fmt.Errorf("scanner: read prowler output: %w", err)
	}
	defer f.Close()
	return ParseProwler(bufio.NewReader(f))
}

// prowlerRecord is the subset of Prowler's OCSF Detection Finding that osprey
// normalizes. Everything else survives in Finding.Raw.
type prowlerRecord struct {
	Metadata struct {
		EventCode string `json:"event_code"`
	} `json:"metadata"`
	SeverityID   int    `json:"severity_id"`
	Severity     string `json:"severity"`
	StatusCode   string `json:"status_code"`
	Status       string `json:"status"`
	StatusDetail string `json:"status_detail"`
	Message      string `json:"message"`
	RiskDetails  string `json:"risk_details"`
	FindingInfo  struct {
		UID   string `json:"uid"`
		Title string `json:"title"`
		Desc  string `json:"desc"`
	} `json:"finding_info"`
	Resources []struct {
		UID    string `json:"uid"`
		Name   string `json:"name"`
		Type   string `json:"type"`
		Region string `json:"region"`
	} `json:"resources"`
	Cloud struct {
		Region string `json:"region"`
	} `json:"cloud"`
	Unmapped struct {
		CheckID string `json:"check_id"`
	} `json:"unmapped"`
}

// ParseProwler translates Prowler's OCSF output into normalized findings. Both
// shapes Prowler has shipped are accepted: a single JSON array and one JSON
// object per line.
//
// Only failing checks become findings. A PASS record is evidence that nothing
// is wrong, and turning it into a finding would poison every downstream
// severity count, diff and toxic-combination rule.
//
// FirstSeen and LastSeen are deliberately left zero: scan bookkeeping belongs
// to the store, which knows whether it has seen the finding before, and keeping
// it out of here makes parsing a pure function of its input.
func ParseProwler(r io.Reader) ([]model.Finding, error) {
	records, err := decodeJSONRecords(r)
	if err != nil {
		return nil, fmt.Errorf("scanner: parse prowler output: %w", err)
	}

	findings := make([]model.Finding, 0, len(records))
	for i, raw := range records {
		var rec prowlerRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, fmt.Errorf("scanner: parse prowler record %d: %w", i+1, err)
		}
		if !prowlerIsFailure(&rec) {
			continue
		}

		f := model.Finding{
			Source:      model.SourceProwler,
			RuleID:      firstNonEmpty(rec.Metadata.EventCode, rec.Unmapped.CheckID, rec.FindingInfo.UID),
			Severity:    prowlerSeverity(&rec),
			Title:       firstNonEmpty(rec.FindingInfo.Title, rec.Metadata.EventCode),
			Description: firstNonEmpty(rec.FindingInfo.Desc, rec.RiskDetails, rec.StatusDetail, rec.Message),
			Region:      rec.Cloud.Region,
			Raw:         raw,
		}
		if len(rec.Resources) > 0 {
			res := &rec.Resources[0]
			f.ResourceARN = firstNonEmpty(res.UID, res.Name)
			f.ResourceType = res.Type
			f.Region = firstNonEmpty(res.Region, rec.Cloud.Region)
		}
		f.EnsureID()
		findings = append(findings, f)
	}
	return findings, nil
}

// prowlerNonFindingStatuses are the status codes that assert the absence of a
// problem. Anything else — FAIL, MANUAL, or an unset status — is reported,
// because silently dropping a record osprey does not recognize would hide
// findings rather than filter them.
var prowlerNonFindingStatuses = map[string]bool{
	"pass":       true,
	"passed":     true,
	"muted":      true,
	"suppressed": true,
}

func prowlerIsFailure(rec *prowlerRecord) bool {
	for _, s := range [...]string{rec.StatusCode, rec.Status} {
		if prowlerNonFindingStatuses[strings.ToLower(strings.TrimSpace(s))] {
			return false
		}
	}
	return true
}

// prowlerSeverity prefers the numeric OCSF severity_id, which is the canonical
// field, and falls back to the severity string when the id is Unknown (0) or
// Other (99).
func prowlerSeverity(rec *prowlerRecord) model.Severity {
	if s := ocsfSeverity(rec.SeverityID); s.Valid() {
		return s
	}
	return model.ParseSeverity(rec.Severity)
}

// ocsfSeverity maps OCSF severity_id onto the normalized scale. Fatal (6) is
// folded into Critical: osprey's scale tops out there.
func ocsfSeverity(id int) model.Severity {
	switch id {
	case 1:
		return model.SeverityInfo
	case 2:
		return model.SeverityLow
	case 3:
		return model.SeverityMedium
	case 4:
		return model.SeverityHigh
	case 5, 6:
		return model.SeverityCritical
	default:
		return model.SeverityUnknown
	}
}

// decodeJSONRecords reads either a JSON array or a stream of concatenated JSON
// values (JSONL) as raw records, preserving each record's original bytes.
func decodeJSONRecords(r io.Reader) ([]json.RawMessage, error) {
	br := bufio.NewReader(r)
	first, err := peekJSONByte(br)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}

	dec := json.NewDecoder(br)
	var out []json.RawMessage
	if first == '[' {
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		for dec.More() {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return nil, err
			}
			out = append(out, raw)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return out, nil
	}
	for {
		var raw json.RawMessage
		switch err := dec.Decode(&raw); {
		case errors.Is(err, io.EOF):
			return out, nil
		case err != nil:
			return nil, err
		}
		out = append(out, raw)
	}
}

// peekJSONByte returns the first byte that is not JSON whitespace.
func peekJSONByte(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.Peek(1)
		if err != nil {
			return 0, err
		}
		switch b[0] {
		case ' ', '\t', '\n', '\r':
			if _, err := br.Discard(1); err != nil {
				return 0, err
			}
		default:
			return b[0], nil
		}
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
