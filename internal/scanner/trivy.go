package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/nitzama1/osprey/internal/model"
)

// ToolNameTrivy is both the adapter name and the directory name under
// ~/.osprey/tools.
const ToolNameTrivy = "trivy"

// Trivy is the exec-only Trivy adapter: registry image scanning for CVEs and
// `trivy config` for Terraform, covering both v1.0 targets with one tool. As
// with Prowler, the pin is injected rather than invented here.
type Trivy struct {
	spec   ToolSpec
	tools  Provisioner
	runner Runner
}

var _ Scanner = (*Trivy)(nil)

// NewTrivy wires the adapter. A nil runner uses ExecRunner.
func NewTrivy(spec ToolSpec, tools Provisioner, runner Runner) *Trivy {
	spec.Name = ToolNameTrivy
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Trivy{spec: spec, tools: tools, runner: runner}
}

func (t *Trivy) Name() string    { return ToolNameTrivy }
func (t *Trivy) Version() string { return t.spec.Version }

func (t *Trivy) EnsureInstalled(ctx context.Context) error {
	_, err := t.binary(ctx)
	return err
}

func (t *Trivy) binary(ctx context.Context) (string, error) {
	if t.tools == nil {
		return "", fmt.Errorf("scanner: %s adapter has no tool provisioner", ToolNameTrivy)
	}
	return t.tools.Provision(ctx, t.spec)
}

// Run scans a container image, a Terraform directory or a Kubernetes cluster.
// Trivy streams its report to stdout, so nothing touches the filesystem.
func (t *Trivy) Run(ctx context.Context, target Target) ([]Finding, error) {
	args, err := trivyArgs(target)
	if err != nil {
		return nil, err
	}
	bin, err := t.binary(ctx)
	if err != nil {
		return nil, err
	}

	out, runErr := t.runner.Run(ctx, Command{Path: bin, Args: args})
	if runErr != nil {
		return nil, runErr
	}
	findings, err := ParseTrivy(bytes.NewReader(out.Stdout))
	if err != nil {
		if out.Stderr != "" {
			return nil, fmt.Errorf("%w (trivy stderr: %s)", err, lastLine(out.Stderr))
		}
		return nil, err
	}
	return findings, nil
}

func trivyArgs(target Target) ([]string, error) {
	// --quiet suppresses the progress bar so stdout carries only the report.
	switch target.Kind {
	case model.TargetContainerImage:
		if target.Image == "" {
			return nil, fmt.Errorf("scanner: %s image scan needs Target.Image", ToolNameTrivy)
		}
		return []string{"image", "--quiet", "--format", "json", "--scanners", "vuln", target.Image}, nil
	case model.TargetTerraformDir:
		if target.Path == "" {
			return nil, fmt.Errorf("scanner: %s config scan needs Target.Path", ToolNameTrivy)
		}
		return []string{"config", "--quiet", "--format", "json", target.Path}, nil
	case model.TargetKubernetes:
		args := []string{"k8s", "--quiet", "--format", "json", "--report", "all"}
		if target.Kubeconfig != "" {
			args = append(args, "--kubeconfig", target.Kubeconfig)
		}
		return args, nil
	default:
		return nil, fmt.Errorf("scanner: %s cannot scan target kind %q", ToolNameTrivy, target.Kind)
	}
}

// trivyReport mirrors Trivy's JSON report. Vulnerabilities and
// Misconfigurations stay raw for one pass so each record's original bytes can
// be preserved verbatim in Finding.Raw.
type trivyReport struct {
	ArtifactName string `json:"ArtifactName"`
	ArtifactType string `json:"ArtifactType"`
	Results      []struct {
		Target            string            `json:"Target"`
		Class             string            `json:"Class"`
		Type              string            `json:"Type"`
		Vulnerabilities   []json.RawMessage `json:"Vulnerabilities"`
		Misconfigurations []json.RawMessage `json:"Misconfigurations"`
	} `json:"Results"`
}

type trivyVulnerability struct {
	VulnerabilityID  string `json:"VulnerabilityID"`
	PkgName          string `json:"PkgName"`
	InstalledVersion string `json:"InstalledVersion"`
	FixedVersion     string `json:"FixedVersion"`
	Severity         string `json:"Severity"`
	Title            string `json:"Title"`
	Description      string `json:"Description"`
}

type trivyMisconfiguration struct {
	Type        string `json:"Type"`
	ID          string `json:"ID"`
	AVDID       string `json:"AVDID"`
	Title       string `json:"Title"`
	Description string `json:"Description"`
	Message     string `json:"Message"`
	Severity    string `json:"Severity"`
	Status      string `json:"Status"`
	Resolution  string `json:"Resolution"`
	CauseMeta   struct {
		Resource  string `json:"Resource"`
		Provider  string `json:"Provider"`
		Service   string `json:"Service"`
		StartLine int    `json:"StartLine"`
	} `json:"CauseMetadata"`
}

// ParseTrivy translates a Trivy JSON report into normalized findings, covering
// both result classes osprey uses: package vulnerabilities (RuleID is the CVE
// id) and IaC misconfigurations (RuleID is the AVD id).
//
// Trivy reports a resource identity, not an ARN: an image plus package, or a
// file plus HCL resource address. Finding.Key joins RuleID with that identity,
// so it must stay unique per affected thing — otherwise two CVEs in different
// packages of the same image would collapse into one finding.
func ParseTrivy(r io.Reader) ([]model.Finding, error) {
	var report trivyReport
	if err := json.NewDecoder(r).Decode(&report); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("scanner: parse trivy output: empty report")
		}
		return nil, fmt.Errorf("scanner: parse trivy output: %w", err)
	}

	var findings []model.Finding
	for i := range report.Results {
		res := &report.Results[i]
		target := imageRootedTarget(&report, firstNonEmpty(res.Target, report.ArtifactName))

		for j, raw := range res.Vulnerabilities {
			var v trivyVulnerability
			if err := json.Unmarshal(raw, &v); err != nil {
				return nil, fmt.Errorf("scanner: parse trivy vulnerability %d of result %q: %w", j+1, target, err)
			}
			f := model.Finding{
				Source:       model.SourceTrivy,
				RuleID:       v.VulnerabilityID,
				Severity:     model.ParseSeverity(v.Severity),
				ResourceARN:  joinResource(target, v.PkgName),
				ResourceType: firstNonEmpty(res.Type, res.Class, report.ArtifactType),
				Title:        firstNonEmpty(v.Title, v.VulnerabilityID),
				Description:  trivyVulnDescription(&v),
				Raw:          raw,
			}
			f.EnsureID()
			findings = append(findings, f)
		}

		for j, raw := range res.Misconfigurations {
			var m trivyMisconfiguration
			if err := json.Unmarshal(raw, &m); err != nil {
				return nil, fmt.Errorf("scanner: parse trivy misconfiguration %d of result %q: %w", j+1, target, err)
			}
			// `trivy config --include-non-failures` emits passing checks too;
			// they are not findings.
			if strings.EqualFold(strings.TrimSpace(m.Status), "PASS") {
				continue
			}
			f := model.Finding{
				Source:       model.SourceTrivy,
				RuleID:       firstNonEmpty(m.AVDID, m.ID),
				Severity:     model.ParseSeverity(m.Severity),
				ResourceARN:  joinResource(target, m.CauseMeta.Resource),
				ResourceType: firstNonEmpty(m.Type, res.Type, res.Class),
				Title:        firstNonEmpty(m.Title, m.AVDID, m.ID),
				Description:  firstNonEmpty(m.Description, m.Message),
				Raw:          raw,
			}
			f.EnsureID()
			findings = append(findings, f)
		}
	}
	return findings, nil
}

// imageRootedTarget makes a container-image result's identity start with the
// image reference the rest of the product knows it by.
//
// The rule engine joins findings to graph nodes by containment: a node carrying
// `image=<ref>` matches findings whose resource is `<ref>` or starts with
// `<ref>/`. The ECS collector stamps that attr with the reference verbatim and
// `trivy image` is handed the same string, but Trivy's own result targets do not
// echo it back: the OS result decorates it ("<ref> (debian 12.5)") and every
// language result replaces it with a path inside the image ("app/server"). So
// no image vulnerability could ever correlate with the workload running it —
// the CVE leg of the product's headline combination, silently absent from every
// report.
//
// The distinguishing part is kept, not dropped: two binaries in one image can
// carry the same package, so the language result's path stays as a segment
// under the reference. Only the distro decoration goes, because it is metadata
// about the reference rather than a different thing to find.
func imageRootedTarget(report *trivyReport, target string) string {
	name := report.ArtifactName
	if name == "" || report.ArtifactType != "container_image" {
		return target
	}
	switch {
	case target == name || strings.HasPrefix(target, name+" ("):
		return name
	case strings.HasPrefix(target, name+"/"):
		return target
	default:
		return joinResource(name, target)
	}
}

// trivyVulnDescription keeps the fix version in the finding text: it is the
// single most useful field for triage and the remediation templates cannot
// generate it.
func trivyVulnDescription(v *trivyVulnerability) string {
	desc := v.Description
	if v.PkgName == "" {
		return desc
	}
	var b strings.Builder
	b.Grow(len(desc) + len(v.PkgName) + len(v.InstalledVersion) + len(v.FixedVersion) + 32)
	b.WriteString(v.PkgName)
	if v.InstalledVersion != "" {
		b.WriteByte(' ')
		b.WriteString(v.InstalledVersion)
	}
	if v.FixedVersion != "" {
		b.WriteString(" (fixed in ")
		b.WriteString(v.FixedVersion)
		b.WriteByte(')')
	}
	if desc != "" {
		b.WriteString(": ")
		b.WriteString(desc)
	}
	return b.String()
}

func joinResource(target, sub string) string {
	switch {
	case sub == "":
		return target
	case target == "":
		return sub
	default:
		return target + "/" + sub
	}
}
