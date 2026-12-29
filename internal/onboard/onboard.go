// Package onboard renders the artifacts that create osprey's read-only audit
// role: a CloudFormation template, an equivalent Terraform snippet, and the
// ~/.aws/config profile that assumes the role afterwards.
//
// It exists because the adoption contract is a useful report inside five
// minutes of installing, and the step that actually costs those
// minutes is writing an IAM trust policy by hand. Everything here is pure text
// rendering over validated inputs: no AWS call, no file written, nothing
// applied. Creating the role is the user's decision and the user's `aws
// cloudformation deploy`.
package onboard

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"strings"
	"text/template"
)

// Managed policies granting read-only visibility, per docs/01-mvp-scope.md §1.
// SecurityAudit carries the configuration reads; ViewOnlyAccess adds the
// list/describe calls SecurityAudit omits. Both are AWS-managed: osprey never
// asks the user to paste a policy document it wrote.
const (
	policySecurityAudit = "iam::aws:policy/SecurityAudit"
	policyViewOnly      = "iam::aws:policy/job-function/ViewOnlyAccess"
)

// DefaultRoleName and DefaultProfileName are the names the documentation uses,
// so a user who accepts every default can follow the docs verbatim.
const (
	DefaultRoleName    = "OspreyAudit"
	DefaultProfileName = "osprey-audit"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

var templates = template.Must(template.ParseFS(templateFS, "templates/*.tmpl"))

// IAM's own constraints, reproduced here so a bad value is rejected before it
// reaches a template rather than after a CloudFormation rollback.
var (
	roleNamePattern = regexp.MustCompile(`^[\w+=,.@-]{1,64}$`)
	// The length bound is checked separately: Go's regexp caps a repeat count
	// at 1000 and IAM allows 1224 characters here.
	externalIDPattern = regexp.MustCompile(`^[\w+=,.@:/-]+$`)
	accountPattern    = regexp.MustCompile(`^\d{12}$`)
	profilePattern    = regexp.MustCompile(`^[\w.@=+-]{1,64}$`)
)

// Params is everything the artifacts need. It is validated once and then only
// read, so a template never has to defend itself against an empty field.
type Params struct {
	// RoleName is the audit role created in the scanned account.
	RoleName string
	// TrustPrincipal is the ARN permitted to assume the role — normally the
	// root of the account the operator logs in to.
	TrustPrincipal string
	// ExternalID gates the trust policy. It defends against the confused-deputy
	// problem: without it, anyone who learns the role ARN and sits inside the
	// trusted account can assume it.
	ExternalID string
	// Account is the account the role is created in. It is only needed to
	// render the profile block, which has to name the role's full ARN.
	Account string
	// ProfileName is the ~/.aws/config profile that will assume the role.
	ProfileName string
	// SourceProfile holds the credentials used to assume it.
	SourceProfile string
	// Region is the profile's default region; empty leaves it unset so the
	// SDK's own resolution applies.
	Region string
}

// NewExternalID returns a fresh 128-bit external ID. It is generated locally
// and never leaves the machine except inside the template the user applies.
func NewExternalID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("onboard: generate external id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// Validate checks the inputs the role artifacts need and fills in defaults.
// Account is not required here: only the profile block needs it, and demanding
// it would block a user who just wants the template.
func (p *Params) Validate() error {
	if p.RoleName == "" {
		p.RoleName = DefaultRoleName
	}
	if p.ProfileName == "" {
		p.ProfileName = DefaultProfileName
	}
	if p.SourceProfile == "" {
		p.SourceProfile = "default"
	}

	if !roleNamePattern.MatchString(p.RoleName) {
		return fmt.Errorf("onboard: role name %q is not a valid IAM role name", p.RoleName)
	}
	if !profilePattern.MatchString(p.ProfileName) {
		return fmt.Errorf("onboard: profile name %q is not a valid AWS profile name", p.ProfileName)
	}
	if !profilePattern.MatchString(p.SourceProfile) {
		return fmt.Errorf("onboard: source profile %q is not a valid AWS profile name", p.SourceProfile)
	}
	if p.ExternalID == "" {
		return fmt.Errorf("onboard: an external id is required: the trust policy is what stops anyone else in the trusted account from assuming this role")
	}
	if len(p.ExternalID) < 2 || len(p.ExternalID) > 1224 || !externalIDPattern.MatchString(p.ExternalID) {
		return fmt.Errorf("onboard: external id %q must be 2-1224 characters of [A-Za-z0-9+=,.@:/_-]", p.ExternalID)
	}
	if err := validPrincipal(p.TrustPrincipal); err != nil {
		return err
	}
	if p.Account != "" && !accountPattern.MatchString(p.Account) {
		return fmt.Errorf("onboard: account %q is not a 12-digit AWS account id", p.Account)
	}
	return nil
}

// validPrincipal accepts the IAM principal forms that can appear in a trust
// policy: an ARN, or a bare account id, which IAM expands to that account's
// root.
func validPrincipal(principal string) error {
	switch {
	case principal == "":
		return fmt.Errorf("onboard: a trust principal is required: name the ARN allowed to assume the audit role")
	case accountPattern.MatchString(principal):
		return nil
	case strings.HasPrefix(principal, "arn:") && strings.Count(principal, ":") >= 5:
		return nil
	default:
		return fmt.Errorf("onboard: trust principal %q is neither an ARN nor a 12-digit account id", principal)
	}
}

// Partition is the ARN partition the managed-policy ARNs must use. It is taken
// from the trust principal because that is the only ARN the caller supplied,
// and a role in aws-cn cannot attach an aws-partition policy.
func (p Params) Partition() string {
	if parts := strings.SplitN(p.TrustPrincipal, ":", 3); len(parts) >= 2 && parts[0] == "arn" && parts[1] != "" {
		return parts[1]
	}
	return "aws"
}

// SecurityAuditPolicyARN and ViewOnlyPolicyARN are the attachments in the
// caller's partition.
func (p Params) SecurityAuditPolicyARN() string {
	return "arn:" + p.Partition() + ":" + policySecurityAudit
}
func (p Params) ViewOnlyPolicyARN() string { return "arn:" + p.Partition() + ":" + policyViewOnly }

// RoleARN is the audit role's ARN, or empty when the account is unknown.
func (p Params) RoleARN() string {
	if p.Account == "" {
		return ""
	}
	return "arn:" + p.Partition() + ":iam::" + p.Account + ":role/" + p.RoleName
}

// CloudFormation renders the stack template that creates the role.
func (p Params) CloudFormation(w io.Writer) error {
	return render(w, "audit-role.yaml.tmpl", p)
}

// Terraform renders the equivalent Terraform configuration.
func (p Params) Terraform(w io.Writer) error {
	return render(w, "audit-role.tf.tmpl", p)
}

// Profile renders the ~/.aws/config block that assumes the role. It needs the
// account id to name the role ARN, so it reports the omission rather than
// emitting a placeholder a user might paste unchanged.
func (p Params) Profile(w io.Writer) error {
	if p.Account == "" {
		return fmt.Errorf("onboard: the profile block needs the account the role lives in; pass the account id")
	}
	return render(w, "profile.ini.tmpl", p)
}

func render(w io.Writer, name string, p Params) error {
	if err := templates.ExecuteTemplate(w, name, p); err != nil {
		return fmt.Errorf("onboard: render %s: %w", name, err)
	}
	return nil
}
