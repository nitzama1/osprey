package onboard

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func validParams() Params {
	return Params{
		TrustPrincipal: "arn:aws:iam::123456789012:root",
		ExternalID:     "0123456789abcdef0123456789abcdef",
		Account:        "123456789012",
		Region:         "eu-west-1",
	}
}

func mustRender(t *testing.T, render func(*strings.Builder) error) string {
	t.Helper()
	var b strings.Builder
	if err := render(&b); err != nil {
		t.Fatalf("render: %v", err)
	}
	return b.String()
}

// The template is applied by CloudFormation, which rejects the whole stack on a
// syntax slip. Parsing it here is the cheapest way to keep a typo in an
// indented block from reaching a user's account.
func TestCloudFormationIsWellFormed(t *testing.T) {
	t.Parallel()

	p := validParams()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	out := mustRender(t, func(b *strings.Builder) error { return p.CloudFormation(b) })

	var doc struct {
		Resources struct {
			OspreyAuditRole struct {
				Type       string `yaml:"Type"`
				Properties struct {
					RoleName                 string `yaml:"RoleName"`
					AssumeRolePolicyDocument struct {
						Statement []struct {
							Effect    string            `yaml:"Effect"`
							Action    string            `yaml:"Action"`
							Principal map[string]string `yaml:"Principal"`
							Condition struct {
								StringEquals map[string]string `yaml:"StringEquals"`
							} `yaml:"Condition"`
						} `yaml:"Statement"`
					} `yaml:"AssumeRolePolicyDocument"`
					ManagedPolicyArns []string `yaml:"ManagedPolicyArns"`
				} `yaml:"Properties"`
			} `yaml:"OspreyAuditRole"`
		} `yaml:"Resources"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("rendered template is not valid YAML: %v\n%s", err, out)
	}

	role := doc.Resources.OspreyAuditRole
	if role.Type != "AWS::IAM::Role" {
		t.Errorf("resource type = %q", role.Type)
	}
	if role.Properties.RoleName != DefaultRoleName {
		t.Errorf("role name = %q, want the default %q", role.Properties.RoleName, DefaultRoleName)
	}

	if n := len(role.Properties.AssumeRolePolicyDocument.Statement); n != 1 {
		t.Fatalf("trust policy has %d statements, want 1", n)
	}
	st := role.Properties.AssumeRolePolicyDocument.Statement[0]
	if st.Effect != "Allow" || st.Action != "sts:AssumeRole" {
		t.Errorf("trust statement = %s %s", st.Effect, st.Action)
	}
	if st.Principal["AWS"] != p.TrustPrincipal {
		t.Errorf("trusted principal = %q, want %q", st.Principal["AWS"], p.TrustPrincipal)
	}
	// The external-id condition is the whole point of the trust policy: without
	// it every principal in the trusted account can assume the role.
	if got := st.Condition.StringEquals["sts:ExternalId"]; got != p.ExternalID {
		t.Errorf("external id condition = %q, want %q", got, p.ExternalID)
	}

	want := []string{p.SecurityAuditPolicyARN(), p.ViewOnlyPolicyARN()}
	if got := role.Properties.ManagedPolicyArns; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("managed policies = %v, want %v", got, want)
	}

	// Nothing writable may creep into the template.
	for _, forbidden := range []string{"iam:*", "AdministratorAccess", "PowerUserAccess", "s3:GetObject"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("template grants %q; the audit role is read-only", forbidden)
		}
	}
}

func TestTerraformCarriesTheSameGrants(t *testing.T) {
	t.Parallel()

	p := validParams()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	out := mustRender(t, func(b *strings.Builder) error { return p.Terraform(b) })

	for _, want := range []string{
		`name                 = "OspreyAudit"`,
		`"sts:ExternalId" = "` + p.ExternalID + `"`,
		`Principal = { AWS = "` + p.TrustPrincipal + `" }`,
		`policy_arn = "` + p.SecurityAuditPolicyARN() + `"`,
		`policy_arn = "` + p.ViewOnlyPolicyARN() + `"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("terraform output is missing %q:\n%s", want, out)
		}
	}
}

func TestProfileBlock(t *testing.T) {
	t.Parallel()

	p := validParams()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	out := mustRender(t, func(b *strings.Builder) error { return p.Profile(b) })

	for _, want := range []string{
		"[profile osprey-audit]",
		"role_arn = arn:aws:iam::123456789012:role/OspreyAudit",
		"external_id = " + p.ExternalID,
		"source_profile = default",
		"region = eu-west-1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("profile block is missing %q:\n%s", want, out)
		}
	}

	// Without a region the key is omitted rather than emitted empty, which the
	// SDK would read as a configured empty region.
	p.Region = ""
	if got := mustRender(t, func(b *strings.Builder) error { return p.Profile(b) }); strings.Contains(got, "region") {
		t.Errorf("empty region still emitted a region key:\n%s", got)
	}
}

// A profile block naming a placeholder account would be pasted unchanged and
// fail at assume time with a confusing error, so it is refused instead.
func TestProfileNeedsAccount(t *testing.T) {
	t.Parallel()

	p := validParams()
	p.Account = ""
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := p.Profile(&b); err == nil {
		t.Fatalf("Profile rendered without an account:\n%s", b.String())
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		mutate  func(*Params)
		wantErr bool
	}{
		{name: "defaults", mutate: func(p *Params) { p.RoleName = ""; p.ProfileName = ""; p.SourceProfile = "" }},
		{name: "account id principal", mutate: func(p *Params) { p.TrustPrincipal = "123456789012" }},
		{name: "role arn principal", mutate: func(p *Params) {
			p.TrustPrincipal = "arn:aws:iam::123456789012:role/Consultant"
		}},
		{name: "no principal", mutate: func(p *Params) { p.TrustPrincipal = "" }, wantErr: true},
		{name: "principal is a name", mutate: func(p *Params) { p.TrustPrincipal = "alice" }, wantErr: true},
		{name: "no external id", mutate: func(p *Params) { p.ExternalID = "" }, wantErr: true},
		{name: "external id with spaces", mutate: func(p *Params) { p.ExternalID = "not a valid id" }, wantErr: true},
		{name: "role name with slash", mutate: func(p *Params) { p.RoleName = "team/audit" }, wantErr: true},
		{name: "short account", mutate: func(p *Params) { p.Account = "12345" }, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := validParams()
			tc.mutate(&p)
			err := p.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && (p.RoleName == "" || p.ProfileName == "" || p.SourceProfile == "") {
				t.Errorf("Validate left a name empty: %+v", p)
			}
		})
	}
}

// A role in a non-commercial partition cannot attach an aws-partition policy,
// so the partition follows the principal the caller gave.
func TestPartitionFollowsPrincipal(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"arn:aws:iam::123456789012:root":        "aws",
		"arn:aws-cn:iam::123456789012:root":     "aws-cn",
		"arn:aws-us-gov:iam::123456789012:root": "aws-us-gov",
		"123456789012":                          "aws",
	}
	for principal, want := range tests {
		p := Params{TrustPrincipal: principal}
		if got := p.Partition(); got != want {
			t.Errorf("Partition(%q) = %q, want %q", principal, got, want)
		}
		if arn := p.SecurityAuditPolicyARN(); !strings.HasPrefix(arn, "arn:"+want+":") {
			t.Errorf("policy arn %q is not in partition %q", arn, want)
		}
	}
}

func TestNewExternalIDIsUnique(t *testing.T) {
	t.Parallel()

	first, err := NewExternalID()
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewExternalID()
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("two generated external ids are identical")
	}
	if len(first) != 32 || !externalIDPattern.MatchString(first) {
		t.Errorf("generated external id %q is not 128 bits of hex", first)
	}
}
