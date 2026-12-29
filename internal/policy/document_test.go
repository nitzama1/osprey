package policy

import (
	"net/url"
	"testing"
)

// Real IAM and resource policies arrive in several shapes for the same
// meaning. Parse must flatten all of them, because every collector downstream
// assumes a single normalized form.
func TestParseAcceptsEveryAWSSpelling(t *testing.T) {
	tests := []struct {
		name           string
		raw            string
		wantStatements int
		wantActions    []string
		wantResources  []string
	}{
		{
			name:           "statement array",
			raw:            `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::b/*"]}]}`,
			wantStatements: 1,
			wantActions:    []string{"s3:GetObject"},
			wantResources:  []string{"arn:aws:s3:::b/*"},
		},
		{
			// AWS accepts a bare object; policies in the wild use it.
			name:           "single statement object",
			raw:            `{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"}}`,
			wantStatements: 1,
			wantActions:    []string{"s3:*"},
			wantResources:  []string{"*"},
		},
		{
			name:           "scalar action and resource",
			raw:            `{"Statement":[{"Effect":"Allow","Action":"iam:PassRole","Resource":"*"}]}`,
			wantStatements: 1,
			wantActions:    []string{"iam:PassRole"},
			wantResources:  []string{"*"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := Parse(tc.raw)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if len(doc.Statements) != tc.wantStatements {
				t.Fatalf("statements = %d, want %d", len(doc.Statements), tc.wantStatements)
			}
			got := doc.Statements[0]
			if !equalStrings(got.Actions, tc.wantActions) {
				t.Errorf("actions = %v, want %v", got.Actions, tc.wantActions)
			}
			if !equalStrings(got.Resources, tc.wantResources) {
				t.Errorf("resources = %v, want %v", got.Resources, tc.wantResources)
			}
		})
	}
}

// GetAccountAuthorizationDetails returns policy documents URL-encoded. Missing
// this would make every identity policy unparseable in production while every
// hand-written test fixture kept passing.
func TestParseDecodesURLEncodedDocuments(t *testing.T) {
	raw := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:PassRole","Resource":"*"}]}`
	encoded := url.QueryEscape(raw)

	doc, err := Parse(encoded)
	if err != nil {
		t.Fatalf("Parse url-encoded: %v", err)
	}
	if !doc.AllowsAction("iam:PassRole") {
		t.Error("url-encoded document did not yield the PassRole grant")
	}
}

func TestParsePrincipalForms(t *testing.T) {
	tests := []struct {
		name          string
		principal     string
		wantAnonymous bool
		wantAWS       []string
		wantService   []string
	}{
		{
			name:          "bare wildcard string",
			principal:     `"*"`,
			wantAnonymous: true,
		},
		{
			name:          "keyed wildcard",
			principal:     `{"AWS":"*"}`,
			wantAnonymous: true,
			wantAWS:       []string{"*"},
		},
		{
			name:      "single account arn",
			principal: `{"AWS":"arn:aws:iam::111122223333:root"}`,
			wantAWS:   []string{"arn:aws:iam::111122223333:root"},
		},
		{
			name:      "multiple accounts",
			principal: `{"AWS":["arn:aws:iam::1:root","arn:aws:iam::2:root"]}`,
			wantAWS:   []string{"arn:aws:iam::1:root", "arn:aws:iam::2:root"},
		},
		{
			name:        "service principal",
			principal:   `{"Service":"lambda.amazonaws.com"}`,
			wantService: []string{"lambda.amazonaws.com"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := Parse(`{"Statement":[{"Effect":"Allow","Principal":` + tc.principal + `,"Action":"sts:AssumeRole","Resource":"*"}]}`)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			p := doc.Statements[0].Principals
			if p.Anonymous() != tc.wantAnonymous {
				t.Errorf("Anonymous() = %v, want %v", p.Anonymous(), tc.wantAnonymous)
			}
			if !equalStrings(p.AWS, tc.wantAWS) {
				t.Errorf("AWS = %v, want %v", p.AWS, tc.wantAWS)
			}
			if !equalStrings(p.Service, tc.wantService) {
				t.Errorf("Service = %v, want %v", p.Service, tc.wantService)
			}
			if p.Empty() {
				t.Error("Empty() true despite a principal being present")
			}
		})
	}
}

// An unrecognized or missing Effect must never be read as a grant: a typo in a
// policy document should cost visibility, never invent permissions.
func TestParseFailsClosedOnUnknownEffect(t *testing.T) {
	for _, effect := range []string{`"Sideways"`, `""`} {
		doc, err := Parse(`{"Statement":[{"Effect":` + effect + `,"Action":"*","Resource":"*"}]}`)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if doc.Statements[0].IsAllow() {
			t.Errorf("effect %s treated as Allow", effect)
		}
		if doc.AllowsAction("s3:GetObject") {
			t.Errorf("effect %s granted an action", effect)
		}
	}
}

func TestParseNormalizesEffectCase(t *testing.T) {
	doc, err := Parse(`{"Statement":[{"Effect":"allow","Action":"s3:GetObject","Resource":"*"}]}`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !doc.Statements[0].IsAllow() {
		t.Error("lowercase 'allow' not recognized")
	}
}

func TestStatementActionMatching(t *testing.T) {
	tests := []struct {
		name   string
		stmt   string
		action string
		want   bool
	}{
		{"exact", `{"Effect":"Allow","Action":"iam:PassRole","Resource":"*"}`, "iam:PassRole", true},
		{"service wildcard", `{"Effect":"Allow","Action":"iam:*","Resource":"*"}`, "iam:PassRole", true},
		{"full wildcard", `{"Effect":"Allow","Action":"*","Resource":"*"}`, "ec2:RunInstances", true},
		{"non-matching", `{"Effect":"Allow","Action":"s3:*","Resource":"*"}`, "iam:PassRole", false},
		{"deny never allows", `{"Effect":"Deny","Action":"*","Resource":"*"}`, "iam:PassRole", false},
		// NotAction inverts: everything except the listed actions is covered.
		{"notaction covers others", `{"Effect":"Allow","NotAction":"s3:*","Resource":"*"}`, "iam:PassRole", true},
		{"notaction excludes listed", `{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}`, "iam:PassRole", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := Parse(`{"Statement":[` + tc.stmt + `]}`)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if got := doc.Statements[0].AllowsAction(tc.action); got != tc.want {
				t.Errorf("AllowsAction(%q) = %v, want %v", tc.action, got, tc.want)
			}
		})
	}
}

// A conditioned anonymous grant is materially different from an unconditioned
// one; collectors branch on this to decide whether something is truly public.
func TestStatementConditioned(t *testing.T) {
	unconditioned, err := Parse(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if unconditioned.Statements[0].Conditioned() {
		t.Error("statement without Condition reported as conditioned")
	}

	conditioned, err := Parse(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-abc123"}}}]}`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	stmt := conditioned.Statements[0]
	if !stmt.Conditioned() {
		t.Fatal("statement with Condition not reported as conditioned")
	}
	if got := stmt.Conditions["StringEquals"]["aws:PrincipalOrgID"]; !equalStrings(got, []string{"o-abc123"}) {
		t.Errorf("condition values = %v, want [o-abc123]", got)
	}
}

func TestStatementConditionAcceptsArrayValues(t *testing.T) {
	doc, err := Parse(`{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":{"IpAddress":{"aws:SourceIp":["10.0.0.0/8","192.168.0.0/16"]}}}]}`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got := doc.Statements[0].Conditions["IpAddress"]["aws:SourceIp"]
	if !equalStrings(got, []string{"10.0.0.0/8", "192.168.0.0/16"}) {
		t.Errorf("condition values = %v", got)
	}
}

func TestHasWildcardResource(t *testing.T) {
	tests := []struct {
		resource string
		want     bool
	}{
		{`"*"`, true},
		{`["arn:aws:s3:::b/*","*"]`, true},
		{`"arn:aws:s3:::b/*"`, false},
		{`"arn:aws:iam::111122223333:role/app"`, false},
	}

	for _, tc := range tests {
		doc, err := Parse(`{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":` + tc.resource + `}]}`)
		if err != nil {
			t.Fatalf("Parse(%s): %v", tc.resource, err)
		}
		if got := doc.Statements[0].HasWildcardResource(); got != tc.want {
			t.Errorf("HasWildcardResource(%s) = %v, want %v", tc.resource, got, tc.want)
		}
	}
}

// TestParseAcceptsNonStringConditionValues is a regression test from the first
// live scan. AWS-managed policies such as
// AWSSystemsManagerOpsDataSyncServiceRolePolicy put genuine JSON booleans in
// condition values, and a string-only decoder rejected the entire document —
// silently dropping every grant it described from the identity graph.
func TestParseAcceptsNonStringConditionValues(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  []string
	}{
		{"json bool false", `false`, []string{"false"}},
		{"json bool true", `true`, []string{"true"}},
		{"quoted bool", `"false"`, []string{"false"}},
		{"number", `60`, []string{"60"}},
		{"mixed array", `["true", false, 3]`, []string{"true", "false", "3"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := Parse(`{"Statement":[{"Effect":"Allow","Action":"ssm:GetOpsItem","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":` + tc.value + `}}}]}`)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if len(doc.Statements) != 1 {
				t.Fatalf("statements = %d, want 1", len(doc.Statements))
			}
			got := doc.Statements[0].Conditions["Bool"]["aws:SecureTransport"]
			if !equalStrings(got, tc.want) {
				t.Errorf("condition values = %v, want %v", got, tc.want)
			}
			// The grant itself must survive; losing it was the actual damage.
			if !doc.AllowsAction("ssm:GetOpsItem") {
				t.Error("statement was dropped")
			}
		})
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	for _, raw := range []string{"", "   ", "not json", `{"Statement":`, `{"Statement":5}`} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", raw)
		}
	}
}

func TestAllowedActionsUnionsAllowStatementsOnly(t *testing.T) {
	doc, err := Parse(`{"Statement":[
		{"Effect":"Allow","Action":["iam:PassRole","ec2:RunInstances"],"Resource":"*"},
		{"Effect":"Deny","Action":"s3:DeleteBucket","Resource":"*"},
		{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}
	]}`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := []string{"iam:PassRole", "ec2:RunInstances", "sts:AssumeRole"}
	if got := doc.AllowedActions(); !equalStrings(got, want) {
		t.Errorf("AllowedActions() = %v, want %v", got, want)
	}
}

func TestPrincipalsAllAndEmpty(t *testing.T) {
	doc, err := Parse(`{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:a","Service":["s.amazonaws.com"],"Federated":"f"},"Action":"sts:AssumeRole","Resource":"*"}]}`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := doc.Statements[0].Principals.All(); len(got) != 3 {
		t.Errorf("All() = %v, want 3 entries", got)
	}

	identity, err := Parse(`{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !identity.Statements[0].Principals.Empty() {
		t.Error("identity policy statement should have no principals")
	}
	if identity.Statements[0].Principals.Anonymous() {
		t.Error("absent principal must not read as anonymous")
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
