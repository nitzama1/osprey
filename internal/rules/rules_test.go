package rules

import (
	"strings"
	"testing"
	"testing/fstest"
)

const validRule = `
rules:
  - id: t/valid
    title: a valid rule
    severity: high
    description: d
    remediation: r
    match:
      anchor: {kinds: [resource]}
      internet_exposed: true
`

// TestLoadRejectsBrokenRules covers the load-time contract: a rule set that
// cannot be evaluated as written is a startup error, never a silently dead
// rule, and the error names the file and the offending rule.
func TestLoadRejectsBrokenRules(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{
			name: "duplicate rule id across files",
			files: map[string]string{
				"a.yaml": validRule,
				"b.yaml": validRule,
			},
			want: []string{"b.yaml", "duplicate rule ID", `"t/valid"`, "a.yaml"},
		},
		{
			name: "unknown severity",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/sev
    title: t
    severity: catastrophic
    description: d
    remediation: r
    match:
      internet_exposed: true
`},
			want: []string{"a.yaml", "unknown severity", "catastrophic"},
		},
		{
			name: "missing severity",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/sev
    title: t
    description: d
    remediation: r
    match:
      internet_exposed: true
`},
			want: []string{"a.yaml", `"t/sev"`, "severity is required"},
		},
		{
			name: "unknown field",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/typo
    title: t
    severity: high
    description: d
    remediation: r
    match:
      internet_exposd: true
`},
			want: []string{"a.yaml", "internet_exposd"},
		},
		{
			name: "unknown nested field",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/typo
    title: t
    severity: high
    description: d
    remediation: r
    match:
      grants:
        - actions: ["iam:PassRole"]
          wildcard_resources: true
`},
			want: []string{"a.yaml", "wildcard_resources"},
		},
		{
			name: "empty match block",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/empty
    title: t
    severity: high
    description: d
    remediation: r
    match: {}
`},
			want: []string{"a.yaml", `"t/empty"`, "match block is empty"},
		},
		{
			name: "absent match block",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/absent
    title: t
    severity: high
    description: d
    remediation: r
`},
			want: []string{"a.yaml", `"t/absent"`, "match block is empty"},
		},
		{
			name: "empty id",
			files: map[string]string{"a.yaml": `
rules:
  - title: t
    severity: high
    description: d
    remediation: r
    match:
      internet_exposed: true
`},
			want: []string{"a.yaml", "empty id"},
		},
		{
			name: "missing remediation",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/text
    title: t
    severity: high
    description: d
    match:
      internet_exposed: true
`},
			want: []string{"a.yaml", `"t/text"`, "remediation is required"},
		},
		{
			name: "unknown node kind",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/kind
    title: t
    severity: high
    description: d
    remediation: r
    match:
      anchor: {kinds: [service]}
`},
			want: []string{"a.yaml", `"t/kind"`, "unknown node kind", "service"},
		},
		{
			name: "unknown edge kind",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/edge
    title: t
    severity: high
    description: d
    remediation: r
    match:
      edges:
        - kind: can-read
`},
			want: []string{"a.yaml", "unknown edge kind", "can-read"},
		},
		{
			name: "unknown finding scope",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/scope
    title: t
    severity: high
    description: d
    remediation: r
    match:
      findings:
        - min_severity: high
          scope: everywhere
`},
			want: []string{"a.yaml", "unknown scope", "everywhere"},
		},
		{
			name: "related scope without attr",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/related
    title: t
    severity: high
    description: d
    remediation: r
    match:
      findings:
        - min_severity: high
          scope: related
`},
			want: []string{"a.yaml", "requires attr"},
		},
		{
			name: "finding spec with no filter",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/anyfinding
    title: t
    severity: high
    description: d
    remediation: r
    match:
      findings:
        - scope: anchor
`},
			want: []string{"a.yaml", "at least one of rule_id, source or min_severity"},
		},
		{
			name: "grant spec with no requirement",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/anygrant
    title: t
    severity: high
    description: d
    remediation: r
    match:
      grants:
        - max_assume_depth: 1
`},
			want: []string{"a.yaml", "at least one of actions, wildcard_resource or targets"},
		},
		{
			name: "assume depth beyond the traversal bound",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/deep
    title: t
    severity: high
    description: d
    remediation: r
    match:
      grants:
        - actions: ["*"]
          max_assume_depth: 99
`},
			want: []string{"a.yaml", "max_assume_depth must be between 0 and 8"},
		},
		{
			name: "min assume depth above max",
			files: map[string]string{"a.yaml": `
rules:
  - id: t/deep
    title: t
    severity: high
    description: d
    remediation: r
    match:
      grants:
        - actions: ["*"]
          min_assume_depth: 3
          max_assume_depth: 2
`},
			want: []string{"a.yaml", "min_assume_depth must be between 0 and max_assume_depth"},
		},
		{
			name:  "file declares no rules",
			files: map[string]string{"a.yaml": "rules: []\n"},
			want:  []string{"a.yaml", "declares no rules"},
		},
		{
			name:  "no rule files at all",
			files: map[string]string{"README.txt": "not a rule"},
			want:  []string{"no rule files found"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fsys := fstest.MapFS{}
			for name, body := range tc.files {
				fsys[name] = &fstest.MapFile{Data: []byte(body)}
			}
			engine, err := Load(fsys)
			if err == nil {
				t.Fatalf("Load succeeded with %d rules, want an error", len(engine.Rules()))
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
		})
	}
}

func TestLoadSortsRulesByID(t *testing.T) {
	engine := mustLoad(t, map[string]string{
		"z.yaml": strings.Replace(validRule, "t/valid", "z/last", 1),
		"a.yaml": strings.Replace(validRule, "t/valid", "a/first", 1),
	})
	rules := engine.Rules()
	if len(rules) != 2 || rules[0].ID != "a/first" || rules[1].ID != "z/last" {
		t.Fatalf("rules not sorted by ID: %+v", rules)
	}
}

func TestRulesReturnsACopy(t *testing.T) {
	engine := mustLoad(t, map[string]string{"a.yaml": validRule})
	engine.Rules()[0].ID = "mutated"
	if got := engine.Rules()[0].ID; got != "t/valid" {
		t.Fatalf("Rules() exposed engine state: ID = %q", got)
	}
}

func TestLoadAcceptsMultiDocumentFiles(t *testing.T) {
	engine := mustLoad(t, map[string]string{
		"multi.yaml": strings.Replace(validRule, "t/valid", "t/one", 1) +
			"---" + strings.Replace(validRule, "t/valid", "t/two", 1),
	})
	if got := len(engine.Rules()); got != 2 {
		t.Fatalf("loaded %d rules from a two-document file, want 2", got)
	}
}
