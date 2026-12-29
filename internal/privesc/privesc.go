// Package privesc detects AWS privilege-escalation paths by querying the
// identity graph built by the native collector.
//
// Provenance: every technique here is re-implemented from scratch against the
// public descriptions of the technique classes (AWS IAM API semantics and
// publicly published escalation writeups). No code, rule data, action list or
// identifier was copied, ported, translated or transcribed from NCC Group's
// PMapper or from any other copyleft-licensed project. PMapper is AGPL-3.0 and
// osprey ships under Apache-2.0; see docs/04-legal-guardrails.md §2. Keep it
// that way: describe a technique in prose, then implement it against the
// graph API, never by reading a copyleft implementation.
package privesc

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/model"
)

// MaxChainDepth bounds sts:AssumeRole chain traversal. Chains longer than this
// are theoretical rather than operationally useful, and the bound keeps
// traversal linear on adversarial graphs.
const MaxChainDepth = 6

// wildcard is the IAM "all resources" element as it appears as a graph node.
const wildcard = "*"

// Technique identifiers. These are stable: they appear in finding rule IDs
// (privesc/<id>) and in the toxic-combination rule files, so renaming one is a
// breaking change to persisted findings.
const (
	TechniqueEC2PassRole    = "ec2-runinstances-passrole"
	TechniqueLambdaPassRole = "lambda-createfunction-passrole"
	TechniquePolicyVersion  = "iam-policy-version"
	TechniqueAttachPolicy   = "iam-attach-policy"
	TechniqueAssumeChain    = "sts-assume-role-chain"
)

// Step is one hop of an escalation path. It mirrors a graph edge plus the
// reason that edge advances the attack, so a report can render the path
// without re-deriving anything.
type Step struct {
	From    string         `json:"from"`
	To      string         `json:"to"`
	Via     graph.EdgeKind `json:"via"`
	Actions []string       `json:"actions,omitempty"`
	Note    string         `json:"note,omitempty"`
}

// Path is one concrete escalation route from a principal to a target it should
// not be able to control.
type Path struct {
	TechniqueID string         `json:"technique_id"`
	Technique   string         `json:"technique"`
	Severity    model.Severity `json:"severity"`
	Principal   string         `json:"principal"`
	Target      string         `json:"target"`
	Steps       []Step         `json:"steps"`
}

// Finding renders the path as a normalized finding so the rule engine, the
// store and the reports consume escalation paths exactly like scanner output.
//
// Identity follows model.Finding.Key: source, rule and resource. Two paths of
// the same technique from the same principal to different targets therefore
// collapse onto one finding ID by design — "this principal can escalate this
// way" is the unit an operator fixes; the individual targets are evidence and
// live in the description.
func (p Path) Finding() model.Finding {
	f := model.Finding{
		Source:       model.SourceNative,
		RuleID:       "privesc/" + p.TechniqueID,
		Severity:     p.Severity,
		ResourceARN:  p.Principal,
		ResourceType: "iam-principal",
		Title:        p.title(),
		Description:  p.describe(),
	}
	f.EnsureID()
	return f
}

func (p Path) title() string {
	var b strings.Builder
	b.Grow(len(p.Principal) + len(p.Target) + len(p.Technique) + 48)
	b.WriteString("Privilege escalation: ")
	b.WriteString(p.Principal)
	b.WriteString(" can reach ")
	b.WriteString(p.Target)
	b.WriteString(" via ")
	b.WriteString(p.Technique)
	return b.String()
}

func (p Path) describe() string {
	var b strings.Builder
	b.WriteString(p.Technique)
	b.WriteString(". Path: ")
	b.WriteString(p.Principal)
	for _, s := range p.Steps {
		b.WriteString(" -> ")
		b.WriteString(s.To)
	}
	b.WriteString("\nSteps:\n")
	for i, s := range p.Steps {
		b.WriteString(strconv.Itoa(i + 1))
		b.WriteString(". ")
		b.WriteString(s.From)
		b.WriteString(" --[")
		b.WriteString(string(s.Via))
		if len(s.Actions) > 0 {
			b.WriteByte(' ')
			b.WriteString(strings.Join(s.Actions, ","))
		}
		b.WriteString("]--> ")
		b.WriteString(s.To)
		if s.Note != "" {
			b.WriteString(": ")
			b.WriteString(s.Note)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// Detect returns every escalation path in the graph, strongest first.
//
// Output is fully deterministic: principals are visited in sorted order,
// adjacency iteration is insertion-ordered by the graph, and the result is
// sorted by severity (descending), then technique, principal and target.
func Detect(g *graph.Graph) []Path {
	if g == nil {
		return nil
	}
	d := &detector{
		g:       g,
		ranks:   make(map[string]int, g.NodeCount()),
		actions: make(map[string][]string, g.NodeCount()),
	}

	principals := make([]string, 0, g.NodeCount())
	for n := range g.Nodes() {
		if isActor(n) {
			principals = append(principals, n.ID)
		}
	}
	slices.Sort(principals)

	var paths []Path
	for _, id := range principals {
		paths = d.passRoleTechniques(id, paths)
		paths = d.policyVersion(id, paths)
		paths = d.attachPolicy(id, paths)
		paths = d.assumeChains(id, paths)
	}

	slices.SortFunc(paths, func(a, b Path) int {
		if c := cmp.Compare(b.Severity, a.Severity); c != 0 {
			return c
		}
		if c := cmp.Compare(a.TechniqueID, b.TechniqueID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Principal, b.Principal); c != 0 {
			return c
		}
		return cmp.Compare(a.Target, b.Target)
	})

	return d.collapseAdmins(paths)
}

// collapseAdmins keeps a single path per principal that already holds a
// wildcard admin grant. Such a principal matches every technique trivially;
// reporting four ways to reach a privilege it already has is noise, and the
// only actionable fact is that the grant exists. Input must be sorted, so the
// retained path is the strongest one.
func (d *detector) collapseAdmins(paths []Path) []Path {
	var reported map[string]struct{}
	kept := paths[:0]
	for _, p := range paths {
		if d.rank(p.Principal) == rankAdmin {
			if reported == nil {
				reported = make(map[string]struct{}, 4)
			}
			if _, seen := reported[p.Principal]; seen {
				continue
			}
			reported[p.Principal] = struct{}{}
		}
		kept = append(kept, p)
	}
	return kept
}

// isActor reports whether a node can hold permissions. Policies and resources
// cannot; principals can, and so can nodes a collector created implicitly as
// an edge endpoint (kind unset) rather than declaring.
func isActor(n *graph.Node) bool {
	if n.ID == "" || n.ID == graph.Internet || n.ID == wildcard {
		return false
	}
	return n.Kind == graph.NodePrincipal || n.Kind == ""
}
