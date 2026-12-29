package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Effect is the outcome of a policy statement.
type Effect string

const (
	EffectAllow Effect = "Allow"
	EffectDeny  Effect = "Deny"
)

// Document is a parsed AWS policy document — an identity policy, a role trust
// policy, or a resource policy. All three share this grammar; only which fields
// are populated differs.
type Document struct {
	Version    string
	ID         string
	Statements []Statement
}

// Statement is one rule inside a policy document.
type Statement struct {
	SID           string
	Effect        Effect
	Principals    Principals
	NotPrincipals Principals
	Actions       []string
	NotActions    []string
	Resources     []string
	NotResources  []string
	Conditions    map[string]map[string][]string
}

// Principals is the set of identities a statement names. AWS accepts either the
// bare string "*" or an object keyed by principal type, and the distinction
// matters: a bare "*" with no condition is the shape that makes a resource
// world-readable.
type Principals struct {
	AWS           []string
	Service       []string
	Federated     []string
	CanonicalUser []string
	// Wildcard is true when the principal was the bare "*" form.
	Wildcard bool
}

// Empty reports whether no principal was specified at all, which is the normal
// case for an identity policy.
func (p Principals) Empty() bool {
	return !p.Wildcard && len(p.AWS) == 0 && len(p.Service) == 0 &&
		len(p.Federated) == 0 && len(p.CanonicalUser) == 0
}

// Anonymous reports whether the statement is open to everyone: either the bare
// "*" principal or an explicit AWS principal of "*".
func (p Principals) Anonymous() bool {
	if p.Wildcard {
		return true
	}
	for _, arn := range p.AWS {
		if arn == "*" {
			return true
		}
	}
	return false
}

// All returns every principal identifier the statement names, across types.
func (p Principals) All() []string {
	out := make([]string, 0, len(p.AWS)+len(p.Service)+len(p.Federated)+len(p.CanonicalUser))
	out = append(out, p.AWS...)
	out = append(out, p.Service...)
	out = append(out, p.Federated...)
	out = append(out, p.CanonicalUser...)
	return out
}

// IsAllow reports whether the statement grants rather than denies.
func (s Statement) IsAllow() bool { return s.Effect == EffectAllow }

// HasWildcardResource reports whether the statement applies to every resource.
func (s Statement) HasWildcardResource() bool {
	for _, r := range s.Resources {
		if IsWildcard(r) {
			return true
		}
	}
	return false
}

// Conditioned reports whether the statement carries any condition. An
// unconditioned anonymous grant is materially more dangerous than one fenced by
// a source-VPC or org-ID condition, so callers must be able to tell them apart.
func (s Statement) Conditioned() bool { return len(s.Conditions) > 0 }

// AllowsAction reports whether an allow statement covers the given action,
// honoring wildcards and the NotAction inversion.
func (s Statement) AllowsAction(action string) bool {
	if !s.IsAllow() {
		return false
	}
	if len(s.NotActions) > 0 {
		return !MatchAny(s.NotActions, action)
	}
	return MatchAny(s.Actions, action)
}

// AllowedActions returns the union of action patterns across allow statements.
func (d Document) AllowedActions() []string {
	var out []string
	for _, s := range d.Statements {
		if s.IsAllow() {
			out = append(out, s.Actions...)
		}
	}
	return out
}

// AllowsAction reports whether any allow statement covers the action. Deny
// statements are deliberately not evaluated here: full deny resolution needs
// condition and policy-boundary context this type does not carry, so callers
// use this to find candidate grants and treat the result as an upper bound.
func (d Document) AllowsAction(action string) bool {
	for _, s := range d.Statements {
		if s.AllowsAction(action) {
			return true
		}
	}
	return false
}

// Parse decodes a policy document. IAM returns policy documents URL-encoded in
// some API responses and raw JSON in others, so both are accepted.
func Parse(raw string) (Document, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Document{}, fmt.Errorf("policy: empty document")
	}
	if trimmed[0] == '%' {
		decoded, err := url.QueryUnescape(trimmed)
		if err != nil {
			return Document{}, fmt.Errorf("policy: url-decode document: %w", err)
		}
		trimmed = strings.TrimSpace(decoded)
	}

	var wire documentWire
	if err := json.Unmarshal([]byte(trimmed), &wire); err != nil {
		return Document{}, fmt.Errorf("policy: decode document: %w", err)
	}

	doc := Document{
		Version:    wire.Version,
		ID:         wire.ID,
		Statements: make([]Statement, 0, len(wire.Statement)),
	}
	for _, s := range wire.Statement {
		doc.Statements = append(doc.Statements, Statement{
			SID:           s.SID,
			Effect:        normalizeEffect(s.Effect),
			Principals:    Principals(s.Principal),
			NotPrincipals: Principals(s.NotPrincipal),
			Actions:       s.Action,
			NotActions:    s.NotAction,
			Resources:     s.Resource,
			NotResources:  s.NotResource,
			Conditions:    convertConditions(s.Condition),
		})
	}
	return doc, nil
}

// convertConditions collapses the wire's string-or-array condition values into
// plain slices, leaving a nil map when the statement is unconditioned so that
// Conditioned() stays a cheap length check.
func convertConditions(in map[string]map[string]stringSet) map[string]map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]map[string][]string, len(in))
	for operator, kv := range in {
		inner := make(map[string][]string, len(kv))
		for key, values := range kv {
			inner[key] = values
		}
		out[operator] = inner
	}
	return out
}

func normalizeEffect(raw string) Effect {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "allow":
		return EffectAllow
	case "deny":
		return EffectDeny
	default:
		// An unrecognized effect must never be read as a grant.
		return EffectDeny
	}
}

type documentWire struct {
	Version   string          `json:"Version"`
	ID        string          `json:"Id"`
	Statement []statementWire `json:"Statement"`
}

// UnmarshalJSON accepts a single statement object as well as an array, which
// AWS permits and real-world policies use.
func (d *documentWire) UnmarshalJSON(b []byte) error {
	type alias struct {
		Version   string          `json:"Version"`
		ID        string          `json:"Id"`
		Statement json.RawMessage `json:"Statement"`
	}
	var a alias
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	d.Version = a.Version
	d.ID = a.ID
	if len(a.Statement) == 0 {
		return nil
	}
	if a.Statement[0] == '[' {
		return json.Unmarshal(a.Statement, &d.Statement)
	}
	var single statementWire
	if err := json.Unmarshal(a.Statement, &single); err != nil {
		return err
	}
	d.Statement = []statementWire{single}
	return nil
}

type statementWire struct {
	SID          string                          `json:"Sid"`
	Effect       string                          `json:"Effect"`
	Principal    principalWire                   `json:"Principal"`
	NotPrincipal principalWire                   `json:"NotPrincipal"`
	Action       stringList                      `json:"Action"`
	NotAction    stringList                      `json:"NotAction"`
	Resource     stringList                      `json:"Resource"`
	NotResource  stringList                      `json:"NotResource"`
	Condition    map[string]map[string]stringSet `json:"Condition"`
}

// stringList decodes AWS's "string or array of strings" idiom, tolerating the
// non-string scalars that appear in real policies. Condition values in
// AWS-managed policies are sometimes genuine JSON booleans or numbers
// (`{"Bool": {"aws:SecureTransport": false}}`), and a parser that only accepted
// strings rejected the whole document — losing every statement in it.
type stringList []string

func (l *stringList) UnmarshalJSON(b []byte) error {
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	if b[0] == '[' {
		var raw []json.RawMessage
		if err := json.Unmarshal(b, &raw); err != nil {
			return err
		}
		out := make([]string, 0, len(raw))
		for _, item := range raw {
			s, err := scalarToString(item)
			if err != nil {
				return err
			}
			out = append(out, s)
		}
		*l = out
		return nil
	}
	s, err := scalarToString(b)
	if err != nil {
		return err
	}
	*l = []string{s}
	return nil
}

// scalarToString renders a JSON scalar as the string form AWS's own console
// shows, so `false` and `"false"` compare equal downstream.
func scalarToString(b json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return "", errors.New("policy: empty scalar")
	}
	switch trimmed[0] {
	case '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", err
		}
		return s, nil
	case 't', 'f':
		var v bool
		if err := json.Unmarshal(trimmed, &v); err != nil {
			return "", err
		}
		return strconv.FormatBool(v), nil
	default:
		var n json.Number
		if err := json.Unmarshal(trimmed, &n); err != nil {
			return "", fmt.Errorf("policy: unsupported scalar %s", trimmed)
		}
		return n.String(), nil
	}
}

type stringSet = stringList

// principalWire decodes both the bare "*" string and the keyed object form.
type principalWire struct {
	AWS           []string
	Service       []string
	Federated     []string
	CanonicalUser []string
	Wildcard      bool
}

func (p *principalWire) UnmarshalJSON(b []byte) error {
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	if b[0] == '"' {
		var single string
		if err := json.Unmarshal(b, &single); err != nil {
			return err
		}
		if single == "*" {
			p.Wildcard = true
			return nil
		}
		p.AWS = []string{single}
		return nil
	}

	var keyed struct {
		AWS           stringList `json:"AWS"`
		Service       stringList `json:"Service"`
		Federated     stringList `json:"Federated"`
		CanonicalUser stringList `json:"CanonicalUser"`
	}
	if err := json.Unmarshal(b, &keyed); err != nil {
		return err
	}
	p.AWS = keyed.AWS
	p.Service = keyed.Service
	p.Federated = keyed.Federated
	p.CanonicalUser = keyed.CanonicalUser
	return nil
}
