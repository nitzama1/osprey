// Package iam collects the AWS identity graph — users, roles, groups, managed
// and inline policies, and the trust relationships between them — from the IAM
// management plane and writes it into the osprey property graph.
//
// Everything here is a read-only config-plane call. Nothing in this package
// creates, modifies or deletes a cloud resource, and nothing reads workload or
// block-storage contents (docs/04-legal-guardrails.md §1).
//
// # What lands in the graph
//
//   - Users, roles and groups become graph.NodePrincipal, keyed by ARN.
//   - Managed and inline policies become graph.NodePolicy. Inline policies have
//     no ARN, so they get the synthetic ID "<principal-arn>/inline-policy/<name>";
//     grants edges name their provenance in the "via_policy" attribute.
//   - Instance profiles become graph.NodeResource with a can-assume edge to the
//     role they confer, so a compute resource that only knows its instance
//     profile ARN still reaches the role through the graph.
//   - Every allow statement of every identity policy becomes a grants edge from
//     the principal to each resource pattern the statement names, with the
//     statement's action patterns carried verbatim in Edge.Actions.
//   - Every role trust policy becomes trusts edges from the role to the
//     principals it names, plus the inverse can-assume edge when the trust
//     names a concrete AWS principal.
//   - An sts:AssumeRole grant becomes a can-assume edge to every role the
//     resource pattern selects whose trust policy also admits the grant holder.
//
// # Grants are an upper bound
//
// Deny statements are never modeled as edges: resolving a deny needs condition,
// SCP and permissions-boundary context this graph does not carry. When a policy
// document that produced a grant also contained a deny, the edge is stamped
// Attrs["has_deny"]="true" so consumers know the grant is an upper bound rather
// than an effective permission. Permissions boundaries are recorded on the
// principal node for the same reason.
//
// # Group membership
//
// A group's grants are materialized onto each member user as ordinary grants
// edges stamped Attrs["via_group"]. This is deliberate rather than a
// convenience: the privilege-escalation detector reads a principal's
// permissions from its direct out-grants only (internal/privesc walks exactly
// the can-assume and grants edge kinds, and never dereferences a membership
// hop), so a user whose admin rights come from a group would otherwise look
// unprivileged. The group itself is kept as a principal node with its own
// grants so a report can still say where the permission is defined.
package iam

import (
	"context"
	"fmt"
	"strings"

	awsiam "github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/nitzama1/osprey/internal/graph"
)

// CloudFormation-style resource types stamped on Node.Type.
const (
	TypeUser            = "AWS::IAM::User"
	TypeRole            = "AWS::IAM::Role"
	TypeGroup           = "AWS::IAM::Group"
	TypeManagedPolicy   = "AWS::IAM::ManagedPolicy"
	TypeInlinePolicy    = "AWS::IAM::Policy"
	TypeInstanceProfile = "AWS::IAM::InstanceProfile"
)

// AnonymousPrincipal is the node a role points at when its trust policy names
// an unconstrained principal. A wildcard trust must be visible as a distinct
// fact — the literal "*" cannot be a graph source, because glob matching cannot
// tell "the pattern that matches everything" from "a principal named *".
const AnonymousPrincipal = "principal:anonymous"

// Region recorded on every IAM node. IAM is a global service; its ARNs carry an
// empty region field, and saying so explicitly beats an empty string that could
// equally mean "the collector did not know".
const Region = "global"

// wildcard is the IAM "all" element, and the graph node every unrestricted
// grant points at.
const wildcard = "*"

// actionAssumeRole is the action that turns a grant into a can-assume edge.
const actionAssumeRole = "sts:AssumeRole"

// assumeActions are the trust-policy actions that permit assuming a role. A
// trust statement that allows none of them (sts:TagSession alone, say) does not
// make the named principal able to assume the role, so it produces no edge.
var assumeActions = [...]string{
	actionAssumeRole,
	"sts:AssumeRoleWithSAML",
	"sts:AssumeRoleWithWebIdentity",
}

// defaultFilter is what Collect asks GetAccountAuthorizationDetails for. AWS
// managed policies are deliberately excluded: requesting them returns every
// managed policy AWS publishes, most of which are attached to nothing. The
// handful that are actually attached are resolved individually instead, which
// is two small calls per distinct policy rather than a multi-megabyte listing.
var defaultFilter = [...]iamtypes.EntityType{
	iamtypes.EntityTypeUser,
	iamtypes.EntityTypeRole,
	iamtypes.EntityTypeGroup,
	iamtypes.EntityTypeLocalManagedPolicy,
}

// API is the slice of the IAM client this collector uses. Every method is
// read-only. *iam.Client satisfies it; tests supply a fake.
type API interface {
	GetAccountAuthorizationDetails(ctx context.Context, in *awsiam.GetAccountAuthorizationDetailsInput, opts ...func(*awsiam.Options)) (*awsiam.GetAccountAuthorizationDetailsOutput, error)
	GetPolicy(ctx context.Context, in *awsiam.GetPolicyInput, opts ...func(*awsiam.Options)) (*awsiam.GetPolicyOutput, error)
	GetPolicyVersion(ctx context.Context, in *awsiam.GetPolicyVersionInput, opts ...func(*awsiam.Options)) (*awsiam.GetPolicyVersionOutput, error)
	ListAccessKeys(ctx context.Context, in *awsiam.ListAccessKeysInput, opts ...func(*awsiam.Options)) (*awsiam.ListAccessKeysOutput, error)
	ListMFADevices(ctx context.Context, in *awsiam.ListMFADevicesInput, opts ...func(*awsiam.Options)) (*awsiam.ListMFADevicesOutput, error)
}

// Collector builds the identity graph. It is single-use per scan and not safe
// for concurrent use.
type Collector struct {
	// API is the IAM client. Required.
	API API
	// Filter overrides the entity types requested from
	// GetAccountAuthorizationDetails. Zero value means defaultFilter.
	Filter []iamtypes.EntityType

	warnings []string
}

// New returns a collector reading through api.
func New(api API) *Collector { return &Collector{API: api} }

// Warnings returns the per-object failures collected during the last Collect,
// each prefixed with the API operation that produced it. A non-empty result
// means the graph is incomplete but usable: the caller marks the scan partial
// rather than discarding an otherwise good account read.
func (c *Collector) Warnings() []string { return c.warnings }

func (c *Collector) warnf(format string, args ...any) {
	c.warnings = append(c.warnings, fmt.Sprintf(format, args...))
}

// Collect reads the account's identity configuration and writes it into g.
//
// The returned error is reserved for total failure — the first page of
// GetAccountAuthorizationDetails being refused, which means no credentials or
// no permission and therefore no graph at all. Everything narrower (a page that
// fails partway through pagination, a policy document that will not parse, a
// per-user credential lookup that is denied) is reported through Warnings and
// does not abort the collection.
func (c *Collector) Collect(ctx context.Context, g *graph.Graph) error {
	if c.API == nil {
		return fmt.Errorf("iam: collector has no API client")
	}
	if g == nil {
		return fmt.Errorf("iam: collector has no graph")
	}
	c.warnings = nil

	d, err := c.fetchDetails(ctx)
	if err != nil {
		return err
	}

	b := newBuilder(c, g, d)
	b.indexManagedPolicies(ctx)
	b.addPolicyNodes()
	b.addGroups()
	b.addRoles()
	b.addUsers(ctx)
	b.flushGrants()
	b.linkAssumeGrants()
	return nil
}

// deref reads an optional AWS string field.
func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// hasWildcard reports whether an ARN-shaped string is a pattern rather than a
// literal identifier. Patterns can be trusted and matched, but they can never
// be the source of an edge: there is no such principal.
func hasWildcard(s string) bool {
	return strings.ContainsAny(s, "*?")
}

// accountOf extracts the account field from an ARN, or recognizes a bare
// 12-digit account ID.
func accountOf(s string) string {
	if strings.HasPrefix(s, "arn:") {
		parts := strings.SplitN(s, ":", 6)
		if len(parts) < 5 {
			return ""
		}
		return parts[4]
	}
	if isAccountID(s) {
		return s
	}
	return ""
}

// rootOf returns the account-root principal ARN for an ARN, preserving the
// partition so aws-us-gov and aws-cn ARNs are handled correctly.
func rootOf(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" || parts[4] == "" {
		return ""
	}
	return "arn:" + parts[1] + ":iam::" + parts[4] + ":root"
}

func isAccountID(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isRoleARN reports whether an identifier names an IAM role. Used to decide
// whether a grant on an ARN this account cannot see is still worth an edge.
func isRoleARN(s string) bool {
	return strings.HasPrefix(s, "arn:") &&
		strings.Contains(s, ":iam:") &&
		strings.Contains(s, ":role/")
}

// displayName is the trailing segment of an ARN, or the identifier itself for
// non-ARN principals such as service names.
func displayName(id string) string {
	if i := strings.LastIndexByte(id, '/'); i >= 0 && i+1 < len(id) {
		return id[i+1:]
	}
	if strings.HasPrefix(id, "arn:") {
		if i := strings.LastIndexByte(id, ':'); i >= 0 && i+1 < len(id) {
			return id[i+1:]
		}
	}
	return id
}

// setAttr writes a non-empty value, keeping node attribute maps free of keys
// whose value carries no information. Rules cannot distinguish an absent
// attribute from a false one, so a blank attribute is worse than no attribute.
func setAttr(attrs map[string]string, key, value string) {
	if value == "" {
		return
	}
	attrs[key] = value
}
