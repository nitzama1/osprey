package iam

import (
	"context"
	"slices"
	"strconv"
	"strings"

	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/policy"
)

// wildcardOnly is the single-element action/resource list used when a statement
// expresses itself as NotAction or NotResource.
var wildcardOnly = [...]string{wildcard}

// serviceLinkedPath is the path prefix AWS reserves for service-linked roles.
const serviceLinkedPath = "/aws-service-role/"

// managedPolicy pairs a managed policy's metadata with its parsed default
// version. parsed is false when the document was unavailable or malformed; the
// node is still declared so a grant naming the policy ARN resolves to a policy
// node, but no grants are invented from it.
type managedPolicy struct {
	arn    string
	name   string
	detail *iamtypes.ManagedPolicyDetail
	doc    policy.Document
	parsed bool
}

// roleTrust is the assume-role side of a role: who its trust policy admits.
// Kept separately from the graph because deciding whether a principal holding
// "sts:AssumeRole on *" actually reaches a role is a set membership question,
// not a traversal.
type roleTrust struct {
	account   string
	aws       []string
	anonymous bool
}

// admits reports whether the trust policy lets principalARN assume the role,
// either by naming it, by naming its account (which delegates the decision to
// the principal's own identity policy), by matching it with a pattern, or by
// being unconstrained.
func (t *roleTrust) admits(principalARN string) bool {
	if t == nil {
		return false
	}
	if t.anonymous {
		return true
	}
	account := accountOf(principalARN)
	root := rootOf(principalARN)
	for _, peer := range t.aws {
		switch {
		case strings.EqualFold(peer, principalARN):
			return true
		case account != "" && peer == account:
			return true
		case root != "" && strings.EqualFold(peer, root):
			return true
		case hasWildcard(peer) && policy.Match(peer, principalARN):
			return true
		}
	}
	return false
}

// grantKey identifies one grants edge. Statements are aggregated onto it so a
// principal granted the same resource by three policies yields one edge whose
// action list is the union and whose provenance names all three.
type grantKey struct{ from, to string }

type grantAgg struct {
	actions      []string
	policies     []string
	viaGroups    []string
	notActions   []string
	notResources []string
	direct       bool
	hasDeny      bool
}

func addUnique(list []string, values ...string) []string {
	for _, v := range values {
		if v != "" && !slices.Contains(list, v) {
			list = append(list, v)
		}
	}
	return list
}

type builder struct {
	c *Collector
	g *graph.Graph
	d *details

	managed map[string]*managedPolicy
	groups  map[string]*iamtypes.GroupDetail
	trusts  map[string]*roleTrust
	// roleARNs is sorted so wildcard expansion emits edges in a stable order.
	roleARNs []string

	agg         map[grantKey]*grantAgg
	byPrincipal map[string][]grantKey
}

func newBuilder(c *Collector, g *graph.Graph, d *details) *builder {
	return &builder{
		c:           c,
		g:           g,
		d:           d,
		managed:     make(map[string]*managedPolicy, len(d.policies)),
		groups:      make(map[string]*iamtypes.GroupDetail, len(d.groups)),
		trusts:      make(map[string]*roleTrust, len(d.roles)),
		agg:         make(map[grantKey]*grantAgg),
		byPrincipal: make(map[string][]grantKey),
	}
}

// indexManagedPolicies parses every managed policy the listing returned, then
// resolves the ones it did not. AWS-managed policies are excluded from the
// listing by defaultFilter, and AdministratorAccess is an AWS-managed policy —
// leaving those attachments unresolved would drop the single most important
// grant in most accounts.
func (b *builder) indexManagedPolicies(ctx context.Context) {
	for i := range b.d.policies {
		detail := &b.d.policies[i]
		arn := deref(detail.Arn)
		if arn == "" {
			continue
		}
		b.managed[arn] = b.parseManaged(arn, deref(detail.PolicyName), detail, "iam:GetAccountAuthorizationDetails")
	}

	for _, attached := range b.unresolvedAttachments() {
		detail, ok := b.c.resolveManagedPolicy(ctx, attached.arn)
		if !ok {
			b.managed[attached.arn] = &managedPolicy{arn: attached.arn, name: attached.name}
			continue
		}
		b.managed[attached.arn] = b.parseManaged(attached.arn, attached.name, detail, "iam:GetPolicyVersion")
	}
}

type attachment struct{ arn, name string }

// unresolvedAttachments lists, in a stable order, the distinct managed policies
// principals reference but the authorization listing did not describe.
func (b *builder) unresolvedAttachments() []attachment {
	var out []attachment
	seen := make(map[string]struct{})
	consider := func(list []iamtypes.AttachedPolicy) {
		for _, ap := range list {
			arn := deref(ap.PolicyArn)
			if arn == "" {
				continue
			}
			if _, ok := b.managed[arn]; ok {
				continue
			}
			if _, ok := seen[arn]; ok {
				continue
			}
			seen[arn] = struct{}{}
			out = append(out, attachment{arn: arn, name: deref(ap.PolicyName)})
		}
	}
	for i := range b.d.users {
		consider(b.d.users[i].AttachedManagedPolicies)
	}
	for i := range b.d.roles {
		consider(b.d.roles[i].AttachedManagedPolicies)
	}
	for i := range b.d.groups {
		consider(b.d.groups[i].AttachedManagedPolicies)
	}
	slices.SortFunc(out, func(x, y attachment) int { return strings.Compare(x.arn, y.arn) })
	return out
}

func (b *builder) parseManaged(arn, name string, detail *iamtypes.ManagedPolicyDetail, origin string) *managedPolicy {
	m := &managedPolicy{arn: arn, name: name, detail: detail}
	if m.name == "" {
		m.name = deref(detail.PolicyName)
	}
	raw := defaultVersionDocument(detail)
	if raw == "" {
		b.c.warnf("%s: managed policy %s: no default version document returned", origin, arn)
		return m
	}
	doc, err := policy.Parse(raw)
	if err != nil {
		b.c.warnf("%s: managed policy %s: %v", origin, arn, err)
		return m
	}
	m.doc, m.parsed = doc, true
	return m
}

// defaultVersionDocument picks the version IAM would evaluate. The flag is
// authoritative; the ID comparison covers responses that carry one without the
// other.
func defaultVersionDocument(detail *iamtypes.ManagedPolicyDetail) string {
	want := deref(detail.DefaultVersionId)
	for i := range detail.PolicyVersionList {
		v := &detail.PolicyVersionList[i]
		if v.IsDefaultVersion || (want != "" && deref(v.VersionId) == want) {
			return deref(v.Document)
		}
	}
	return ""
}

func (b *builder) addPolicyNodes() {
	arns := make([]string, 0, len(b.managed))
	for arn := range b.managed {
		arns = append(arns, arn)
	}
	slices.Sort(arns)

	for _, arn := range arns {
		m := b.managed[arn]
		attrs := map[string]string{
			"aws_managed": strconv.FormatBool(accountOf(arn) == "aws"),
			"resolved":    strconv.FormatBool(m.parsed),
		}
		if m.detail != nil {
			setAttr(attrs, "path", deref(m.detail.Path))
			setAttr(attrs, "policy_id", deref(m.detail.PolicyId))
			setAttr(attrs, "default_version_id", deref(m.detail.DefaultVersionId))
			if m.detail.AttachmentCount != nil {
				attrs["attachment_count"] = strconv.FormatInt(int64(*m.detail.AttachmentCount), 10)
			}
			attrs["attachable"] = strconv.FormatBool(m.detail.IsAttachable)
		}
		name := m.name
		if name == "" {
			name = displayName(arn)
		}
		b.g.AddNode(graph.Node{
			ID:     arn,
			Kind:   graph.NodePolicy,
			Type:   TypeManagedPolicy,
			Name:   name,
			Region: Region,
			Attrs:  attrs,
		})
	}
}

func (b *builder) addGroups() {
	for i := range b.d.groups {
		gd := &b.d.groups[i]
		arn := deref(gd.Arn)
		name := deref(gd.GroupName)
		if arn == "" {
			b.c.warnf("iam:GetAccountAuthorizationDetails: group %q has no ARN, skipped", name)
			continue
		}
		if name != "" {
			b.groups[name] = gd
		}

		attrs := make(map[string]string, 2)
		setAttr(attrs, "path", deref(gd.Path))
		setAttr(attrs, "group_id", deref(gd.GroupId))
		b.g.AddNode(graph.Node{
			ID:     arn,
			Kind:   graph.NodePrincipal,
			Type:   TypeGroup,
			Name:   name,
			Region: Region,
			Attrs:  attrs,
		})

		b.attachManaged(arn, gd.AttachedManagedPolicies)
		b.addInline(arn, "group", gd.GroupPolicyList)
	}
}

func (b *builder) addRoles() {
	for i := range b.d.roles {
		rd := &b.d.roles[i]
		arn := deref(rd.Arn)
		name := deref(rd.RoleName)
		if arn == "" {
			b.c.warnf("iam:GetAccountAuthorizationDetails: role %q has no ARN, skipped", name)
			continue
		}
		path := deref(rd.Path)

		attrs := make(map[string]string, 6)
		setAttr(attrs, "path", path)
		setAttr(attrs, "role_id", deref(rd.RoleId))
		attrs["service_linked"] = strconv.FormatBool(strings.HasPrefix(path, serviceLinkedPath))
		if rd.PermissionsBoundary != nil {
			setAttr(attrs, "permissions_boundary", deref(rd.PermissionsBoundary.PermissionsBoundaryArn))
		}
		if rd.RoleLastUsed != nil {
			setAttr(attrs, "last_used_region", deref(rd.RoleLastUsed.Region))
		}
		profiles := instanceProfileARNs(rd.InstanceProfileList)
		if len(profiles) > 0 {
			attrs["instance_profiles"] = strings.Join(profiles, ",")
		}

		b.g.AddNode(graph.Node{
			ID:     arn,
			Kind:   graph.NodePrincipal,
			Type:   TypeRole,
			Name:   name,
			Region: Region,
			Attrs:  attrs,
		})

		b.roleARNs = append(b.roleARNs, arn)
		b.addTrustPolicy(arn, deref(rd.AssumeRolePolicyDocument))
		b.addInstanceProfiles(arn, rd.InstanceProfileList)
		b.attachManaged(arn, rd.AttachedManagedPolicies)
		b.addInline(arn, "role", rd.RolePolicyList)
	}
	slices.Sort(b.roleARNs)
}

func instanceProfileARNs(list []iamtypes.InstanceProfile) []string {
	var out []string
	for i := range list {
		if arn := deref(list[i].Arn); arn != "" {
			out = append(out, arn)
		}
	}
	slices.Sort(out)
	return out
}

// addInstanceProfiles records the profile as a resource that confers the role.
// A compute collector only learns an instance's profile ARN, never the role
// behind it, so without this hop the instance's effective identity is invisible.
func (b *builder) addInstanceProfiles(roleARN string, list []iamtypes.InstanceProfile) {
	for i := range list {
		ip := &list[i]
		arn := deref(ip.Arn)
		if arn == "" {
			continue
		}
		b.g.AddNode(graph.Node{
			ID:     arn,
			Kind:   graph.NodeResource,
			Type:   TypeInstanceProfile,
			Name:   deref(ip.InstanceProfileName),
			Region: Region,
			Attrs:  map[string]string{"path": deref(ip.Path)},
		})
		b.g.AddEdge(graph.Edge{
			From:  arn,
			To:    roleARN,
			Kind:  graph.EdgeCanAssume,
			Attrs: map[string]string{"via_instance_profile": "true"},
		})
	}
}

func (b *builder) addUsers(ctx context.Context) {
	for i := range b.d.users {
		ud := &b.d.users[i]
		arn := deref(ud.Arn)
		name := deref(ud.UserName)
		if arn == "" {
			b.c.warnf("iam:GetAccountAuthorizationDetails: user %q has no ARN, skipped", name)
			continue
		}

		attrs := make(map[string]string, 6)
		setAttr(attrs, "path", deref(ud.Path))
		setAttr(attrs, "user_id", deref(ud.UserId))
		if ud.PermissionsBoundary != nil {
			setAttr(attrs, "permissions_boundary", deref(ud.PermissionsBoundary.PermissionsBoundaryArn))
		}
		b.c.credentialState(ctx, name, attrs)

		memberships := b.groupARNs(arn, ud.GroupList)
		if len(memberships) > 0 {
			attrs["groups"] = strings.Join(memberships, ",")
		}

		b.g.AddNode(graph.Node{
			ID:     arn,
			Kind:   graph.NodePrincipal,
			Type:   TypeUser,
			Name:   name,
			Region: Region,
			Attrs:  attrs,
		})

		b.attachManaged(arn, ud.AttachedManagedPolicies)
		b.addInline(arn, "user", ud.UserPolicyList)
		for _, group := range memberships {
			b.materializeGroup(arn, group)
		}
	}
}

// groupARNs resolves the group names a user lists to group ARNs. IAM reports
// membership by name, so an unknown name means the group listing was
// incomplete — worth a warning, because the user's real permissions are wider
// than the graph will show.
func (b *builder) groupARNs(userARN string, names []string) []string {
	var out []string
	for _, name := range names {
		gd, ok := b.groups[name]
		if !ok {
			b.c.warnf("iam:GetAccountAuthorizationDetails: user %s belongs to group %q which was not returned; its grants are missing from the graph", userARN, name)
			continue
		}
		if arn := deref(gd.Arn); arn != "" {
			out = addUnique(out, arn)
		}
	}
	slices.Sort(out)
	return out
}

func (b *builder) attachManaged(principal string, attached []iamtypes.AttachedPolicy) {
	for _, ap := range attached {
		arn := deref(ap.PolicyArn)
		if arn == "" {
			continue
		}
		m := b.managed[arn]
		if m == nil || !m.parsed {
			continue
		}
		b.addDocument(principal, m.doc, arn)
	}
}

// addInline declares each inline policy as a policy node and folds its
// statements into the principal's grants. The node exists so a report can name
// where a grant came from; the grants edge points at the node through its
// "via_policy" attribute.
func (b *builder) addInline(principal, kind string, list []iamtypes.PolicyDetail) {
	for _, pd := range list {
		name := deref(pd.PolicyName)
		if name == "" {
			b.c.warnf("iam:GetAccountAuthorizationDetails: %s %s: inline policy with no name, skipped", kind, principal)
			continue
		}
		raw := deref(pd.PolicyDocument)
		if raw == "" {
			b.c.warnf("iam:GetAccountAuthorizationDetails: %s %s: inline policy %q has no document", kind, principal, name)
			continue
		}
		doc, err := policy.Parse(raw)
		if err != nil {
			b.c.warnf("iam:GetAccountAuthorizationDetails: %s %s: inline policy %q: %v", kind, principal, name, err)
			continue
		}
		id := principal + "/inline-policy/" + name
		b.g.AddNode(graph.Node{
			ID:     id,
			Kind:   graph.NodePolicy,
			Type:   TypeInlinePolicy,
			Name:   name,
			Region: Region,
			Attrs:  map[string]string{"inline": "true", "principal": principal},
		})
		b.addDocument(principal, doc, id)
	}
}

// addDocument folds one identity policy document into the principal's grant
// aggregates. Deny statements produce no edges; they only mark the grants this
// document did produce as an upper bound.
func (b *builder) addDocument(from string, doc policy.Document, source string) {
	hasDeny := false
	for i := range doc.Statements {
		if !doc.Statements[i].IsAllow() {
			hasDeny = true
			break
		}
	}

	for i := range doc.Statements {
		s := &doc.Statements[i]
		if !s.IsAllow() {
			continue
		}

		actions, notActions := s.Actions, []string(nil)
		if len(actions) == 0 {
			if len(s.NotActions) == 0 {
				continue
			}
			// Allow-with-NotAction permits everything except the listed
			// patterns. The edge carries the upper bound and names the
			// exclusions so a consumer can narrow it rather than guess.
			actions, notActions = wildcardOnly[:], s.NotActions
		}

		resources, notResources := s.Resources, []string(nil)
		if len(resources) == 0 {
			if len(s.NotResources) == 0 {
				// An identity statement that names no resource at all grants
				// nothing; inventing "*" here would fabricate an admin edge.
				continue
			}
			resources, notResources = wildcardOnly[:], s.NotResources
		}

		for _, resource := range resources {
			if resource == "" {
				continue
			}
			a := b.ensure(from, resource)
			a.direct = true
			a.hasDeny = a.hasDeny || hasDeny
			a.actions = addUnique(a.actions, actions...)
			a.policies = addUnique(a.policies, source)
			a.notActions = addUnique(a.notActions, notActions...)
			a.notResources = addUnique(a.notResources, notResources...)
		}
	}
}

func (b *builder) ensure(from, to string) *grantAgg {
	key := grantKey{from: from, to: to}
	if a, ok := b.agg[key]; ok {
		return a
	}
	a := &grantAgg{}
	b.agg[key] = a
	b.byPrincipal[from] = append(b.byPrincipal[from], key)
	return a
}

// materializeGroup copies a group's grants onto a member user. See the package
// comment: the escalation detector reads only a principal's direct out-grants,
// so a membership indirection the graph does not flatten is a permission the
// analysis cannot see.
func (b *builder) materializeGroup(user, group string) {
	for _, key := range b.byPrincipal[group] {
		src := b.agg[key]
		dst := b.ensure(user, key.to)
		dst.hasDeny = dst.hasDeny || src.hasDeny
		dst.actions = addUnique(dst.actions, src.actions...)
		dst.policies = addUnique(dst.policies, src.policies...)
		dst.notActions = addUnique(dst.notActions, src.notActions...)
		dst.notResources = addUnique(dst.notResources, src.notResources...)
		dst.viaGroups = addUnique(dst.viaGroups, group)
	}
}

// flushGrants writes the aggregated grants into the graph in sorted key order,
// so the graph's insertion-ordered adjacency — which the escalation detector
// relies on for deterministic output — does not depend on map iteration.
func (b *builder) flushGrants() {
	keys := make([]grantKey, 0, len(b.agg))
	for key := range b.agg {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(x, y grantKey) int {
		if c := strings.Compare(x.from, y.from); c != 0 {
			return c
		}
		return strings.Compare(x.to, y.to)
	})

	// AddEdge deep-copies Actions and Attrs, so one scratch map serves every
	// edge instead of allocating a map per grant.
	attrs := make(map[string]string, 5)
	for _, key := range keys {
		a := b.agg[key]
		if len(a.actions) == 0 {
			continue
		}
		clear(attrs)
		if a.hasDeny {
			attrs["has_deny"] = "true"
		}
		if len(a.policies) > 0 {
			attrs["via_policy"] = strings.Join(a.policies, ",")
		}
		if !a.direct && len(a.viaGroups) > 0 {
			attrs["via_group"] = strings.Join(a.viaGroups, ",")
		}
		if len(a.notActions) > 0 {
			attrs["not_action"] = strings.Join(a.notActions, ",")
		}
		if len(a.notResources) > 0 {
			attrs["not_resource"] = strings.Join(a.notResources, ",")
		}
		b.g.AddEdge(graph.Edge{
			From:    key.from,
			To:      key.to,
			Kind:    graph.EdgeGrants,
			Actions: a.actions,
			Attrs:   attrs,
		})
	}
}

// addTrustPolicy turns a role's assume-role policy into trusts edges, plus the
// inverse can-assume edge wherever the trust names a concrete AWS principal.
func (b *builder) addTrustPolicy(roleARN, raw string) {
	trust := &roleTrust{account: accountOf(roleARN)}
	b.trusts[roleARN] = trust

	if raw == "" {
		b.c.warnf("iam:GetAccountAuthorizationDetails: role %s: no trust policy document returned", roleARN)
		return
	}
	doc, err := policy.Parse(raw)
	if err != nil {
		b.c.warnf("iam:GetAccountAuthorizationDetails: role %s trust policy: %v", roleARN, err)
		return
	}

	for i := range doc.Statements {
		s := &doc.Statements[i]
		if !s.IsAllow() || !allowsAssume(s) {
			continue
		}
		// Only plain sts:AssumeRole gives an AWS principal a usable inverse
		// edge; the SAML and web-identity variants are federation entry
		// points, not something an account principal calls.
		inverse := s.AllowsAction(actionAssumeRole)

		if s.Principals.Wildcard {
			b.addAnonymousTrust(roleARN)
		}
		for _, peer := range s.Principals.AWS {
			if peer == wildcard {
				trust.anonymous = true
				b.addAnonymousTrust(roleARN)
				continue
			}
			trust.aws = addUnique(trust.aws, peer)
			b.addTrustPeer(roleARN, peer, "aws", inverse)
		}
		for _, peer := range s.Principals.Service {
			b.addTrustPeer(roleARN, peer, "service", false)
		}
		for _, peer := range s.Principals.Federated {
			b.addTrustPeer(roleARN, peer, "federated", false)
		}
		for _, peer := range s.Principals.CanonicalUser {
			b.addTrustPeer(roleARN, peer, "canonical-user", false)
		}
	}
}

func (b *builder) addAnonymousTrust(roleARN string) {
	if t := b.trusts[roleARN]; t != nil {
		t.anonymous = true
	}
	b.g.AddNode(graph.Node{
		ID:     AnonymousPrincipal,
		Kind:   graph.NodePrincipal,
		Name:   "anonymous",
		Region: Region,
		Attrs:  map[string]string{"anonymous": "true"},
	})
	// No inverse can-assume edge: "*" is not a principal, and an edge out of it
	// would let traversal start from a caller that does not exist.
	b.g.AddEdge(graph.Edge{
		From:  roleARN,
		To:    AnonymousPrincipal,
		Kind:  graph.EdgeTrusts,
		Attrs: map[string]string{"anonymous": "true"},
	})
}

func (b *builder) addTrustPeer(roleARN, peer, kind string, inverse bool) {
	if peer == "" {
		return
	}
	pattern := hasWildcard(peer)

	attrs := map[string]string{"principal_type": kind}
	if pattern {
		attrs["wildcard"] = "true"
	}
	if kind == "aws" {
		if account := accountOf(peer); account != "" {
			if self := b.trusts[roleARN]; self != nil && self.account != "" {
				attrs["external"] = strconv.FormatBool(account != self.account)
			}
		}
	}

	if !pattern {
		// Declaring the peer keeps a cross-account or service principal from
		// existing only as an untyped edge endpoint. AddNode merges, so a peer
		// that is also a role in this account keeps its own richer node.
		b.g.AddNode(graph.Node{
			ID:     peer,
			Kind:   graph.NodePrincipal,
			Name:   displayName(peer),
			Region: Region,
			Attrs:  map[string]string{"principal_type": kind},
		})
	}
	b.g.AddEdge(graph.Edge{From: roleARN, To: peer, Kind: graph.EdgeTrusts, Attrs: attrs})

	// A pattern names no single caller, so there is nothing to draw an edge
	// from; the wildcard attribute above is how that fact is recorded.
	if inverse && kind == "aws" && !pattern && peer != roleARN {
		b.g.AddEdge(graph.Edge{
			From:  peer,
			To:    roleARN,
			Kind:  graph.EdgeCanAssume,
			Attrs: map[string]string{"via_trust_policy": "true"},
		})
	}
}

func allowsAssume(s *policy.Statement) bool {
	for _, action := range assumeActions {
		if s.AllowsAction(action) {
			return true
		}
	}
	return false
}

// linkAssumeGrants turns "this principal may call sts:AssumeRole on X" into
// can-assume edges.
//
// A grant alone is not reachability: assuming a role needs the identity policy
// and the role's trust policy to agree. Expanding a wildcard grant against
// every role in the account without checking trust would manufacture thousands
// of edges that no caller could ever traverse, so same-account targets are
// filtered by the trust index. Targets this account cannot see — a role in
// another account — are emitted with unverified_trust set, because the grant is
// real evidence and the missing half is genuinely unknown rather than absent.
func (b *builder) linkAssumeGrants() {
	holders := make([]string, 0, len(b.d.users)+len(b.d.roles))
	for i := range b.d.users {
		if arn := deref(b.d.users[i].Arn); arn != "" {
			holders = append(holders, arn)
		}
	}
	holders = append(holders, b.roleARNs...)

	var targets []string
	for _, holder := range holders {
		targets = targets[:0]
		for e := range b.g.OutKind(holder, graph.EdgeGrants) {
			if policy.MatchAny(e.Actions, actionAssumeRole) {
				targets = append(targets, e.To)
			}
		}
		for _, target := range targets {
			b.linkAssumeTarget(holder, target)
		}
	}
}

func (b *builder) linkAssumeTarget(holder, target string) {
	if !hasWildcard(target) {
		switch trust, known := b.trusts[target]; {
		case known:
			if target != holder && trust.admits(holder) {
				b.addCanAssume(holder, target, false)
			}
		case isRoleARN(target):
			b.addCanAssume(holder, target, true)
		}
		return
	}
	for _, roleARN := range b.roleARNs {
		if roleARN == holder || !policy.Match(target, roleARN) {
			continue
		}
		if b.trusts[roleARN].admits(holder) {
			b.addCanAssume(holder, roleARN, false)
		}
	}
}

func (b *builder) addCanAssume(from, to string, unverified bool) {
	attrs := map[string]string{"via_grant": "true"}
	if unverified {
		// The target's trust policy lives in another account, so whether the
		// assumption succeeds cannot be decided from this account's data.
		attrs["unverified_trust"] = "true"
	}
	b.g.AddEdge(graph.Edge{From: from, To: to, Kind: graph.EdgeCanAssume, Attrs: attrs})
}
