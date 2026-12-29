package iam

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	awsiam "github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/nitzama1/osprey/internal/graph"
	"github.com/nitzama1/osprey/internal/privesc"
)

const (
	account   = "111122223333"
	aliceARN  = "arn:aws:iam::" + account + ":user/alice"
	bobARN    = "arn:aws:iam::" + account + ":user/bob"
	rootARN   = "arn:aws:iam::" + account + ":root"
	deployARN = "arn:aws:iam::" + account + ":role/Deployer"
	lockedARN = "arn:aws:iam::" + account + ":role/Locked"
	openARN   = "arn:aws:iam::" + account + ":role/Open"
	devsARN   = "arn:aws:iam::" + account + ":group/Developers"
	s3PolARN  = "arn:aws:iam::" + account + ":policy/CorpS3"
	adminARN  = "arn:aws:iam::aws:policy/AdministratorAccess"
	foreignRl = "arn:aws:iam::999988887777:role/Vendor"
)

// --- fixtures -------------------------------------------------------------

const (
	passRoleDoc = `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":["iam:PassRole","ec2:RunInstances"],"Resource":"*"}]}`

	denyDoc = `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"},
		{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"*"}]}`

	assumeAnyDoc = `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}]}`

	corpS3Doc = `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::corp"}]}`

	adminDoc = `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`

	trustAliceDoc = `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole",
		"Principal":{"AWS":"` + aliceARN + `"}}]}`

	trustRootDoc = `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole",
		"Principal":{"AWS":"` + rootARN + `"}}]}`

	trustBobDoc = `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole",
		"Principal":{"AWS":"` + bobARN + `"}}]}`

	trustAnonDoc = `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":"*"}]}`

	trustAnonAWSDoc = `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole",
		"Principal":{"AWS":"*"}}]}`

	trustExternalDoc = `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole",
		"Principal":{"AWS":"arn:aws:iam::999988887777:root"}}]}`

	trustServiceDoc = `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole",
		"Principal":{"Service":"ec2.amazonaws.com"}}]}`

	trustPatternDoc = `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole",
		"Principal":{"AWS":"arn:aws:iam::` + account + `:role/*"}}]}`

	notActionDoc = `{"Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}`

	malformedDoc = `{not json at all`
)

// urlEncoded is the shape IAM actually returns policy documents in.
func urlEncoded(doc string) string { return url.QueryEscape(doc) }

// --- fake client ----------------------------------------------------------

type fakeAPI struct {
	pages []*awsiam.GetAccountAuthorizationDetailsOutput
	// pageErr[i] fails the i-th GetAccountAuthorizationDetails call.
	pageErr map[int]error

	// managed holds policies resolved individually (AWS-managed attachments).
	managed map[string]string

	mfa  map[string][]iamtypes.MFADevice
	keys map[string][]iamtypes.AccessKeyMetadata

	detailCalls []string
	policyCalls []string
}

var errDenied = errors.New("AccessDenied")

func (f *fakeAPI) GetAccountAuthorizationDetails(_ context.Context, in *awsiam.GetAccountAuthorizationDetailsInput, _ ...func(*awsiam.Options)) (*awsiam.GetAccountAuthorizationDetailsOutput, error) {
	idx := len(f.detailCalls)
	f.detailCalls = append(f.detailCalls, deref(in.Marker))
	if err, ok := f.pageErr[idx]; ok {
		return nil, err
	}
	if idx >= len(f.pages) {
		return &awsiam.GetAccountAuthorizationDetailsOutput{}, nil
	}
	out := *f.pages[idx]
	if idx+1 < len(f.pages) || f.pageErr[idx+1] != nil {
		marker := "page-" + string(rune('1'+idx))
		out.IsTruncated = true
		out.Marker = &marker
	}
	return &out, nil
}

func (f *fakeAPI) GetPolicy(_ context.Context, in *awsiam.GetPolicyInput, _ ...func(*awsiam.Options)) (*awsiam.GetPolicyOutput, error) {
	arn := deref(in.PolicyArn)
	f.policyCalls = append(f.policyCalls, arn)
	if _, ok := f.managed[arn]; !ok {
		return nil, errDenied
	}
	version, name := "v1", displayName(arn)
	return &awsiam.GetPolicyOutput{Policy: &iamtypes.Policy{
		Arn: &arn, PolicyName: &name, DefaultVersionId: &version, IsAttachable: true,
	}}, nil
}

func (f *fakeAPI) GetPolicyVersion(_ context.Context, in *awsiam.GetPolicyVersionInput, _ ...func(*awsiam.Options)) (*awsiam.GetPolicyVersionOutput, error) {
	doc, ok := f.managed[deref(in.PolicyArn)]
	if !ok {
		return nil, errDenied
	}
	return &awsiam.GetPolicyVersionOutput{PolicyVersion: &iamtypes.PolicyVersion{
		Document: &doc, IsDefaultVersion: true, VersionId: in.VersionId,
	}}, nil
}

func (f *fakeAPI) ListAccessKeys(_ context.Context, in *awsiam.ListAccessKeysInput, _ ...func(*awsiam.Options)) (*awsiam.ListAccessKeysOutput, error) {
	return &awsiam.ListAccessKeysOutput{AccessKeyMetadata: f.keys[deref(in.UserName)]}, nil
}

func (f *fakeAPI) ListMFADevices(_ context.Context, in *awsiam.ListMFADevicesInput, _ ...func(*awsiam.Options)) (*awsiam.ListMFADevicesOutput, error) {
	return &awsiam.ListMFADevicesOutput{MFADevices: f.mfa[deref(in.UserName)]}, nil
}

// --- fixture builders -----------------------------------------------------

func user(arn, name string, opts ...func(*iamtypes.UserDetail)) iamtypes.UserDetail {
	u := iamtypes.UserDetail{Arn: new(arn), UserName: new(name), Path: new("/")}
	for _, o := range opts {
		o(&u)
	}
	return u
}

func inline(name, doc string) iamtypes.PolicyDetail {
	return iamtypes.PolicyDetail{PolicyName: new(name), PolicyDocument: new(doc)}
}

func attached(arn string) iamtypes.AttachedPolicy {
	return iamtypes.AttachedPolicy{PolicyArn: new(arn), PolicyName: new(displayName(arn))}
}

func role(arn, name, trust string, opts ...func(*iamtypes.RoleDetail)) iamtypes.RoleDetail {
	r := iamtypes.RoleDetail{
		Arn: new(arn), RoleName: new(name), Path: new("/"),
		AssumeRolePolicyDocument: new(trust),
	}
	for _, o := range opts {
		o(&r)
	}
	return r
}

func group(arn, name string, opts ...func(*iamtypes.GroupDetail)) iamtypes.GroupDetail {
	g := iamtypes.GroupDetail{Arn: new(arn), GroupName: new(name), Path: new("/")}
	for _, o := range opts {
		o(&g)
	}
	return g
}

func managedPolicyDetail(arn, name, doc string) iamtypes.ManagedPolicyDetail {
	return iamtypes.ManagedPolicyDetail{
		Arn: new(arn), PolicyName: new(name), Path: new("/"),
		DefaultVersionId: new("v1"),
		PolicyVersionList: []iamtypes.PolicyVersion{
			{Document: new("{}"), VersionId: new("v0")},
			{Document: new(doc), VersionId: new("v1"), IsDefaultVersion: true},
		},
	}
}

// --- assertions -----------------------------------------------------------

type wantEdge struct {
	from, to string
	kind     graph.EdgeKind
	actions  []string
	attrs    map[string]string
}

func findEdge(g *graph.Graph, from, to string, kind graph.EdgeKind) (graph.Edge, bool) {
	for e := range g.OutKind(from, kind) {
		if e.To == to {
			return e, true
		}
	}
	return graph.Edge{}, false
}

func (w wantEdge) check(t *testing.T, g *graph.Graph) {
	t.Helper()
	e, ok := findEdge(g, w.from, w.to, w.kind)
	if !ok {
		t.Errorf("missing %s edge %s -> %s", w.kind, w.from, w.to)
		return
	}
	if w.actions != nil && !slices.Equal(e.Actions, w.actions) {
		t.Errorf("%s edge %s -> %s: actions = %q, want %q", w.kind, w.from, w.to, e.Actions, w.actions)
	}
	for k, v := range w.attrs {
		if got := e.Attrs[k]; got != v {
			t.Errorf("%s edge %s -> %s: attr %q = %q, want %q", w.kind, w.from, w.to, k, got, v)
		}
	}
}

func run(t *testing.T, api *fakeAPI) (*graph.Graph, *Collector) {
	t.Helper()
	g := graph.New()
	c := New(api)
	if err := c.Collect(context.Background(), g); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	return g, c
}

func hasWarning(warnings []string, substr string) bool {
	for _, w := range warnings {
		if strings.Contains(w, substr) {
			return true
		}
	}
	return false
}

// --- tests ----------------------------------------------------------------

// Pagination is the correctness property that silently degrades: a collector
// that stops after page one reports a fraction of the account and every
// downstream "nothing found" becomes a false negative.
func TestCollectReadsEveryPage(t *testing.T) {
	api := &fakeAPI{pages: []*awsiam.GetAccountAuthorizationDetailsOutput{
		{UserDetailList: []iamtypes.UserDetail{
			user(aliceARN, "alice", func(u *iamtypes.UserDetail) {
				u.UserPolicyList = []iamtypes.PolicyDetail{inline("pass", passRoleDoc)}
			}),
		}},
		{RoleDetailList: []iamtypes.RoleDetail{role(deployARN, "Deployer", trustAliceDoc)}},
		{UserDetailList: []iamtypes.UserDetail{user(bobARN, "bob")}},
	}}

	g, c := run(t, api)

	if len(c.Warnings()) != 0 {
		t.Fatalf("unexpected warnings: %q", c.Warnings())
	}
	for _, id := range []string{aliceARN, deployARN, bobARN} {
		if _, ok := g.Node(id); !ok {
			t.Errorf("node %s missing; pagination stopped early", id)
		}
	}
	wantMarkers := []string{"", "page-1", "page-2"}
	if !slices.Equal(api.detailCalls, wantMarkers) {
		t.Errorf("markers = %q, want %q", api.detailCalls, wantMarkers)
	}
}

// A page failing partway through is partial, not fatal: the pages already read
// are real facts and discarding them would throw away a good account scan.
func TestCollectPartialPaginationWarnsAndKeepsEarlierPages(t *testing.T) {
	api := &fakeAPI{
		pages: []*awsiam.GetAccountAuthorizationDetailsOutput{
			{UserDetailList: []iamtypes.UserDetail{user(aliceARN, "alice")}},
		},
		pageErr: map[int]error{1: errDenied},
	}

	g, c := run(t, api)

	if _, ok := g.Node(aliceARN); !ok {
		t.Error("page-one user was discarded when page two failed")
	}
	if !hasWarning(c.Warnings(), "iam:GetAccountAuthorizationDetails: page 2") {
		t.Errorf("warnings = %q, want a page-2 warning", c.Warnings())
	}
}

// The first page failing means there is no graph at all — that is a real error.
func TestCollectFirstPageFailureIsFatal(t *testing.T) {
	api := &fakeAPI{pageErr: map[int]error{0: errDenied}}
	if err := New(api).Collect(context.Background(), graph.New()); !errors.Is(err, errDenied) {
		t.Fatalf("Collect error = %v, want %v", err, errDenied)
	}
}

func TestCollectTrustPolicyEdges(t *testing.T) {
	tests := []struct {
		name       string
		trust      string
		wantEdges  []wantEdge
		wantAbsent []wantEdge
	}{
		{
			name:  "concrete user trust yields trusts plus inverse can-assume",
			trust: trustAliceDoc,
			wantEdges: []wantEdge{
				{from: deployARN, to: aliceARN, kind: graph.EdgeTrusts,
					attrs: map[string]string{"principal_type": "aws", "external": "false"}},
				{from: aliceARN, to: deployARN, kind: graph.EdgeCanAssume,
					attrs: map[string]string{"via_trust_policy": "true"}},
			},
		},
		{
			name:  "cross-account trust is marked external",
			trust: trustExternalDoc,
			wantEdges: []wantEdge{
				{from: deployARN, to: "arn:aws:iam::999988887777:root", kind: graph.EdgeTrusts,
					attrs: map[string]string{"external": "true"}},
			},
		},
		{
			name:  "bare wildcard principal becomes the anonymous sentinel",
			trust: trustAnonDoc,
			wantEdges: []wantEdge{
				{from: deployARN, to: AnonymousPrincipal, kind: graph.EdgeTrusts,
					attrs: map[string]string{"anonymous": "true"}},
			},
			wantAbsent: []wantEdge{
				{from: wildcard, to: deployARN, kind: graph.EdgeCanAssume},
				{from: AnonymousPrincipal, to: deployARN, kind: graph.EdgeCanAssume},
			},
		},
		{
			name:  `AWS:"*" principal becomes the anonymous sentinel too`,
			trust: trustAnonAWSDoc,
			wantEdges: []wantEdge{
				{from: deployARN, to: AnonymousPrincipal, kind: graph.EdgeTrusts,
					attrs: map[string]string{"anonymous": "true"}},
			},
			wantAbsent: []wantEdge{
				{from: wildcard, to: deployARN, kind: graph.EdgeCanAssume},
			},
		},
		{
			name:  "service principal is trusted but cannot assume",
			trust: trustServiceDoc,
			wantEdges: []wantEdge{
				{from: deployARN, to: "ec2.amazonaws.com", kind: graph.EdgeTrusts,
					attrs: map[string]string{"principal_type": "service"}},
			},
			wantAbsent: []wantEdge{
				{from: "ec2.amazonaws.com", to: deployARN, kind: graph.EdgeCanAssume},
			},
		},
		{
			name:  "pattern principal is recorded but produces no caller edge",
			trust: trustPatternDoc,
			wantEdges: []wantEdge{
				{from: deployARN, to: "arn:aws:iam::" + account + ":role/*", kind: graph.EdgeTrusts,
					attrs: map[string]string{"wildcard": "true"}},
			},
			wantAbsent: []wantEdge{
				{from: "arn:aws:iam::" + account + ":role/*", to: deployARN, kind: graph.EdgeCanAssume},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeAPI{pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
				UserDetailList: []iamtypes.UserDetail{user(aliceARN, "alice")},
				RoleDetailList: []iamtypes.RoleDetail{role(deployARN, "Deployer", tc.trust)},
			}}}

			g, c := run(t, api)
			if len(c.Warnings()) != 0 {
				t.Fatalf("unexpected warnings: %q", c.Warnings())
			}
			for _, w := range tc.wantEdges {
				w.check(t, g)
			}
			for _, w := range tc.wantAbsent {
				if _, ok := findEdge(g, w.from, w.to, w.kind); ok {
					t.Errorf("fabricated %s edge %s -> %s", w.kind, w.from, w.to)
				}
			}
		})
	}
}

// The action patterns must survive verbatim: privesc matches "iam:PassRole"
// against them with glob semantics, so any normalization changes the answer.
func TestCollectInlinePassRoleGrant(t *testing.T) {
	api := &fakeAPI{pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
		UserDetailList: []iamtypes.UserDetail{
			user(aliceARN, "alice", func(u *iamtypes.UserDetail) {
				u.UserPolicyList = []iamtypes.PolicyDetail{inline("pass", passRoleDoc)}
			}),
		},
	}}}

	g, c := run(t, api)
	if len(c.Warnings()) != 0 {
		t.Fatalf("unexpected warnings: %q", c.Warnings())
	}

	wantEdge{
		from: aliceARN, to: wildcard, kind: graph.EdgeGrants,
		actions: []string{"iam:PassRole", "ec2:RunInstances"},
		attrs:   map[string]string{"via_policy": aliceARN + "/inline-policy/pass"},
	}.check(t, g)

	node, ok := g.Node(aliceARN + "/inline-policy/pass")
	if !ok {
		t.Fatal("inline policy node missing")
	}
	if node.Kind != graph.NodePolicy || node.Type != TypeInlinePolicy {
		t.Errorf("inline policy node = %v/%v, want %v/%v", node.Kind, node.Type, graph.NodePolicy, TypeInlinePolicy)
	}
}

// IAM returns policy documents URL-encoded from several operations; a collector
// that only handles raw JSON silently loses every grant in the account.
func TestCollectParsesURLEncodedDocuments(t *testing.T) {
	api := &fakeAPI{pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
		UserDetailList: []iamtypes.UserDetail{
			user(aliceARN, "alice", func(u *iamtypes.UserDetail) {
				u.UserPolicyList = []iamtypes.PolicyDetail{inline("pass", urlEncoded(passRoleDoc))}
			}),
		},
		RoleDetailList: []iamtypes.RoleDetail{role(deployARN, "Deployer", urlEncoded(trustAliceDoc))},
	}}}

	g, c := run(t, api)
	if len(c.Warnings()) != 0 {
		t.Fatalf("unexpected warnings: %q", c.Warnings())
	}
	wantEdge{from: aliceARN, to: wildcard, kind: graph.EdgeGrants,
		actions: []string{"iam:PassRole", "ec2:RunInstances"}}.check(t, g)
	wantEdge{from: deployARN, to: aliceARN, kind: graph.EdgeTrusts}.check(t, g)
	wantEdge{from: aliceARN, to: deployARN, kind: graph.EdgeCanAssume}.check(t, g)
}

// A user must genuinely reach permissions granted through a group: privesc
// reads a principal's direct out-grants and never dereferences membership.
func TestCollectGroupGrantsReachMemberUser(t *testing.T) {
	api := &fakeAPI{pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
		UserDetailList: []iamtypes.UserDetail{
			user(bobARN, "bob", func(u *iamtypes.UserDetail) { u.GroupList = []string{"Developers"} }),
		},
		GroupDetailList: []iamtypes.GroupDetail{
			group(devsARN, "Developers", func(g *iamtypes.GroupDetail) {
				g.AttachedManagedPolicies = []iamtypes.AttachedPolicy{attached(s3PolARN)}
				g.GroupPolicyList = []iamtypes.PolicyDetail{inline("pass", passRoleDoc)}
			}),
		},
		Policies: []iamtypes.ManagedPolicyDetail{managedPolicyDetail(s3PolARN, "CorpS3", corpS3Doc)},
	}}}

	g, c := run(t, api)
	if len(c.Warnings()) != 0 {
		t.Fatalf("unexpected warnings: %q", c.Warnings())
	}

	// Managed policy attached to the group reaches the member.
	wantEdge{from: bobARN, to: "arn:aws:s3:::corp", kind: graph.EdgeGrants,
		actions: []string{"s3:*"},
		attrs:   map[string]string{"via_group": devsARN, "via_policy": s3PolARN}}.check(t, g)
	// So does the group's inline policy.
	wantEdge{from: bobARN, to: wildcard, kind: graph.EdgeGrants,
		actions: []string{"iam:PassRole", "ec2:RunInstances"},
		attrs:   map[string]string{"via_group": devsARN}}.check(t, g)
	// The group keeps its own grants so a report can say where it is defined.
	wantEdge{from: devsARN, to: "arn:aws:s3:::corp", kind: graph.EdgeGrants,
		actions: []string{"s3:*"}}.check(t, g)

	node, ok := g.Node(bobARN)
	if !ok {
		t.Fatal("user node missing")
	}
	if node.Attrs["groups"] != devsARN {
		t.Errorf("user groups attr = %q, want %q", node.Attrs["groups"], devsARN)
	}
}

// A grant the user holds directly must not be mislabeled as coming from a group.
func TestCollectDirectGrantIsNotAttributedToGroup(t *testing.T) {
	api := &fakeAPI{pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
		UserDetailList: []iamtypes.UserDetail{
			user(bobARN, "bob", func(u *iamtypes.UserDetail) {
				u.GroupList = []string{"Developers"}
				u.UserPolicyList = []iamtypes.PolicyDetail{inline("own", corpS3Doc)}
			}),
		},
		GroupDetailList: []iamtypes.GroupDetail{
			group(devsARN, "Developers", func(g *iamtypes.GroupDetail) {
				g.GroupPolicyList = []iamtypes.PolicyDetail{inline("shared", corpS3Doc)}
			}),
		},
	}}}

	g, _ := run(t, api)

	e, ok := findEdge(g, bobARN, "arn:aws:s3:::corp", graph.EdgeGrants)
	if !ok {
		t.Fatal("grant edge missing")
	}
	if _, present := e.Attrs["via_group"]; present {
		t.Errorf("direct grant carries via_group = %q", e.Attrs["via_group"])
	}
}

// Deny statements are never edges, but the grants a deny-bearing document did
// produce are an upper bound and must say so.
func TestCollectMarksHasDeny(t *testing.T) {
	api := &fakeAPI{pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
		UserDetailList: []iamtypes.UserDetail{
			user(aliceARN, "alice", func(u *iamtypes.UserDetail) {
				u.UserPolicyList = []iamtypes.PolicyDetail{inline("mixed", denyDoc)}
			}),
		},
	}}}

	g, _ := run(t, api)

	wantEdge{from: aliceARN, to: "arn:aws:s3:::data/*", kind: graph.EdgeGrants,
		actions: []string{"s3:GetObject"},
		attrs:   map[string]string{"has_deny": "true"}}.check(t, g)

	if _, ok := findEdge(g, aliceARN, wildcard, graph.EdgeGrants); ok {
		t.Error("deny statement produced a grants edge")
	}
}

// One unreadable document must cost exactly that document, never the scan.
func TestCollectMalformedDocumentsWarnWithoutAborting(t *testing.T) {
	api := &fakeAPI{pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
		UserDetailList: []iamtypes.UserDetail{
			user(aliceARN, "alice", func(u *iamtypes.UserDetail) {
				u.UserPolicyList = []iamtypes.PolicyDetail{
					inline("broken", malformedDoc),
					inline("pass", passRoleDoc),
				}
			}),
		},
		RoleDetailList: []iamtypes.RoleDetail{role(deployARN, "Deployer", malformedDoc)},
		Policies:       []iamtypes.ManagedPolicyDetail{managedPolicyDetail(s3PolARN, "CorpS3", malformedDoc)},
	}}}

	g, c := run(t, api)

	for _, want := range []string{
		`inline policy "broken"`,
		"role " + deployARN + " trust policy",
		"managed policy " + s3PolARN,
	} {
		if !hasWarning(c.Warnings(), want) {
			t.Errorf("warnings %q missing %q", c.Warnings(), want)
		}
	}

	// The healthy half of the same account is still collected.
	wantEdge{from: aliceARN, to: wildcard, kind: graph.EdgeGrants,
		actions: []string{"iam:PassRole", "ec2:RunInstances"}}.check(t, g)
	if _, ok := g.Node(deployARN); !ok {
		t.Error("role node dropped because its trust policy was malformed")
	}
	// An unparseable policy grants nothing; it must not become a wildcard.
	if _, ok := findEdge(g, s3PolARN, wildcard, graph.EdgeGrants); ok {
		t.Error("malformed managed policy produced a grant")
	}
}

// An sts:AssumeRole grant only reaches roles whose trust policy agrees.
func TestCollectAssumeRoleGrantRespectsTrust(t *testing.T) {
	api := &fakeAPI{pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
		UserDetailList: []iamtypes.UserDetail{
			user(aliceARN, "alice", func(u *iamtypes.UserDetail) {
				u.UserPolicyList = []iamtypes.PolicyDetail{
					inline("assume", assumeAnyDoc),
					inline("vendor", `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"`+foreignRl+`"}]}`),
				}
			}),
		},
		RoleDetailList: []iamtypes.RoleDetail{
			role(deployARN, "Deployer", trustRootDoc),
			role(lockedARN, "Locked", trustBobDoc),
			role(openARN, "Open", trustAnonDoc),
		},
	}}}

	g, c := run(t, api)
	if len(c.Warnings()) != 0 {
		t.Fatalf("unexpected warnings: %q", c.Warnings())
	}

	// Account-root trust delegates to the identity policy: alice reaches it.
	wantEdge{from: aliceARN, to: deployARN, kind: graph.EdgeCanAssume,
		attrs: map[string]string{"via_grant": "true"}}.check(t, g)
	// An unconstrained trust admits everyone.
	wantEdge{from: aliceARN, to: openARN, kind: graph.EdgeCanAssume}.check(t, g)
	// A cross-account target cannot be verified, and says so.
	wantEdge{from: aliceARN, to: foreignRl, kind: graph.EdgeCanAssume,
		attrs: map[string]string{"unverified_trust": "true"}}.check(t, g)
	// Locked names bob only, so the wildcard grant must not reach it.
	if _, ok := findEdge(g, aliceARN, lockedARN, graph.EdgeCanAssume); ok {
		t.Error("wildcard assume grant reached a role whose trust excludes the caller")
	}
}

// Instance profiles are the hop a compute collector needs: it sees the profile
// ARN on an instance and never the role behind it.
func TestCollectInstanceProfileConfersRole(t *testing.T) {
	profileARN := "arn:aws:iam::" + account + ":instance-profile/App"
	api := &fakeAPI{pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
		RoleDetailList: []iamtypes.RoleDetail{
			role(deployARN, "Deployer", trustServiceDoc, func(r *iamtypes.RoleDetail) {
				r.InstanceProfileList = []iamtypes.InstanceProfile{
					{Arn: new(profileARN), InstanceProfileName: new("App"), Path: new("/")},
				}
			}),
		},
	}}}

	g, _ := run(t, api)

	wantEdge{from: profileARN, to: deployARN, kind: graph.EdgeCanAssume,
		attrs: map[string]string{"via_instance_profile": "true"}}.check(t, g)

	node, ok := g.Node(deployARN)
	if !ok {
		t.Fatal("role node missing")
	}
	if node.Attrs["instance_profiles"] != profileARN {
		t.Errorf("role instance_profiles = %q, want %q", node.Attrs["instance_profiles"], profileARN)
	}
}

// AdministratorAccess is AWS-managed, so its document is not in the
// authorization listing. Leaving it unresolved would hide the single most
// important grant most accounts have.
func TestCollectResolvesAWSManagedAttachment(t *testing.T) {
	api := &fakeAPI{
		pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
			UserDetailList: []iamtypes.UserDetail{
				user(aliceARN, "alice", func(u *iamtypes.UserDetail) {
					u.AttachedManagedPolicies = []iamtypes.AttachedPolicy{attached(adminARN)}
				}),
			},
		}},
		managed: map[string]string{adminARN: adminDoc},
	}

	g, c := run(t, api)
	if len(c.Warnings()) != 0 {
		t.Fatalf("unexpected warnings: %q", c.Warnings())
	}
	if !slices.Equal(api.policyCalls, []string{adminARN}) {
		t.Errorf("GetPolicy calls = %q, want exactly %q", api.policyCalls, []string{adminARN})
	}

	wantEdge{from: aliceARN, to: wildcard, kind: graph.EdgeGrants,
		actions: []string{"*"},
		attrs:   map[string]string{"via_policy": adminARN}}.check(t, g)

	node, ok := g.Node(adminARN)
	if !ok {
		t.Fatal("managed policy node missing")
	}
	if node.Kind != graph.NodePolicy || node.Attrs["aws_managed"] != "true" {
		t.Errorf("policy node = %v aws_managed=%q, want %v true", node.Kind, node.Attrs["aws_managed"], graph.NodePolicy)
	}
}

// A policy that cannot be resolved still gets a node — a grant naming its ARN
// must resolve to a policy node — but contributes no grants.
func TestCollectUnresolvableManagedPolicyWarnsAndGrantsNothing(t *testing.T) {
	api := &fakeAPI{pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
		UserDetailList: []iamtypes.UserDetail{
			user(aliceARN, "alice", func(u *iamtypes.UserDetail) {
				u.AttachedManagedPolicies = []iamtypes.AttachedPolicy{attached(adminARN)}
			}),
		},
	}}}

	g, c := run(t, api)

	if !hasWarning(c.Warnings(), "iam:GetPolicy: policy "+adminARN) {
		t.Errorf("warnings = %q, want a GetPolicy failure", c.Warnings())
	}
	node, ok := g.Node(adminARN)
	if !ok {
		t.Fatal("unresolved policy node missing")
	}
	if node.Kind != graph.NodePolicy || node.Attrs["resolved"] != "false" {
		t.Errorf("policy node = %v resolved=%q, want %v false", node.Kind, node.Attrs["resolved"], graph.NodePolicy)
	}
	if _, ok := findEdge(g, aliceARN, wildcard, graph.EdgeGrants); ok {
		t.Error("unresolved policy produced a grant")
	}
}

// The rule vocabulary needs these stated, not inferred: a rule cannot tell an
// absent attribute from a false one.
func TestCollectUserCredentialPosture(t *testing.T) {
	tests := []struct {
		name        string
		mfa         []iamtypes.MFADevice
		keys        []iamtypes.AccessKeyMetadata
		wantMFA     string
		wantKeyStat string
	}{
		{name: "no mfa, no keys", wantMFA: "false", wantKeyStat: "none"},
		{
			name:        "mfa enrolled, active key",
			mfa:         []iamtypes.MFADevice{{SerialNumber: new("arn:aws:iam::1:mfa/alice")}},
			keys:        []iamtypes.AccessKeyMetadata{{Status: iamtypes.StatusTypeActive}},
			wantMFA:     "true",
			wantKeyStat: "active",
		},
		{
			name:        "disabled key is dormant, not absent",
			keys:        []iamtypes.AccessKeyMetadata{{Status: iamtypes.StatusTypeInactive}},
			wantMFA:     "false",
			wantKeyStat: "inactive",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeAPI{
				pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
					UserDetailList: []iamtypes.UserDetail{user(aliceARN, "alice")},
				}},
				mfa:  map[string][]iamtypes.MFADevice{"alice": tc.mfa},
				keys: map[string][]iamtypes.AccessKeyMetadata{"alice": tc.keys},
			}

			g, _ := run(t, api)
			node, ok := g.Node(aliceARN)
			if !ok {
				t.Fatal("user node missing")
			}
			if node.Attrs["mfa"] != tc.wantMFA {
				t.Errorf("mfa = %q, want %q", node.Attrs["mfa"], tc.wantMFA)
			}
			if node.Attrs["access_keys"] != tc.wantKeyStat {
				t.Errorf("access_keys = %q, want %q", node.Attrs["access_keys"], tc.wantKeyStat)
			}
		})
	}
}

// Allow-with-NotAction grants everything except the exclusions. Dropping it
// would hide an administrative grant; expanding it without recording the
// exclusions would overstate one silently.
func TestCollectNotActionBecomesBoundedWildcard(t *testing.T) {
	api := &fakeAPI{pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
		UserDetailList: []iamtypes.UserDetail{
			user(aliceARN, "alice", func(u *iamtypes.UserDetail) {
				u.UserPolicyList = []iamtypes.PolicyDetail{inline("broad", notActionDoc)}
			}),
		},
	}}}

	g, _ := run(t, api)

	wantEdge{from: aliceARN, to: wildcard, kind: graph.EdgeGrants,
		actions: []string{"*"},
		attrs:   map[string]string{"not_action": "iam:*"}}.check(t, g)
}

// A user belonging to a group the listing never returned is a real gap in the
// graph, and the operator has to be told.
func TestCollectUnknownGroupWarns(t *testing.T) {
	api := &fakeAPI{pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
		UserDetailList: []iamtypes.UserDetail{
			user(bobARN, "bob", func(u *iamtypes.UserDetail) { u.GroupList = []string{"Ghosts"} }),
		},
	}}}

	_, c := run(t, api)

	if !hasWarning(c.Warnings(), `group "Ghosts"`) {
		t.Errorf("warnings = %q, want an unknown-group warning", c.Warnings())
	}
}

func TestCollectRejectsMissingDependencies(t *testing.T) {
	if err := (&Collector{}).Collect(context.Background(), graph.New()); err == nil {
		t.Error("Collect with no API client returned nil error")
	}
	if err := New(&fakeAPI{}).Collect(context.Background(), nil); err == nil {
		t.Error("Collect with no graph returned nil error")
	}
}

// The reason group grants are materialized rather than left behind a
// membership hop: the escalation detector reads a principal's direct
// out-grants. This asserts the whole point end to end — if a future change
// models membership as its own edge kind instead, this fails.
func TestGroupGrantedEscalationReachesDetector(t *testing.T) {
	api := &fakeAPI{pages: []*awsiam.GetAccountAuthorizationDetailsOutput{{
		UserDetailList: []iamtypes.UserDetail{
			user(bobARN, "bob", func(u *iamtypes.UserDetail) { u.GroupList = []string{"Developers"} }),
		},
		GroupDetailList: []iamtypes.GroupDetail{
			group(devsARN, "Developers", func(g *iamtypes.GroupDetail) {
				g.GroupPolicyList = []iamtypes.PolicyDetail{inline("pass", passRoleDoc)}
			}),
		},
		RoleDetailList: []iamtypes.RoleDetail{role(deployARN, "Deployer", trustServiceDoc)},
	}}}

	g, _ := run(t, api)

	var found bool
	for _, p := range privesc.Detect(g) {
		if p.Principal == bobARN && p.TechniqueID == privesc.TechniqueEC2PassRole {
			found = true
		}
	}
	if !found {
		t.Errorf("privesc found no %s path for %s; group-granted permissions are invisible to the detector",
			privesc.TechniqueEC2PassRole, bobARN)
	}
}
