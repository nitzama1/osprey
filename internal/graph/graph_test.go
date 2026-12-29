package graph

import (
	"reflect"
	"testing"
)

const (
	roleARN     = "arn:aws:iam::111122223333:role/app-server"
	userARN     = "arn:aws:iam::111122223333:user/deployer"
	bucketARN   = "arn:aws:s3:::reports"
	instanceARN = "arn:aws:ec2:us-east-1:111122223333:instance/i-0abcdef"
)

// collect drains an iterator into a slice so tests can compare whole results.
func collect(seq func(func(Edge) bool)) []Edge {
	var out []Edge
	for e := range seq {
		out = append(out, e)
	}
	return out
}

func edgeIDs(edges []Edge) []string {
	out := make([]string, 0, len(edges))
	for _, e := range edges {
		out = append(out, e.From+"->"+e.To+"/"+string(e.Kind))
	}
	return out
}

// TestAddNodeUpsertFillsEmptyFields covers the documented contract: collectors
// may contribute partial views of the same object in any order, so a second add
// fills previously empty fields and merges attributes but never clobbers a
// field that already carries a value.
func TestAddNodeUpsertFillsEmptyFields(t *testing.T) {
	g := New()
	g.AddNode(Node{ID: roleARN, Kind: NodePrincipal, Name: "app-server", Attrs: map[string]string{"trusted": "ec2"}})
	// A later collector knows the type and region but has a stale name and no
	// kind. Only the empty fields may be filled.
	g.AddNode(Node{ID: roleARN, Type: "AWS::IAM::Role", Name: "stale-name", Region: "us-east-1", Attrs: map[string]string{"admin": "true"}})

	got, ok := g.Node(roleARN)
	if !ok {
		t.Fatalf("Node(%q) missing after two adds", roleARN)
	}
	want := Node{
		ID:     roleARN,
		Kind:   NodePrincipal,
		Type:   "AWS::IAM::Role",
		Name:   "app-server",
		Region: "us-east-1",
		Attrs:  map[string]string{"trusted": "ec2", "admin": "true"},
	}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("upserted node =\n\t%+v\nwant\n\t%+v", *got, want)
	}
	if g.NodeCount() != 1 {
		t.Fatalf("NodeCount() = %d after upserting the same ID twice, want 1", g.NodeCount())
	}
}

// TestAddNodeUpsertFillsKindAndOverwritesNothingElse checks the reverse order:
// a bare node created first must be upgradable to a fully described one.
func TestAddNodeUpsertUpgradesBareNode(t *testing.T) {
	g := New()
	g.AddNode(Node{ID: bucketARN})
	g.AddNode(Node{ID: bucketARN, Kind: NodeResource, Type: "AWS::S3::Bucket", Name: "reports", Region: "us-east-1"})

	got, _ := g.Node(bucketARN)
	want := Node{ID: bucketARN, Kind: NodeResource, Type: "AWS::S3::Bucket", Name: "reports", Region: "us-east-1"}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("upgraded node =\n\t%+v\nwant\n\t%+v", *got, want)
	}
}

// TestAddNodeCopiesAttrs guards against the graph aliasing a caller's map:
// collectors reuse scratch maps, so a later mutation must not rewrite history.
func TestAddNodeCopiesAttrs(t *testing.T) {
	g := New()
	attrs := map[string]string{"image": "api:latest"}
	g.AddNode(Node{ID: instanceARN, Kind: NodeResource, Attrs: attrs})

	attrs["image"] = "mutated:by-caller"
	attrs["injected"] = "yes"
	delete(attrs, "missing")

	got, _ := g.Node(instanceARN)
	if got.Attrs["image"] != "api:latest" {
		t.Fatalf("node Attrs[image] = %q after caller mutation, want %q", got.Attrs["image"], "api:latest")
	}
	if _, ok := got.Attrs["injected"]; ok {
		t.Fatal("caller mutation injected a key into the stored node Attrs")
	}
}

func TestAddNodeIgnoresEmptyID(t *testing.T) {
	g := New()
	g.AddNode(Node{Kind: NodePrincipal, Name: "nameless"})
	if g.NodeCount() != 0 {
		t.Fatalf("NodeCount() = %d after adding an empty-ID node, want 0", g.NodeCount())
	}
	if _, ok := g.Node(""); ok {
		t.Fatal(`Node("") reported present`)
	}
}

// TestAddEdgeDeduplicates is the core merge contract: two collectors reporting
// the same relationship must produce one edge whose Actions are the union
// (compared case-insensitively) and whose Attrs are merged.
func TestAddEdgeDeduplicates(t *testing.T) {
	g := New()
	g.AddEdge(Edge{
		From:    roleARN,
		To:      "*",
		Kind:    EdgeGrants,
		Actions: []string{"iam:PassRole"},
		Attrs:   map[string]string{"policy": "inline"},
	})
	g.AddEdge(Edge{
		From: roleARN,
		To:   "*",
		Kind: EdgeGrants,
		// "IAM:PASSROLE" is the same action in different case and must not be
		// duplicated; the other two are genuinely new.
		Actions: []string{"IAM:PASSROLE", "ec2:RunInstances", "iam:PassRoleX"},
		Attrs:   map[string]string{"source": "managed", "policy": "attached"},
	})

	if g.EdgeCount() != 1 {
		t.Fatalf("EdgeCount() = %d after adding the same (from,to,kind) twice, want 1", g.EdgeCount())
	}
	edges := collect(g.Out(roleARN))
	if len(edges) != 1 {
		t.Fatalf("Out(%q) yielded %d edges, want 1: %v", roleARN, len(edges), edgeIDs(edges))
	}
	wantActions := []string{"iam:PassRole", "ec2:RunInstances", "iam:PassRoleX"}
	if !reflect.DeepEqual(edges[0].Actions, wantActions) {
		t.Fatalf("merged Actions = %q, want %q", edges[0].Actions, wantActions)
	}
	wantAttrs := map[string]string{"policy": "attached", "source": "managed"}
	if !reflect.DeepEqual(edges[0].Attrs, wantAttrs) {
		t.Fatalf("merged Attrs = %v, want %v", edges[0].Attrs, wantAttrs)
	}
}

// TestAddEdgeDistinguishesKind proves the dedup key includes Kind: the same
// endpoints related two different ways are two edges.
func TestAddEdgeDistinguishesKind(t *testing.T) {
	g := New()
	g.AddEdge(Edge{From: userARN, To: roleARN, Kind: EdgeCanAssume})
	g.AddEdge(Edge{From: userARN, To: roleARN, Kind: EdgeGrants, Actions: []string{"iam:UpdateAssumeRolePolicy"}})
	// Reversing direction is also a distinct edge.
	g.AddEdge(Edge{From: roleARN, To: userARN, Kind: EdgeTrusts})

	if g.EdgeCount() != 3 {
		t.Fatalf("EdgeCount() = %d, want 3", g.EdgeCount())
	}
	if !g.HasEdge(userARN, roleARN, EdgeCanAssume) {
		t.Error("HasEdge lost the can-assume edge")
	}
	if !g.HasEdge(userARN, roleARN, EdgeGrants) {
		t.Error("HasEdge lost the grants edge")
	}
	if !g.HasEdge(roleARN, userARN, EdgeTrusts) {
		t.Error("HasEdge lost the reversed trusts edge")
	}
	if g.HasEdge(roleARN, userARN, EdgeCanAssume) {
		t.Error("HasEdge invented a reversed can-assume edge")
	}
	if g.HasEdge(userARN, bucketARN, EdgeGrants) {
		t.Error("HasEdge invented an edge to an unrelated node")
	}
}

// TestAddEdgeMergingIntoDuplicateDoesNotCreateParallelAdjacency makes sure the
// merge path never appends a second index into the adjacency lists.
func TestAddEdgeMergeKeepsAdjacencySingular(t *testing.T) {
	g := New()
	for range 5 {
		g.AddEdge(Edge{From: instanceARN, To: Internet, Kind: EdgeExposes})
	}
	if got := len(collect(g.Out(instanceARN))); got != 1 {
		t.Fatalf("Out(%q) yielded %d edges after 5 identical adds, want 1", instanceARN, got)
	}
	if got := len(collect(g.In(Internet))); got != 1 {
		t.Fatalf("In(%q) yielded %d edges after 5 identical adds, want 1", Internet, got)
	}
	if g.EdgeCount() != 1 {
		t.Fatalf("EdgeCount() = %d, want 1", g.EdgeCount())
	}
	if g.NodeCount() != 2 {
		t.Fatalf("NodeCount() = %d, want 2", g.NodeCount())
	}
}

func TestAddEdgeCreatesBareEndpointNodes(t *testing.T) {
	g := New()
	g.AddEdge(Edge{From: instanceARN, To: Internet, Kind: EdgeExposes})

	for _, id := range []string{instanceARN, Internet} {
		n, ok := g.Node(id)
		if !ok {
			t.Fatalf("Node(%q) missing; AddEdge must create undeclared endpoints", id)
		}
		if n.ID != id || n.Kind != "" || n.Name != "" {
			t.Fatalf("auto-created node = %+v, want bare node with only ID %q", *n, id)
		}
	}
	if g.NodeCount() != 2 {
		t.Fatalf("NodeCount() = %d, want 2", g.NodeCount())
	}

	// A later real AddNode must upgrade the bare node rather than duplicate it.
	g.AddNode(Node{ID: instanceARN, Kind: NodeResource, Name: "api-1"})
	if g.NodeCount() != 2 {
		t.Fatalf("NodeCount() = %d after describing an auto-created node, want 2", g.NodeCount())
	}
	n, _ := g.Node(instanceARN)
	if n.Kind != NodeResource || n.Name != "api-1" {
		t.Fatalf("auto-created node not upgraded: %+v", *n)
	}
}

func TestAddEdgeIgnoresEmptyEndpoints(t *testing.T) {
	tests := []struct {
		name string
		edge Edge
	}{
		{"empty from", Edge{To: Internet, Kind: EdgeExposes}},
		{"empty to", Edge{From: instanceARN, Kind: EdgeExposes}},
		{"both empty", Edge{Kind: EdgeExposes}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := New()
			g.AddEdge(tt.edge)
			if g.EdgeCount() != 0 {
				t.Fatalf("EdgeCount() = %d, want 0", g.EdgeCount())
			}
			if g.NodeCount() != 0 {
				t.Fatalf("NodeCount() = %d, want 0 (no endpoint may be created)", g.NodeCount())
			}
		})
	}
}

// fanout builds a small graph with a mix of edge kinds around roleARN.
func fanout() *Graph {
	g := New()
	g.AddEdge(Edge{From: roleARN, To: bucketARN, Kind: EdgeGrants, Actions: []string{"s3:GetObject"}})
	g.AddEdge(Edge{From: roleARN, To: Internet, Kind: EdgeExposes})
	g.AddEdge(Edge{From: roleARN, To: userARN, Kind: EdgeTrusts})
	g.AddEdge(Edge{From: userARN, To: roleARN, Kind: EdgeCanAssume})
	g.AddEdge(Edge{From: instanceARN, To: roleARN, Kind: EdgeCanAssume})
	g.AddEdge(Edge{From: instanceARN, To: roleARN, Kind: EdgeGrants, Actions: []string{"iam:PassRole"}})
	return g
}

func TestOutAndIn(t *testing.T) {
	g := fanout()

	gotOut := edgeIDs(collect(g.Out(roleARN)))
	wantOut := []string{
		roleARN + "->" + bucketARN + "/grants",
		roleARN + "->" + Internet + "/exposes",
		roleARN + "->" + userARN + "/trusts",
	}
	if !reflect.DeepEqual(gotOut, wantOut) {
		t.Fatalf("Out(%q) = %v\nwant %v", roleARN, gotOut, wantOut)
	}

	gotIn := edgeIDs(collect(g.In(roleARN)))
	wantIn := []string{
		userARN + "->" + roleARN + "/can-assume",
		instanceARN + "->" + roleARN + "/can-assume",
		instanceARN + "->" + roleARN + "/grants",
	}
	if !reflect.DeepEqual(gotIn, wantIn) {
		t.Fatalf("In(%q) = %v\nwant %v", roleARN, gotIn, wantIn)
	}

	if got := collect(g.Out(bucketARN)); got != nil {
		t.Fatalf("Out(%q) = %v, want no outgoing edges", bucketARN, edgeIDs(got))
	}
	if got := collect(g.In("arn:aws:s3:::absent")); got != nil {
		t.Fatalf("In on an unknown node = %v, want nothing", edgeIDs(got))
	}
}

func TestOutKindAndInKindFilter(t *testing.T) {
	g := fanout()

	tests := []struct {
		name string
		got  []Edge
		want []string
	}{
		{
			name: "OutKind grants",
			got:  collect(g.OutKind(roleARN, EdgeGrants)),
			want: []string{roleARN + "->" + bucketARN + "/grants"},
		},
		{
			name: "OutKind exposes",
			got:  collect(g.OutKind(roleARN, EdgeExposes)),
			want: []string{roleARN + "->" + Internet + "/exposes"},
		},
		{
			name: "OutKind with no matches",
			got:  collect(g.OutKind(roleARN, EdgeCanAssume)),
			want: nil,
		},
		{
			name: "InKind can-assume keeps both sources",
			got:  collect(g.InKind(roleARN, EdgeCanAssume)),
			want: []string{
				userARN + "->" + roleARN + "/can-assume",
				instanceARN + "->" + roleARN + "/can-assume",
			},
		},
		{
			name: "InKind grants filters out can-assume",
			got:  collect(g.InKind(roleARN, EdgeGrants)),
			want: []string{instanceARN + "->" + roleARN + "/grants"},
		},
		{
			name: "InKind with no matches",
			got:  collect(g.InKind(roleARN, EdgeTrusts)),
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := edgeIDs(tt.got); !reflect.DeepEqual(nonEmpty(got), tt.want) {
				t.Fatalf("= %v, want %v", got, tt.want)
			}
		})
	}
}

func nonEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

// TestIteratorEarlyBreak exercises the yield-returned-false path of every
// iter.Seq the package exposes. A matcher that ignores yield's result would
// keep walking (and, in a range-over-func loop, panic on a second yield after
// the loop body has broken).
func TestIteratorEarlyBreak(t *testing.T) {
	g := fanout()

	t.Run("Edges", func(t *testing.T) {
		seen := 0
		for range g.Edges() {
			seen++
			break
		}
		if seen != 1 {
			t.Fatalf("Edges yielded %d values after break, want 1", seen)
		}
	})

	t.Run("Nodes", func(t *testing.T) {
		seen := 0
		for range g.Nodes() {
			seen++
			break
		}
		if seen != 1 {
			t.Fatalf("Nodes yielded %d values after break, want 1", seen)
		}
	})

	t.Run("Out", func(t *testing.T) {
		seen := 0
		for range g.Out(roleARN) {
			seen++
			break
		}
		if seen != 1 {
			t.Fatalf("Out yielded %d values after break, want 1", seen)
		}
	})

	t.Run("OutKind", func(t *testing.T) {
		seen := 0
		for range g.OutKind(roleARN, EdgeGrants) {
			seen++
			break
		}
		if seen != 1 {
			t.Fatalf("OutKind yielded %d values after break, want 1", seen)
		}
	})

	t.Run("In", func(t *testing.T) {
		seen := 0
		for range g.In(roleARN) {
			seen++
			break
		}
		if seen != 1 {
			t.Fatalf("In yielded %d values after break, want 1", seen)
		}
	})

	t.Run("InKind", func(t *testing.T) {
		seen := 0
		for range g.InKind(roleARN, EdgeCanAssume) {
			seen++
			break
		}
		if seen != 1 {
			t.Fatalf("InKind yielded %d values after break, want 1", seen)
		}
	})

	t.Run("break after a filtered prefix", func(t *testing.T) {
		// The first index in In(roleARN) that matches grants is the third; the
		// iterator must skip two, yield once, then stop.
		seen := 0
		for e := range g.InKind(roleARN, EdgeGrants) {
			seen++
			if e.From != instanceARN {
				t.Fatalf("InKind yielded an unfiltered edge from %q", e.From)
			}
			break
		}
		if seen != 1 {
			t.Fatalf("InKind yielded %d values after break, want 1", seen)
		}
	})
}

func TestEdgesPreservesInsertionOrder(t *testing.T) {
	g := New()
	inserted := []Edge{
		{From: instanceARN, To: Internet, Kind: EdgeExposes},
		{From: instanceARN, To: roleARN, Kind: EdgeCanAssume},
		{From: roleARN, To: "*", Kind: EdgeGrants, Actions: []string{"iam:PassRole"}},
		{From: roleARN, To: bucketARN, Kind: EdgeGrants, Actions: []string{"s3:GetObject"}},
	}
	for _, e := range inserted {
		g.AddEdge(e)
	}
	// A duplicate merge must not reorder the flat slice.
	g.AddEdge(Edge{From: instanceARN, To: Internet, Kind: EdgeExposes, Attrs: map[string]string{"via": "sg"}})

	got := edgeIDs(collect(g.Edges()))
	want := edgeIDs(inserted)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Edges() order = %v\nwant %v", got, want)
	}
	if g.EdgeCount() != len(inserted) {
		t.Fatalf("EdgeCount() = %d, want %d", g.EdgeCount(), len(inserted))
	}
}

func TestIsInternetExposed(t *testing.T) {
	g := New()
	g.AddEdge(Edge{From: instanceARN, To: Internet, Kind: EdgeExposes})
	// A resource that only fronts another resource is not itself exposed.
	g.AddEdge(Edge{From: bucketARN, To: instanceARN, Kind: EdgeExposes})
	// A grants edge to the sentinel must not count as exposure.
	g.AddEdge(Edge{From: userARN, To: Internet, Kind: EdgeGrants, Actions: []string{"*"}})

	tests := []struct {
		id   string
		want bool
	}{
		{instanceARN, true},
		{bucketARN, false},
		{userARN, false},
		{"arn:aws:s3:::never-added", false},
		{"", false},
		{Internet, false},
	}

	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			if got := g.IsInternetExposed(tt.id); got != tt.want {
				t.Fatalf("IsInternetExposed(%q) = %v, want %v", tt.id, got, tt.want)
			}
		})
	}
}

func TestNewGraphIsEmpty(t *testing.T) {
	g := New()
	if g.NodeCount() != 0 || g.EdgeCount() != 0 {
		t.Fatalf("New() = %d nodes / %d edges, want 0/0", g.NodeCount(), g.EdgeCount())
	}
	if got := collect(g.Edges()); got != nil {
		t.Fatalf("Edges() on an empty graph yielded %d edges", len(got))
	}
	for range g.Nodes() {
		t.Fatal("Nodes() on an empty graph yielded a node")
	}
	if g.IsInternetExposed(instanceARN) {
		t.Fatal("IsInternetExposed on an empty graph returned true")
	}
}

func TestNodesIteratesEveryNode(t *testing.T) {
	g := fanout()
	seen := map[string]bool{}
	for n := range g.Nodes() {
		if seen[n.ID] {
			t.Fatalf("Nodes() yielded %q twice", n.ID)
		}
		seen[n.ID] = true
	}
	want := []string{roleARN, bucketARN, Internet, userARN, instanceARN}
	if len(seen) != len(want) {
		t.Fatalf("Nodes() yielded %d nodes, want %d: %v", len(seen), len(want), seen)
	}
	for _, id := range want {
		if !seen[id] {
			t.Errorf("Nodes() omitted %q", id)
		}
	}
}
