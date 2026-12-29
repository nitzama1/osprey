// Package graph implements the identity property graph osprey builds from
// cloud configuration reads. Principals, policies and resources are nodes;
// can-assume, grants, trusts and exposes are edges. The graph holds only
// config-plane facts — never workload or block-storage contents.
package graph

import "iter"

// Internet is the sentinel node every internet-reachable resource points at
// via an exposes edge, so "is this reachable from the internet?" is a single
// edge lookup rather than a re-derivation of network rules.
const Internet = "internet"

// NodeKind partitions the graph into the three vertex classes.
type NodeKind string

const (
	NodePrincipal NodeKind = "principal"
	NodePolicy    NodeKind = "policy"
	NodeResource  NodeKind = "resource"
)

// EdgeKind enumerates the relationships the collectors emit.
type EdgeKind string

const (
	// EdgeCanAssume: principal -> role it can assume (sts:AssumeRole).
	EdgeCanAssume EdgeKind = "can-assume"
	// EdgeGrants: principal -> resource it holds permissions on, with Actions.
	EdgeGrants EdgeKind = "grants"
	// EdgeTrusts: role -> principal named in its trust policy.
	EdgeTrusts EdgeKind = "trusts"
	// EdgeExposes: resource -> Internet, or resource -> resource it fronts.
	EdgeExposes EdgeKind = "exposes"
)

// Node is a vertex. ID is the ARN when the object has one, otherwise a stable
// synthetic identifier chosen by the collector.
type Node struct {
	ID     string            `json:"id"`
	Kind   NodeKind          `json:"kind"`
	Type   string            `json:"type,omitempty"`
	Name   string            `json:"name,omitempty"`
	Region string            `json:"region,omitempty"`
	Attrs  map[string]string `json:"attrs,omitempty"`
}

// Edge is a directed relationship. Actions carries the IAM action patterns for
// grants edges (matched with the policy package); it is nil for other kinds.
type Edge struct {
	From    string            `json:"from"`
	To      string            `json:"to"`
	Kind    EdgeKind          `json:"kind"`
	Actions []string          `json:"actions,omitempty"`
	Attrs   map[string]string `json:"attrs,omitempty"`
}

type edgeKey struct {
	from, to string
	kind     EdgeKind
}

// Graph is an in-memory property graph. Edges are stored once in a flat slice;
// adjacency maps hold indices into it, so merging a duplicate edge updates a
// single copy and traversal does not duplicate edge payloads.
//
// A Graph is not safe for concurrent mutation.
type Graph struct {
	nodes map[string]*Node
	edges []Edge
	out   map[string][]int
	in    map[string][]int
	seen  map[edgeKey]int
}

// New returns an empty graph.
func New() *Graph {
	return &Graph{
		nodes: make(map[string]*Node),
		out:   make(map[string][]int),
		in:    make(map[string][]int),
		seen:  make(map[edgeKey]int),
	}
}

// AddNode upserts a node. Re-adding an existing ID fills in fields that were
// previously empty and merges attributes, so collectors may contribute partial
// views of the same object in any order.
func (g *Graph) AddNode(n Node) {
	if n.ID == "" {
		return
	}
	existing, ok := g.nodes[n.ID]
	if !ok {
		copied := n
		if n.Attrs != nil {
			copied.Attrs = make(map[string]string, len(n.Attrs))
			for k, v := range n.Attrs {
				copied.Attrs[k] = v
			}
		}
		g.nodes[n.ID] = &copied
		return
	}
	if existing.Kind == "" {
		existing.Kind = n.Kind
	}
	if existing.Type == "" {
		existing.Type = n.Type
	}
	if existing.Name == "" {
		existing.Name = n.Name
	}
	if existing.Region == "" {
		existing.Region = n.Region
	}
	for k, v := range n.Attrs {
		if existing.Attrs == nil {
			existing.Attrs = make(map[string]string, len(n.Attrs))
		}
		existing.Attrs[k] = v
	}
}

// AddEdge upserts an edge keyed by (from, to, kind). Duplicates union their
// action patterns and merge attributes instead of accumulating parallel edges.
// Endpoints that were never declared are created as bare nodes.
//
// Like AddNode, the edge's Actions and Attrs are copied. Collectors build edges
// in tight loops over paginated API responses and reuse scratch buffers; without
// the copy, appending to a slice that was already handed to the graph would
// silently rewrite committed graph state through spare capacity.
func (g *Graph) AddEdge(e Edge) {
	if e.From == "" || e.To == "" {
		return
	}
	if _, ok := g.nodes[e.From]; !ok {
		g.AddNode(Node{ID: e.From})
	}
	if _, ok := g.nodes[e.To]; !ok {
		g.AddNode(Node{ID: e.To})
	}

	key := edgeKey{from: e.From, to: e.To, kind: e.Kind}
	if idx, ok := g.seen[key]; ok {
		existing := &g.edges[idx]
		for _, action := range e.Actions {
			if !containsFold(existing.Actions, action) {
				existing.Actions = append(existing.Actions, action)
			}
		}
		for k, v := range e.Attrs {
			if existing.Attrs == nil {
				existing.Attrs = make(map[string]string, len(e.Attrs))
			}
			existing.Attrs[k] = v
		}
		return
	}

	idx := len(g.edges)
	g.edges = append(g.edges, copyEdge(e))
	g.seen[key] = idx
	g.out[e.From] = append(g.out[e.From], idx)
	g.in[e.To] = append(g.in[e.To], idx)
}

// Node returns the node with the given ID.
func (g *Graph) Node(id string) (*Node, bool) {
	n, ok := g.nodes[id]
	return n, ok
}

// NodeCount returns the number of vertices.
func (g *Graph) NodeCount() int { return len(g.nodes) }

// EdgeCount returns the number of distinct edges.
func (g *Graph) EdgeCount() int { return len(g.edges) }

// Nodes iterates every node in unspecified order.
func (g *Graph) Nodes() iter.Seq[*Node] {
	return func(yield func(*Node) bool) {
		for _, n := range g.nodes {
			if !yield(n) {
				return
			}
		}
	}
}

// Edges iterates every edge in insertion order.
func (g *Graph) Edges() iter.Seq[Edge] {
	return func(yield func(Edge) bool) {
		for i := range g.edges {
			if !yield(g.edges[i]) {
				return
			}
		}
	}
}

// Out iterates edges leaving id.
func (g *Graph) Out(id string) iter.Seq[Edge] { return g.adjacent(g.out[id], "") }

// OutKind iterates edges of one kind leaving id.
func (g *Graph) OutKind(id string, kind EdgeKind) iter.Seq[Edge] {
	return g.adjacent(g.out[id], kind)
}

// In iterates edges arriving at id.
func (g *Graph) In(id string) iter.Seq[Edge] { return g.adjacent(g.in[id], "") }

// InKind iterates edges of one kind arriving at id.
func (g *Graph) InKind(id string, kind EdgeKind) iter.Seq[Edge] {
	return g.adjacent(g.in[id], kind)
}

func (g *Graph) adjacent(indices []int, kind EdgeKind) iter.Seq[Edge] {
	return func(yield func(Edge) bool) {
		for _, idx := range indices {
			e := g.edges[idx]
			if kind != "" && e.Kind != kind {
				continue
			}
			if !yield(e) {
				return
			}
		}
	}
}

// HasEdge reports whether the exact (from, to, kind) relationship exists.
func (g *Graph) HasEdge(from, to string, kind EdgeKind) bool {
	_, ok := g.seen[edgeKey{from: from, to: to, kind: kind}]
	return ok
}

// IsInternetExposed reports whether the resource has an exposes edge to the
// Internet sentinel.
func (g *Graph) IsInternetExposed(id string) bool {
	return g.HasEdge(id, Internet, EdgeExposes)
}

// copyEdge detaches an edge from caller-owned backing storage.
func copyEdge(e Edge) Edge {
	if e.Actions != nil {
		e.Actions = append(make([]string, 0, len(e.Actions)), e.Actions...)
	}
	if e.Attrs != nil {
		attrs := make(map[string]string, len(e.Attrs))
		for k, v := range e.Attrs {
			attrs[k] = v
		}
		e.Attrs = attrs
	}
	return e
}

func containsFold(list []string, want string) bool {
	for _, got := range list {
		if equalFold(got, want) {
			return true
		}
	}
	return false
}

// equalFold compares ASCII case-insensitively. IAM action names and ARNs are
// ASCII by definition, so this avoids dragging in unicode folding.
func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}
