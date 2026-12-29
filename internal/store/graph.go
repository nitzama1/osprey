package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/nitzama1/osprey/internal/graph"
)

// SaveGraph replaces the identity graph recorded for a scan. Re-saving is a
// full replace rather than a merge: the graph is a snapshot of one collection
// pass, and silently unioning two passes would invent edges that never
// coexisted in the account.
func (s *Store) SaveGraph(ctx context.Context, scanID int64, g *graph.Graph) error {
	if g == nil {
		return errors.New("store: save nil graph")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin graph: %w", err)
	}
	defer tx.Rollback()

	for _, stmt := range [...]string{
		`DELETE FROM graph_edges WHERE scan_id = ?`,
		`DELETE FROM graph_nodes WHERE scan_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, stmt, scanID); err != nil {
			return fmt.Errorf("store: clear graph for scan %d: %w", scanID, err)
		}
	}

	insertNode, err := tx.PrepareContext(ctx,
		`INSERT INTO graph_nodes (scan_id, node_id, kind, type, name, region, attrs) `+
			`VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("store: prepare node insert: %w", err)
	}
	defer insertNode.Close()

	for n := range g.Nodes() {
		attrs, err := marshalAttrs(n.Attrs)
		if err != nil {
			return err
		}
		if _, err := insertNode.ExecContext(ctx, scanID, n.ID, string(n.Kind),
			n.Type, n.Name, n.Region, attrs); err != nil {
			return fmt.Errorf("store: insert node %q: %w", n.ID, err)
		}
	}

	insertEdge, err := tx.PrepareContext(ctx,
		`INSERT INTO graph_edges (scan_id, ord, from_id, to_id, kind, actions, attrs) `+
			`VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("store: prepare edge insert: %w", err)
	}
	defer insertEdge.Close()

	ord := 0
	for e := range g.Edges() {
		actions, err := marshalStrings(e.Actions)
		if err != nil {
			return err
		}
		attrs, err := marshalAttrs(e.Attrs)
		if err != nil {
			return err
		}
		if _, err := insertEdge.ExecContext(ctx, scanID, ord, e.From, e.To,
			string(e.Kind), actions, attrs); err != nil {
			return fmt.Errorf("store: insert edge %s->%s: %w", e.From, e.To, err)
		}
		ord++
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit graph: %w", err)
	}
	return nil
}

// LoadGraph rebuilds the identity graph recorded for a scan. A scan with no
// stored graph yields an empty graph, not an error: graph collection is an
// optional stage of a run.
func (s *Store) LoadGraph(ctx context.Context, scanID int64) (*graph.Graph, error) {
	g := graph.New()
	// Nodes are loaded and their rows closed before edges are read, so AddEdge
	// never synthesizes a bare endpoint that would shadow a real node.
	if err := s.loadNodes(ctx, scanID, g); err != nil {
		return nil, err
	}
	if err := s.loadEdges(ctx, scanID, g); err != nil {
		return nil, err
	}
	return g, nil
}

func (s *Store) loadNodes(ctx context.Context, scanID int64, g *graph.Graph) error {
	rows, err := s.db.QueryContext(ctx,
		`SELECT node_id, kind, type, name, region, attrs FROM graph_nodes WHERE scan_id = ?`,
		scanID)
	if err != nil {
		return fmt.Errorf("store: query nodes for scan %d: %w", scanID, err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			n     graph.Node
			kind  string
			attrs []byte
		)
		if err := rows.Scan(&n.ID, &kind, &n.Type, &n.Name, &n.Region, &attrs); err != nil {
			return fmt.Errorf("store: scan node row: %w", err)
		}
		n.Kind = graph.NodeKind(kind)
		if n.Attrs, err = decodeJSON[map[string]string](attrs); err != nil {
			return err
		}
		g.AddNode(n)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("store: iterate nodes for scan %d: %w", scanID, err)
	}
	return nil
}

func (s *Store) loadEdges(ctx context.Context, scanID int64, g *graph.Graph) error {
	rows, err := s.db.QueryContext(ctx,
		`SELECT from_id, to_id, kind, actions, attrs FROM graph_edges WHERE scan_id = ? ORDER BY ord`,
		scanID)
	if err != nil {
		return fmt.Errorf("store: query edges for scan %d: %w", scanID, err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			e              graph.Edge
			kind           string
			actions, attrs []byte
		)
		if err := rows.Scan(&e.From, &e.To, &kind, &actions, &attrs); err != nil {
			return fmt.Errorf("store: scan edge row: %w", err)
		}
		e.Kind = graph.EdgeKind(kind)
		if e.Actions, err = decodeJSON[[]string](actions); err != nil {
			return err
		}
		if e.Attrs, err = decodeJSON[map[string]string](attrs); err != nil {
			return err
		}
		g.AddEdge(e)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("store: iterate edges for scan %d: %w", scanID, err)
	}
	return nil
}
