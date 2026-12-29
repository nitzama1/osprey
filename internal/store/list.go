package store

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/nitzama1/osprey/internal/model"
)

// ScanSummary is the per-scan header a caller needs to build a scan picker
// without loading every finding: the identity of the run plus its severity
// histogram.
type ScanSummary struct {
	ID           int64                  `json:"id"`
	Target       string                 `json:"target"`
	StartedAt    string                 `json:"started_at"`
	FinishedAt   string                 `json:"finished_at"`
	Partial      bool                   `json:"partial"`
	Total        int                    `json:"total"`
	Counts       map[model.Severity]int `json:"-"`
	CountsByName map[string]int         `json:"counts"`
}

// summaryColumns is shared by both queries so the two read paths can never
// disagree about the shape of a summary row.
const summaryColumns = `
	SELECT s.id, s.target, s.started_at, s.finished_at, s.partial,
	       COALESCE(f.severity, ''), COUNT(f.seq)
	FROM scans AS s
	LEFT JOIN findings AS f ON f.scan_id = s.id`

// ListScans returns scan headers, newest first. The severity histogram is
// aggregated in SQL rather than by loading findings, so opening the UI on a
// database with many large scans stays cheap.
//
// It lives here, not in the caller, because the schema belongs to this package:
// a second SQL surface over these tables would silently drift the first time a
// column changed.
func (s *Store) ListScans(ctx context.Context, limit int) ([]ScanSummary, error) {
	if limit <= 0 {
		limit = 100
	}

	rows, err := s.db.QueryContext(ctx, summaryColumns+`
		WHERE s.id IN (SELECT id FROM scans ORDER BY started_at DESC, id DESC LIMIT ?)
		GROUP BY s.id, f.severity
		ORDER BY s.started_at DESC, s.id DESC`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list scans: %w", err)
	}
	defer rows.Close()

	return collectSummaries(rows)
}

// ScanByID returns one scan header, or false when the id is unknown.
//
// It queries the row directly rather than filtering ListScans: that would
// inherit the list's LIMIT and report any older scan as missing once a database
// had accumulated more than a page of runs.
func (s *Store) ScanByID(ctx context.Context, id int64) (ScanSummary, bool, error) {
	rows, err := s.db.QueryContext(ctx, summaryColumns+`
		WHERE s.id = ?
		GROUP BY s.id, f.severity`, id)
	if err != nil {
		return ScanSummary{}, false, fmt.Errorf("store: scan %d: %w", id, err)
	}
	defer rows.Close()

	summaries, err := collectSummaries(rows)
	if err != nil {
		return ScanSummary{}, false, err
	}
	if len(summaries) == 0 {
		return ScanSummary{}, false, nil
	}
	return summaries[0], true, nil
}

// collectSummaries folds the one-row-per-(scan, severity) result set into one
// summary per scan.
func collectSummaries(rows *sql.Rows) ([]ScanSummary, error) {
	var (
		out   []ScanSummary
		index = make(map[int64]int)
	)
	for rows.Next() {
		var (
			id                int64
			target            string
			started, finished string
			partial           bool
			severity          string
			count             int
		)
		if err := rows.Scan(&id, &target, &started, &finished, &partial, &severity, &count); err != nil {
			return nil, fmt.Errorf("store: scan summary row: %w", err)
		}

		pos, ok := index[id]
		if !ok {
			out = append(out, ScanSummary{
				ID:           id,
				Target:       target,
				StartedAt:    started,
				FinishedAt:   finished,
				Partial:      partial,
				Counts:       make(map[model.Severity]int, 6),
				CountsByName: make(map[string]int, 6),
			})
			pos = len(out) - 1
			index[id] = pos
		}
		// A scan with no findings still yields one row through the LEFT JOIN,
		// with an empty severity and a zero count. It must appear in the list.
		if severity == "" || count == 0 {
			continue
		}
		parsed := model.ParseSeverity(severity)
		out[pos].Counts[parsed] += count
		out[pos].CountsByName[parsed.String()] += count
		out[pos].Total += count
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: read scan summaries: %w", err)
	}
	return out, nil
}
