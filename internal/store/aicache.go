package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// AI unit cache. docs/03-ai-llm-strategy.md §2 step 5: an attack-surface unit
// whose content has not changed since the last review gets the answer the model
// already gave, without paying for it again. Most of an account is unchanged
// between two scans, so this is the difference between a review costing a
// dollar and costing a dollar every six hours.
//
// The key is (unit hash, model): the same unit reviewed by a different model is
// a different answer, and silently reusing one model's verdict under another's
// name would make the audit trail wrong.

// aiCacheTTL bounds how long a cached verdict stays usable. A finding's context
// — what is exploitable, what a CVE means — changes even when the unit's bytes
// do not, so an answer from months ago is stale in a way the hash cannot see.
const aiCacheTTL = 30 * 24 * time.Hour

// UnitVerdict returns the cached verdict for a unit, if one is still fresh.
func (s *Store) UnitVerdict(ctx context.Context, hash, model string) (json.RawMessage, bool, error) {
	if hash == "" || model == "" {
		return nil, false, nil
	}

	var (
		verdict   []byte
		createdAt string
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT verdict, created_at FROM ai_unit_cache WHERE hash = ? AND model = ?`,
		hash, model).Scan(&verdict, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("store: read ai cache: %w", err)
	}

	written, err := parseTime(createdAt)
	if err != nil {
		return nil, false, err
	}
	if time.Since(written) > aiCacheTTL {
		return nil, false, nil
	}
	return json.RawMessage(verdict), len(verdict) > 0, nil
}

// PutUnitVerdict records what a model said about one unit.
func (s *Store) PutUnitVerdict(ctx context.Context, hash, model string, verdict json.RawMessage) error {
	if hash == "" || model == "" || len(verdict) == 0 {
		return nil
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO ai_unit_cache (hash, model, verdict, created_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT (hash, model) DO UPDATE SET verdict = excluded.verdict, created_at = excluded.created_at`,
		hash, model, []byte(verdict), formatTime(time.Now().UTC())); err != nil {
		return fmt.Errorf("store: write ai cache: %w", err)
	}
	return nil
}

// PruneAICache drops entries past the TTL. It is called after a review rather
// than on a timer: the cache is only read during a review, so that is the only
// moment its size matters.
func (s *Store) PruneAICache(ctx context.Context) error {
	cutoff := formatTime(time.Now().UTC().Add(-aiCacheTTL))
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM ai_unit_cache WHERE created_at < ?`, cutoff); err != nil {
		return fmt.Errorf("store: prune ai cache: %w", err)
	}
	return nil
}
