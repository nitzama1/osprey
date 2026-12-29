package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// GetMeta reads one row from the key/value table the database keeps for state
// that is not a scan: the pseudonym salt, the persisted settings. The boolean
// distinguishes "no such key" from "stored empty value", which matters when a
// caller has to decide between defaults and what the user chose.
func (s *Store) GetMeta(ctx context.Context, key string) ([]byte, bool, error) {
	if key == "" {
		return nil, false, errors.New("store: empty meta key")
	}

	var value []byte
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("store: read meta %q: %w", key, err)
	}
	return value, true, nil
}

// PutMeta writes one key/value row, replacing any previous value.
func (s *Store) PutMeta(ctx context.Context, key string, value []byte) error {
	if key == "" {
		return errors.New("store: empty meta key")
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO meta (key, value) VALUES (?, ?)
		 ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
		key, value); err != nil {
		return fmt.Errorf("store: write meta %q: %w", key, err)
	}
	return nil
}
