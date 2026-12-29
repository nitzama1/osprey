package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
)

// saltKey names the pseudonymization salt row in the meta table.
const saltKey = "pseudonym_salt"

// Salt returns the account-local pseudonymization salt, generating it on first
// use. It must be stable forever: the salt keys the HMAC that turns ARNs into
// pseudonyms, so a new salt would orphan every pseudonym already recorded and
// every digest already sent to an LLM.
//
// The returned slice is a copy; mutating it cannot corrupt the cached salt.
func (s *Store) Salt(ctx context.Context) ([]byte, error) {
	s.saltMu.Lock()
	defer s.saltMu.Unlock()

	if s.salt == nil {
		salt, err := s.loadOrCreateSalt(ctx)
		if err != nil {
			return nil, err
		}
		s.salt = salt
	}
	return append(make([]byte, 0, len(s.salt)), s.salt...), nil
}

func (s *Store) loadOrCreateSalt(ctx context.Context) ([]byte, error) {
	// Read and create inside one transaction so two concurrent first calls
	// cannot each generate a salt and disagree about which one won.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin salt: %w", err)
	}
	defer tx.Rollback()

	var salt []byte
	err = tx.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, saltKey).Scan(&salt)
	switch {
	case err == nil && len(salt) == saltLen:
		return salt, nil
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, fmt.Errorf("store: read salt: %w", err)
	default:
		return nil, fmt.Errorf("store: stored salt is %d bytes, want %d", len(salt), saltLen)
	}

	salt = make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("store: generate salt: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO meta (key, value) VALUES (?, ?)`, saltKey, salt); err != nil {
		return nil, fmt.Errorf("store: persist salt: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit salt: %w", err)
	}
	return salt, nil
}

// PutPseudonym records the mapping from a pseudonym back to the real value it
// masks. The map never leaves this database — it is what lets osprey re-attach
// real ARNs to an LLM verdict that only ever saw pseudonyms.
func (s *Store) PutPseudonym(ctx context.Context, pseudonym, realValue string) error {
	if pseudonym == "" {
		return errors.New("store: empty pseudonym")
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO pseudonyms (pseudonym, real_value) VALUES (?, ?) `+
			`ON CONFLICT (pseudonym) DO UPDATE SET real_value = excluded.real_value`,
		pseudonym, realValue); err != nil {
		return fmt.Errorf("store: put pseudonym %q: %w", pseudonym, err)
	}
	return nil
}

// ResolvePseudonym returns the real value behind a pseudonym. The boolean is
// false when the pseudonym is unknown, which is not an error: digests from an
// older salt or a different machine simply do not resolve.
func (s *Store) ResolvePseudonym(ctx context.Context, pseudonym string) (string, bool, error) {
	var real string
	err := s.db.QueryRowContext(ctx,
		`SELECT real_value FROM pseudonyms WHERE pseudonym = ?`, pseudonym).Scan(&real)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: resolve pseudonym %q: %w", pseudonym, err)
	}
	return real, true, nil
}
