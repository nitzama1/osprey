// Package store is osprey's local persistence layer: scan history, normalized
// findings, the identity graph and the pseudonymization salt, all in one SQLite
// file the user owns. There is no remote backend and no synchronization — the
// database on disk is the entire state of the product.
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	// modernc.org/sqlite is the pure-Go SQLite driver: osprey ships as a single
	// static binary, so a cgo dependency is not an option.
	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schema string

// timeLayout is RFC 3339 with a fixed nine-digit fraction. The fixed width is
// load-bearing: timestamps are stored as TEXT and compared with MIN()/ORDER BY
// inside SQLite, and only a constant-width, UTC-normalized encoding makes
// lexical order agree with chronological order.
const timeLayout = "2006-01-02T15:04:05.000000000Z07:00"

// zeroTimestamp is the encoding of the zero time.Time, i.e. "never seen". It is
// excluded from FirstSeen carry-forward so an unset timestamp cannot win the
// MIN() and pull a finding's first sighting back to year one.
var zeroTimestamp = formatTime(time.Time{})

// saltLen is the pseudonymization salt width, matching the HMAC-SHA256 block
// output the pseudonym derivation uses.
const saltLen = 32

// Store owns a SQLite connection pool. It is safe for concurrent use.
type Store struct {
	db *sql.DB

	saltMu sync.Mutex
	salt   []byte
}

// Open opens (creating if needed) the database at path, creates any missing
// parent directories and applies the schema. Opening an existing database is
// idempotent and never discards rows.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("store: empty database path")
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		// 0700: the database holds cloud resource inventory and the pseudonym
		// map, which are the user's business and nobody else's.
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("store: create %s: %w", dir, err)
		}
	}

	// The pragmas travel in the DSN rather than as Exec calls: database/sql
	// hands out pooled connections, and a pragma issued on one would not apply
	// to the others. DSN pragmas are replayed on every new connection.
	//
	// Built through url.URL rather than concatenated, because the `file:`
	// prefix makes SQLite parse the whole string as a URI: a path containing
	// `#` is truncated there (opening a different database, silently empty),
	// and one containing `?` swallows the pragmas with it, so the process runs
	// without WAL and the console blocks whenever the worker writes.
	dsn := (&url.URL{
		Scheme:   "file",
		OmitHost: true,
		Path:     path,
		RawQuery: "_pragma=journal_mode(WAL)" +
			"&_pragma=foreign_keys(ON)" +
			"&_pragma=busy_timeout(5000)",
	}).String()

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	if _, err := db.ExecContext(context.Background(), schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: migrate %s: %w", path, err)
	}
	if err := restrict(path); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// restrict narrows the database and its WAL sidecars to 0600.
//
// The 0700 parent above protects a database osprey placed itself, and nothing
// else: --db takes any path, so the file routinely lands in a directory the
// user shares (a project checkout, /tmp, a synced folder), and SQLite creates
// it 0666 &^ umask - 0644 under the common umask. That file holds the resource
// inventory, the pseudonym map, the provider API keys and webhook URLs, so a
// world-readable copy is the whole privacy claim undone by a default.
//
// The -wal and -shm sidecars carry committed rows too, so narrowing only the
// main file would leave the same data readable. They may not exist yet, and a
// chmod on a missing sidecar is not an error: the mode is reapplied on the
// next Open.
func restrict(path string) error {
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("store: restrict %s: %w", path, err)
	}
	for _, suffix := range [...]string{"-wal", "-shm"} {
		if err := os.Chmod(path+suffix, 0o600); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("store: restrict %s: %w", path+suffix, err)
		}
	}
	return nil
}

// Close releases the connection pool.
func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("store: close: %w", err)
	}
	return nil
}

func formatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("store: malformed timestamp %q: %w", s, err)
	}
	return t, nil
}

// marshalAttrs encodes an attribute map, mapping a nil map to SQL NULL so the
// difference between "no attributes" and "an empty attribute map" survives.
func marshalAttrs(m map[string]string) (any, error) {
	if m == nil {
		return nil, nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("store: encode attrs: %w", err)
	}
	return b, nil
}

// marshalStrings is marshalAttrs for a string slice; see there for the nil rule.
func marshalStrings(v []string) (any, error) {
	if v == nil {
		return nil, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("store: encode list: %w", err)
	}
	return b, nil
}

func decodeJSON[T any](b []byte) (T, error) {
	var v T
	if len(b) == 0 {
		return v, nil
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return v, fmt.Errorf("store: decode %T: %w", v, err)
	}
	return v, nil
}
