package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nitzama1/osprey/internal/model"
)

// ScanRecord is one persisted scan run, the findings it produced and the
// failures that made it partial.
type ScanRecord struct {
	ID         int64
	Target     string
	StartedAt  time.Time
	FinishedAt time.Time
	Partial    bool
	Findings   []model.Finding
	Errors     []model.ScannerError
}

const findingColumns = `finding_id, source, rule_id, severity, resource_arn, resource_type, ` +
	`region, title, description, remediation_template_id, raw, first_seen, last_seen`

// SaveScan writes the scan and all of its findings in a single transaction, so a
// crash mid-write can never leave a scan row whose findings are half recorded.
// It returns the new scan ID.
func (s *Store) SaveScan(ctx context.Context, rec ScanRecord) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: begin scan: %w", err)
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		`INSERT INTO scans (target, started_at, finished_at, partial) VALUES (?, ?, ?, ?)`,
		rec.Target, formatTime(rec.StartedAt), formatTime(rec.FinishedAt), rec.Partial)
	if err != nil {
		return 0, fmt.Errorf("store: insert scan: %w", err)
	}
	scanID, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: scan id: %w", err)
	}

	if len(rec.Findings) > 0 {
		if err := insertFindings(ctx, tx, scanID, rec.Findings); err != nil {
			return 0, err
		}
	}

	if len(rec.Errors) > 0 {
		if err := insertScanErrors(ctx, tx, scanID, rec.Errors); err != nil {
			return 0, err
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: commit scan: %w", err)
	}
	return scanID, nil
}

func insertFindings(ctx context.Context, tx *sql.Tx, scanID int64, findings []model.Finding) error {
	// One prepared statement pair for the whole batch: a scan routinely carries
	// hundreds of findings and re-parsing the SQL per row is pure waste.
	earliest, err := tx.PrepareContext(ctx,
		`SELECT MIN(first_seen) FROM findings WHERE finding_id = ? AND first_seen > ?`)
	if err != nil {
		return fmt.Errorf("store: prepare first-seen lookup: %w", err)
	}
	defer earliest.Close()

	insert, err := tx.PrepareContext(ctx,
		`INSERT INTO findings (scan_id, `+findingColumns+`) `+
			`VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("store: prepare finding insert: %w", err)
	}
	defer insert.Close()

	for i := range findings {
		f := &findings[i]

		// FirstSeen carry-forward. A finding's identity outlives any single
		// scan, so the stored FirstSeen must be the earliest sighting on record;
		// otherwise every rescan would reset the age of an unfixed problem and
		// cross-scan diffs would lie about how long it has been open.
		firstSeen := formatTime(f.FirstSeen)
		var prior sql.NullString
		if err := earliest.QueryRowContext(ctx, f.ID, zeroTimestamp).Scan(&prior); err != nil {
			return fmt.Errorf("store: first-seen lookup for %q: %w", f.ID, err)
		}
		if prior.Valid && (firstSeen == zeroTimestamp || prior.String < firstSeen) {
			firstSeen = prior.String
		}

		var raw any
		if f.Raw != nil {
			raw = []byte(f.Raw)
		}

		if _, err := insert.ExecContext(ctx,
			scanID,
			f.ID,
			string(f.Source),
			f.RuleID,
			f.Severity.String(),
			f.ResourceARN,
			f.ResourceType,
			f.Region,
			f.Title,
			f.Description,
			f.RemediationTemplateID,
			raw,
			firstSeen,
			formatTime(f.LastSeen),
		); err != nil {
			return fmt.Errorf("store: insert finding %q: %w", f.ID, err)
		}
	}
	return nil
}

func insertScanErrors(ctx context.Context, tx *sql.Tx, scanID int64, errs []model.ScannerError) error {
	insert, err := tx.PrepareContext(ctx,
		`INSERT INTO scan_errors (scan_id, ord, scanner, stage, error, stderr) VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("store: prepare scan error insert: %w", err)
	}
	defer insert.Close()

	for i := range errs {
		e := &errs[i]
		if _, err := insert.ExecContext(ctx, scanID, i, e.Scanner, e.Stage, e.Err, e.Stderr); err != nil {
			return fmt.Errorf("store: insert scan error %d: %w", i, err)
		}
	}
	return nil
}

// ErrorsForScan returns why a scan was partial, in the order the failures were
// recorded.
func (s *Store) ErrorsForScan(ctx context.Context, scanID int64) ([]model.ScannerError, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT scanner, stage, error, stderr FROM scan_errors WHERE scan_id = ? ORDER BY ord`, scanID)
	if err != nil {
		return nil, fmt.Errorf("store: scan errors for %d: %w", scanID, err)
	}
	defer rows.Close()

	var out []model.ScannerError
	for rows.Next() {
		var e model.ScannerError
		if err := rows.Scan(&e.Scanner, &e.Stage, &e.Err, &e.Stderr); err != nil {
			return nil, fmt.Errorf("store: scan error row: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: scan errors for %d: %w", scanID, err)
	}
	return out, nil
}

// LatestScan returns the most recent scan with its findings loaded, whichever
// target it covers. The boolean is false when no scan has ever been recorded.
//
// This is the right answer for "show me my last scan" and the wrong one for
// anything that compares two passes: use LatestScanForTarget when the caller
// means "the previous scan of this account".
func (s *Store) LatestScan(ctx context.Context) (ScanRecord, bool, error) {
	return s.latestScan(ctx, "", false)
}

// LatestScanForTarget returns the most recent scan of one target. One database
// holds every account a machine has scanned — plus whatever `osprey import`
// recorded under its own label — so a drift comparison that ignored the target
// would diff two different accounts and report every finding in one as new and
// every finding in the other as resolved.
func (s *Store) LatestScanForTarget(ctx context.Context, target string) (ScanRecord, bool, error) {
	if target == "" {
		return ScanRecord{}, false, errors.New("store: latest scan for target: empty target")
	}
	return s.latestScan(ctx, target, false)
}

// LatestCompleteScanForTarget returns the most recent scan of one target that
// no scanner failed during. It is the baseline a drift comparison needs: a
// partial scan's findings are a subset of the account's, so anything the failed
// collector would have reported is missing from it, and diffing against that
// subset announces those findings as new the moment collection recovers.
func (s *Store) LatestCompleteScanForTarget(ctx context.Context, target string) (ScanRecord, bool, error) {
	if target == "" {
		return ScanRecord{}, false, errors.New("store: latest complete scan for target: empty target")
	}
	return s.latestScan(ctx, target, true)
}

// latestScan is the shared body; an empty target means "any".
func (s *Store) latestScan(ctx context.Context, target string, completeOnly bool) (ScanRecord, bool, error) {
	var (
		rec                   ScanRecord
		startedAt, finishedAt string
	)
	// Predicates are appended rather than written as `(? = '' OR target = ?)`
	// so the unfiltered case stays a plain index scan and neither case pays for
	// the other's shape.
	query := `SELECT id, target, started_at, finished_at, partial FROM scans `
	var (
		args  []any
		where []string
	)
	if target != "" {
		where = append(where, `target = ?`)
		args = append(args, target)
	}
	if completeOnly {
		where = append(where, `partial = 0`)
	}
	if len(where) > 0 {
		query += `WHERE ` + strings.Join(where, ` AND `) + ` `
	}
	query += `ORDER BY started_at DESC, id DESC LIMIT 1`

	err := s.db.QueryRowContext(ctx, query, args...).
		Scan(&rec.ID, &rec.Target, &startedAt, &finishedAt, &rec.Partial)
	if errors.Is(err, sql.ErrNoRows) {
		return ScanRecord{}, false, nil
	}
	if err != nil {
		return ScanRecord{}, false, fmt.Errorf("store: latest scan: %w", err)
	}
	if rec.StartedAt, err = parseTime(startedAt); err != nil {
		return ScanRecord{}, false, err
	}
	if rec.FinishedAt, err = parseTime(finishedAt); err != nil {
		return ScanRecord{}, false, err
	}

	if rec.Findings, err = s.FindingsForScan(ctx, rec.ID); err != nil {
		return ScanRecord{}, false, err
	}
	if rec.Errors, err = s.ErrorsForScan(ctx, rec.ID); err != nil {
		return ScanRecord{}, false, err
	}
	return rec, true, nil
}

// ScanRecordByID returns one recorded scan whole: header, findings and the
// failures that made it partial. It exists so a caller re-rendering an old scan
// gets the same record shape as the run that produced it, rather than
// reassembling one from three queries and guessing at the header.
func (s *Store) ScanRecordByID(ctx context.Context, id int64) (ScanRecord, bool, error) {
	var (
		rec                   ScanRecord
		startedAt, finishedAt string
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT id, target, started_at, finished_at, partial FROM scans WHERE id = ?`, id,
	).Scan(&rec.ID, &rec.Target, &startedAt, &finishedAt, &rec.Partial)
	if errors.Is(err, sql.ErrNoRows) {
		return ScanRecord{}, false, nil
	}
	if err != nil {
		return ScanRecord{}, false, fmt.Errorf("store: scan %d: %w", id, err)
	}
	if rec.StartedAt, err = parseTime(startedAt); err != nil {
		return ScanRecord{}, false, err
	}
	if rec.FinishedAt, err = parseTime(finishedAt); err != nil {
		return ScanRecord{}, false, err
	}
	if rec.Findings, err = s.FindingsForScan(ctx, rec.ID); err != nil {
		return ScanRecord{}, false, err
	}
	if rec.Errors, err = s.ErrorsForScan(ctx, rec.ID); err != nil {
		return ScanRecord{}, false, err
	}
	return rec, true, nil
}

// FindingsForScan returns the findings of one scan in the order they were saved.
func (s *Store) FindingsForScan(ctx context.Context, scanID int64) ([]model.Finding, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+findingColumns+` FROM findings WHERE scan_id = ? ORDER BY seq`, scanID)
	if err != nil {
		return nil, fmt.Errorf("store: query findings for scan %d: %w", scanID, err)
	}
	defer rows.Close()

	var out []model.Finding
	for rows.Next() {
		var (
			f                   model.Finding
			source, severity    string
			raw                 []byte
			firstSeen, lastSeen string
		)
		if err := rows.Scan(
			&f.ID, &source, &f.RuleID, &severity, &f.ResourceARN, &f.ResourceType,
			&f.Region, &f.Title, &f.Description, &f.RemediationTemplateID,
			&raw, &firstSeen, &lastSeen,
		); err != nil {
			return nil, fmt.Errorf("store: scan finding row: %w", err)
		}
		f.Source = model.Source(source)
		f.Severity = model.ParseSeverity(severity)
		if raw != nil {
			f.Raw = json.RawMessage(raw)
		}
		if f.FirstSeen, err = parseTime(firstSeen); err != nil {
			return nil, err
		}
		if f.LastSeen, err = parseTime(lastSeen); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate findings for scan %d: %w", scanID, err)
	}
	return out, nil
}
