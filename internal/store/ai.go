package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// AIReview is one recorded AI review of a scan: which configured account
// produced it, what the model returned and what it cost. A review is kept even
// when it failed, so a user reading history can tell a quiet AI apart from an
// unreachable one.
type AIReview struct {
	ID     int64
	ScanID int64

	// AccountID and AccountName are captured at review time rather than looked
	// up later: accounts are renamed and deleted, and the history must still
	// name who wrote each verdict.
	AccountID   string
	AccountName string
	Provider    string
	Model       string

	CreatedAt time.Time

	// UnitCount is how many analysis units the model was shown. Verdicts are
	// only interpretable next to it — "nothing critical" from a review that saw
	// twenty units means something different from one that saw two.
	UnitCount    int
	InputTokens  int
	OutputTokens int

	// Verdict is the model's schema-constrained JSON object, stored verbatim so
	// a later reader sees exactly what the model said and not this package's
	// re-encoding of it. It is nil when the run failed.
	Verdict json.RawMessage

	// Error is non-empty when the run failed. Its presence, not a nil Verdict,
	// is what distinguishes a failure from an empty verdict.
	Error string
}

const aiReviewColumns = `id, scan_id, account_id, account_name, provider, model, created_at, ` +
	`unit_count, input_tokens, output_tokens, verdict, error`

// SaveAIReview records one review and returns its new ID.
func (s *Store) SaveAIReview(ctx context.Context, r AIReview) (int64, error) {
	// A nil verdict must land as SQL NULL, not as an empty blob: an empty blob
	// would read back as a zero-length json.RawMessage, which no JSON decoder
	// accepts and which would turn "no verdict" into a decode error later.
	var verdict any
	if r.Verdict != nil {
		verdict = []byte(r.Verdict)
	}

	res, err := s.db.ExecContext(ctx,
		`INSERT INTO ai_reviews (scan_id, account_id, account_name, provider, model, created_at, `+
			`unit_count, input_tokens, output_tokens, verdict, error) `+
			`VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ScanID, r.AccountID, r.AccountName, r.Provider, r.Model, formatTime(r.CreatedAt),
		r.UnitCount, r.InputTokens, r.OutputTokens, verdict, r.Error)
	if err != nil {
		return 0, fmt.Errorf("store: insert ai review for scan %d: %w", r.ScanID, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: ai review id: %w", err)
	}
	return id, nil
}

// AIReviewsForScan returns every review of one scan, newest first. Several
// accounts may review the same scan, and the newest is the one a reader wants
// on top.
func (s *Store) AIReviewsForScan(ctx context.Context, scanID int64) ([]AIReview, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+aiReviewColumns+` FROM ai_reviews WHERE scan_id = ? `+
			`ORDER BY created_at DESC, id DESC`, scanID)
	if err != nil {
		return nil, fmt.Errorf("store: query ai reviews for scan %d: %w", scanID, err)
	}
	defer rows.Close()

	var out []AIReview
	for rows.Next() {
		r, err := scanAIReview(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate ai reviews for scan %d: %w", scanID, err)
	}
	return out, nil
}

// LatestAIReview returns the most recent review of one scan. The boolean is
// false when the scan has never been reviewed, which is the normal state of a
// scan run before autopilot got to it.
func (s *Store) LatestAIReview(ctx context.Context, scanID int64) (AIReview, bool, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+aiReviewColumns+` FROM ai_reviews WHERE scan_id = ? `+
			`ORDER BY created_at DESC, id DESC LIMIT 1`, scanID)
	r, err := scanAIReview(row)
	if errors.Is(err, sql.ErrNoRows) {
		return AIReview{}, false, nil
	}
	if err != nil {
		return AIReview{}, false, err
	}
	return r, true, nil
}

// AITokensSince totals the tokens spent by every review recorded at or after
// since, which is what a spend budget is measured against. The bound is
// inclusive: a budget covers a window like "the last 24 hours", and dropping the
// row that landed exactly on the boundary would under-report spend.
//
// Failed reviews count too. A provider that rejected the response after billing
// the prompt still spent the tokens.
//
// The window is closed at both ends. created_at is whatever the clock said when
// the review ran, so a host with a wrong clock — a VM restored from a snapshot,
// a container on hardware with a dead RTC — can persist a row dated years
// ahead. With no upper bound that row stays inside every later window, and once
// a few of them exceed the budget autopilot reports "token budget reached" on
// every pass until the date it invented arrives, with nothing in the console
// that can clear it.
func (s *Store) AITokensSince(ctx context.Context, since time.Time) (input, output int, err error) {
	// COALESCE because SUM over no rows is NULL, and an empty window is the
	// normal case on a fresh install.
	err = s.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0) `+
			`FROM ai_reviews WHERE created_at >= ? AND created_at <= ?`,
		formatTime(since), formatTime(time.Now().UTC()),
	).Scan(&input, &output)
	if err != nil {
		return 0, 0, fmt.Errorf("store: sum ai tokens since %s: %w", formatTime(since), err)
	}
	return input, output, nil
}

// scanAIReview decodes one row. It takes the narrow interface *sql.Row and
// *sql.Rows share so the single-row and multi-row paths cannot drift apart in
// column order.
func scanAIReview(row interface{ Scan(...any) error }) (AIReview, error) {
	var (
		r         AIReview
		createdAt string
		verdict   []byte
	)
	if err := row.Scan(
		&r.ID, &r.ScanID, &r.AccountID, &r.AccountName, &r.Provider, &r.Model, &createdAt,
		&r.UnitCount, &r.InputTokens, &r.OutputTokens, &verdict, &r.Error,
	); err != nil {
		// ErrNoRows travels unwrapped so LatestAIReview can tell "no review" from
		// a real failure.
		if errors.Is(err, sql.ErrNoRows) {
			return AIReview{}, err
		}
		return AIReview{}, fmt.Errorf("store: scan ai review row: %w", err)
	}
	var err error
	if r.CreatedAt, err = parseTime(createdAt); err != nil {
		return AIReview{}, err
	}
	if verdict != nil {
		r.Verdict = json.RawMessage(verdict)
	}
	return r, nil
}
