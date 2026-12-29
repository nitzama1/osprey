package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/nitzama1/osprey/internal/ai"
	"github.com/nitzama1/osprey/internal/autopilot"
	"github.com/nitzama1/osprey/internal/settings"
)

// testTimeout bounds the "does this account work" probe. It asks the provider
// for one tiny JSON object: a model that has not answered in this long is not
// one to hand a twenty-unit review to.
const testTimeout = 45 * time.Second

// accountView is an AI account as the API reports it. The key is absent by
// construction rather than blanked on the way out — a struct that cannot carry
// a secret cannot leak one.
type accountView struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Provider  string `json:"provider"`
	BaseURL   string `json:"base_url"`
	Model     string `json:"model"`
	Tier      string `json:"tier"`
	Enabled   bool   `json:"enabled"`
	APIKeySet bool   `json:"api_key_set"`
	// Local reports that inference happens on this machine, so no prompt
	// leaves it. It is the one property that changes what the privacy contract
	// means, so the console shows it rather than making the user infer it from
	// the base URL.
	Local bool `json:"local"`
}

type autopilotView struct {
	Enabled            bool   `json:"enabled"`
	AccountID          string `json:"account_id"`
	Interval           string `json:"interval"`
	ScanFirst          bool   `json:"scan_first"`
	Alert              bool   `json:"alert"`
	MonthlyTokenBudget int    `json:"monthly_token_budget"`
	// Spent is the trailing-30-day token total the budget is measured against,
	// so the page can show what is left rather than only what is allowed.
	Spent int `json:"spent"`
	// MinInterval is published so the form can reject a too-tight schedule
	// before the server does.
	MinInterval string `json:"min_interval"`
}

func viewAccount(a ai.Account) accountView {
	return accountView{
		ID: a.ID, Name: a.Name, Provider: string(a.Provider), BaseURL: a.BaseURL,
		Model: a.Model, Tier: string(a.Tier), Enabled: a.Enabled,
		APIKeySet: a.APIKey != "",
		Local:     a.Local(),
	}
}

// accountUpdate is the create/update body. APIKey is a pointer for the same
// reason the other secrets are: the page is never given the key, so an omitted
// field has to mean "keep the stored one".
type accountUpdate struct {
	Name     *string `json:"name"`
	Provider *string `json:"provider"`
	BaseURL  *string `json:"base_url"`
	Model    *string `json:"model"`
	Tier     *string `json:"tier"`
	Enabled  *bool   `json:"enabled"`
	APIKey   *string `json:"api_key"`
}

func (u accountUpdate) apply(a ai.Account) ai.Account {
	if u.Name != nil {
		a.Name = *u.Name
	}
	if u.Provider != nil {
		a.Provider = ai.Provider(*u.Provider)
	}
	if u.BaseURL != nil {
		a.BaseURL = *u.BaseURL
	}
	if u.Model != nil {
		a.Model = *u.Model
	}
	if u.Tier != nil {
		a.Tier = ai.Tier(*u.Tier)
	}
	if u.Enabled != nil {
		a.Enabled = *u.Enabled
	}
	if u.APIKey != nil {
		a.APIKey = *u.APIKey
	}
	return a
}

// GET /api/ai/accounts
func (s *Server) handleAIAccounts(w http.ResponseWriter, r *http.Request) {
	stored, _ := s.loadSettings(r.Context())

	views := make([]accountView, 0, len(stored.AI.Accounts))
	for _, a := range stored.AI.Accounts {
		views = append(views, viewAccount(a))
	}

	in, out, err := s.store.AITokensSince(r.Context(), time.Now().Add(-30*24*time.Hour))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, struct {
		Accounts  []accountView `json:"accounts"`
		Autopilot autopilotView `json:"autopilot"`
	}{
		Accounts: views,
		Autopilot: autopilotView{
			Enabled:            stored.AI.Autopilot.Enabled,
			AccountID:          stored.AI.Autopilot.AccountID,
			Interval:           stored.AI.Autopilot.Interval.String(),
			ScanFirst:          stored.AI.Autopilot.ScanFirst,
			Alert:              stored.AI.Autopilot.Alert,
			MonthlyTokenBudget: stored.AI.Autopilot.MonthlyTokenBudget,
			Spent:              in + out,
			MinInterval:        settings.MinAutopilotInterval.String(),
		},
	})
}

// POST /api/ai/accounts
func (s *Server) handleCreateAIAccount(w http.ResponseWriter, r *http.Request) {
	var update accountUpdate
	if err := decodeJSONBody(r, &update); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	id, err := newAccountID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	account := update.apply(ai.Account{ID: id, Enabled: true, Tier: ai.TierFrontier})
	s.mutateAI(w, r, func(cfg *settings.Settings) error {
		cfg.AI.Accounts = append(cfg.AI.Accounts, account)
		return nil
	})
}

// PUT /api/ai/accounts/{id}
func (s *Server) handleUpdateAIAccount(w http.ResponseWriter, r *http.Request) {
	var update accountUpdate
	if err := decodeJSONBody(r, &update); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	id := r.PathValue("id")
	s.mutateAI(w, r, func(cfg *settings.Settings) error {
		for i := range cfg.AI.Accounts {
			if cfg.AI.Accounts[i].ID == id {
				cfg.AI.Accounts[i] = update.apply(cfg.AI.Accounts[i])
				return nil
			}
		}
		return fmt.Errorf("no AI account with id %q", id)
	})
}

// DELETE /api/ai/accounts/{id}
func (s *Server) handleDeleteAIAccount(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mutateAI(w, r, func(cfg *settings.Settings) error {
		kept := cfg.AI.Accounts[:0]
		found := false
		for _, a := range cfg.AI.Accounts {
			if a.ID == id {
				found = true
				continue
			}
			kept = append(kept, a)
		}
		if !found {
			return fmt.Errorf("no AI account with id %q", id)
		}
		cfg.AI.Accounts = kept
		// Autopilot must not be left pointing at an account that no longer
		// exists: it would fail every pass with a confusing message instead of
		// telling the user it has nothing to run as.
		if cfg.AI.Autopilot.AccountID == id {
			cfg.AI.Autopilot.AccountID = ""
			cfg.AI.Autopilot.Enabled = false
		}
		return nil
	})
}

// PUT /api/ai/autopilot
func (s *Server) handleAutopilot(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled            *bool   `json:"enabled"`
		AccountID          *string `json:"account_id"`
		Interval           *string `json:"interval"`
		ScanFirst          *bool   `json:"scan_first"`
		Alert              *bool   `json:"alert"`
		MonthlyTokenBudget *int    `json:"monthly_token_budget"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	// Only turning autopilot on is gated. Switching it off has to work whatever
	// the entitlement says, or an expired trial would leave the user locked
	// inside a schedule they cannot cancel.
	if body.Enabled != nil && *body.Enabled {
		if !s.requireEntitlement(w, r, "autopilot") {
			return
		}
	}

	s.mutateAI(w, r, func(cfg *settings.Settings) error {
		auto := &cfg.AI.Autopilot
		assign(&auto.Enabled, body.Enabled)
		assign(&auto.AccountID, body.AccountID)
		assign(&auto.ScanFirst, body.ScanFirst)
		assign(&auto.Alert, body.Alert)
		assign(&auto.MonthlyTokenBudget, body.MonthlyTokenBudget)
		if body.Interval != nil {
			parsed, err := parseDuration(*body.Interval)
			if err != nil {
				return fmt.Errorf("autopilot interval: %w", err)
			}
			auto.Interval = parsed
		}
		return nil
	})
}

// mutateAI applies one change to the stored AI configuration and answers with
// the whole configuration, so the page never has to reconstruct what the server
// decided.
func (s *Server) mutateAI(w http.ResponseWriter, r *http.Request, change func(*settings.Settings) error) {
	ctx := r.Context()
	cfg, _ := s.loadSettings(ctx)
	if err := change(&cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := settings.Save(ctx, s.store, cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.handleAIAccounts(w, r)
}

// POST /api/ai/accounts/{id}/test
//
// Asks the provider for one trivial JSON object. It is the only way to tell a
// wrong key from a wrong model name from an endpoint that is not running,
// before the user waits out a full review to find out.
func (s *Server) handleTestAIAccount(w http.ResponseWriter, r *http.Request) {
	// Gated like every other model call: trivial or not, this one is billed by
	// the provider, and an expired install that can still reach an LLM through
	// osprey is a paywall with a hole in it.
	if !s.requireEntitlement(w, r, "testing an AI account") {
		return
	}
	cfg, _ := s.loadSettings(r.Context())
	account, ok := cfg.Account(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "no AI account with id "+r.PathValue("id"))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), testTimeout)
	defer cancel()

	result := struct {
		OK     bool   `json:"ok"`
		Detail string `json:"detail"`
	}{}

	client, err := ai.NewClient(account, nil)
	if err != nil {
		result.Detail = err.Error()
		writeJSON(w, http.StatusOK, result)
		return
	}

	resp, err := client.Complete(ctx, ai.Request{
		System:          "Reply with the JSON object {\"ok\": true}. Nothing else.",
		Messages:        []ai.Message{{Role: ai.RoleUser, Content: "ping"}},
		Schema:          json.RawMessage(`{"type":"object","properties":{"ok":{"type":"boolean"}},"required":["ok"],"additionalProperties":false}`),
		SchemaName:      "osprey_ping",
		MaxOutputTokens: 64,
	})
	if err != nil {
		result.Detail = err.Error()
		writeJSON(w, http.StatusOK, result)
		return
	}

	result.OK = true
	result.Detail = fmt.Sprintf("%s answered in %s, %d+%d tokens",
		resp.Model, account.Provider, resp.Usage.InputTokens, resp.Usage.OutputTokens)
	writeJSON(w, http.StatusOK, result)
}

// GET /api/scans/{id}/reviews
func (s *Server) handleScanReviews(w http.ResponseWriter, r *http.Request) {
	id, ok := scanIDParam(w, r)
	if !ok {
		return
	}
	reviews, err := s.store.AIReviewsForScan(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	type reviewView struct {
		ID           int64           `json:"id"`
		AccountName  string          `json:"account_name"`
		Provider     string          `json:"provider"`
		Model        string          `json:"model"`
		CreatedAt    string          `json:"created_at"`
		UnitCount    int             `json:"unit_count"`
		InputTokens  int             `json:"input_tokens"`
		OutputTokens int             `json:"output_tokens"`
		Verdict      json.RawMessage `json:"verdict,omitempty"`
		Error        string          `json:"error,omitempty"`
	}

	views := make([]reviewView, 0, len(reviews))
	for _, review := range reviews {
		views = append(views, reviewView{
			ID: review.ID, AccountName: review.AccountName, Provider: review.Provider,
			Model: review.Model, CreatedAt: review.CreatedAt.Format(time.RFC3339),
			UnitCount: review.UnitCount, InputTokens: review.InputTokens,
			OutputTokens: review.OutputTokens, Verdict: review.Verdict, Error: review.Error,
		})
	}
	writeJSON(w, http.StatusOK, struct {
		Reviews []reviewView `json:"reviews"`
	}{Reviews: views})
}

// POST /api/scans/{id}/review
//
// Starts a review and returns immediately. A twenty-unit review is minutes of
// work against a remote provider; holding the request open for it would make
// the console look hung and would die with the first proxy timeout. The result
// arrives in the reviews list.
func (s *Server) handleStartReview(w http.ResponseWriter, r *http.Request) {
	id, ok := scanIDParam(w, r)
	if !ok {
		return
	}

	if !s.requireEntitlement(w, r, "AI review") {
		return
	}

	cfg, _ := s.loadSettings(r.Context())

	var body struct {
		AccountID string `json:"account_id"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSONBody(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
			return
		}
	}
	accountID := body.AccountID
	if accountID == "" {
		accountID = cfg.AI.Autopilot.AccountID
	}
	account, ok := cfg.Account(accountID)
	if !ok {
		writeError(w, http.StatusBadRequest,
			"no AI account selected: configure one in Settings before asking for a review")
		return
	}

	record, found, err := s.store.ScanRecordByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, fmt.Sprintf("scan %d not found", id))
		return
	}

	runner := &autopilot.Runner{
		Store:    s.store,
		Settings: func(context.Context) (settings.Settings, error) { return cfg, nil },
	}
	// Detached from the request for the same reason a scan is: the response is
	// already written by the time the model answers.
	ctx := context.WithoutCancel(r.Context())
	go func() {
		if _, err := runner.Review(ctx, account, record); err != nil {
			// The failure is recorded as a review; this is only for an operator
			// watching the server's output.
			fmt.Printf("ai review of scan %d failed: %v\n", id, err)
		}
	}()

	writeJSON(w, http.StatusAccepted, struct {
		Started   bool   `json:"started"`
		AccountID string `json:"account_id"`
	}{Started: true, AccountID: account.ID})
}

// newAccountID returns an opaque identifier. It is random rather than derived
// from the name so that renaming an account does not orphan the reviews that
// reference it.
func newAccountID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("web: generate account id: %w", err)
	}
	return "acc-" + hex.EncodeToString(b[:]), nil
}
