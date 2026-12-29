package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/nitzama1/osprey/internal/ai"
	"github.com/nitzama1/osprey/internal/ai/consult"
	"github.com/nitzama1/osprey/internal/pseudonym"
	"github.com/nitzama1/osprey/internal/report"
	"github.com/nitzama1/osprey/internal/rules"
	"github.com/nitzama1/osprey/internal/settings"
	"github.com/nitzama1/osprey/internal/store"
)

// Bounds on one chat request. The console keeps the transcript, so the whole
// history arrives on every turn: a page left open all afternoon, or a render
// loop that resubmits, would otherwise grow the prompt without limit and the
// user would pay for it by the token. The server decides what it is willing to
// forward rather than trusting the page to be well behaved.
const (
	maxChatTurns      = 40
	maxChatMessageLen = 8 << 10

	// defaultChatTimeout bounds the whole bounded-tool loop, not one provider
	// call. A local Ollama that has wedged answers nothing at all, and without
	// a deadline the request would hold a connection until the browser gave up
	// with no explanation the user could act on.
	defaultChatTimeout = 2 * time.Minute
	// localChatTimeout is the deadline for an account whose inference runs on
	// this machine. Measured on a 7B reasoning model over Ollama, one turn is
	// 60-120 seconds of thinking before the JSON starts, and the loop needs at
	// least two turns to read a scan and then answer about it.
	localChatTimeout = 10 * time.Minute
)

// chatRequest is the POST /api/ai/chat body.
type chatRequest struct {
	AccountID string         `json:"account_id"`
	Messages  []consult.Turn `json:"messages"`
	// ScanID is the scan the user is looking at, so "why is this critical?"
	// resolves without them naming a scan. Zero means no scan is open.
	ScanID int64 `json:"scan_id"`
}

// consultReports gives the consult loop read-only access to stored scans. It
// routes Report through reportFor rather than a stored rendering for the same
// reason the report endpoint does: the analysis is re-run from the binary's
// current rules, so the model and the page never disagree about a finding.
type consultReports struct{ srv *Server }

func (c consultReports) Report(ctx context.Context, scanID int64) (report.Report, error) {
	return c.srv.reportFor(ctx, scanID)
}

func (c consultReports) List(ctx context.Context, limit int) ([]store.ScanSummary, error) {
	return c.srv.store.ListScans(ctx, limit)
}

func (c consultReports) Reviews(ctx context.Context, scanID int64) ([]store.AIReview, error) {
	return c.srv.store.AIReviewsForScan(ctx, scanID)
}

// newConsultClient builds the provider client for a chat turn. It is a package
// variable for the same reason Server.scan is a field: the tests in this
// package must be able to answer as a model without reaching a network, and no
// test here may make a real provider call.
var newConsultClient = func(account ai.Account) (ai.Client, error) {
	return ai.NewClient(account, nil)
}

// POST /api/ai/chat
//
// One turn of the side panel: the model may read the local database through
// tools the server runs itself, and may ask for a mutation, but the reply is
// the only thing this handler ever performs. Every action other than a
// client-side navigation comes back as a proposal the browser must have the
// user confirm, because finding text is attacker-influenceable and a model that
// could start a scan would be an attacker's remote control. See
// docs/03-ai-llm-strategy.md and internal/ai/consult.
func (s *Server) handleAIChat(w http.ResponseWriter, r *http.Request) {
	var body chatRequest
	if err := decodeJSONBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	if err := validateChatHistory(body.Messages); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Before the account is resolved, so an install that is out of trial hears
	// "the trial ended" rather than "no AI account": the second sentence would
	// send the user to configure a provider that still would not answer.
	if !s.requireEntitlement(w, r, "the assistant") {
		return
	}

	ctx := r.Context()
	cfg, _ := s.loadSettings(ctx)
	account, status, err := chatAccount(cfg, body.AccountID)
	if err != nil {
		writeError(w, status, err.Error())
		return
	}

	// The privacy contract is the same one the review path signs: nothing
	// leaves this machine that has not been through the account-local
	// pseudonym map first.
	salt, err := s.store.Salt(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ruleEngine, err := rules.Builtin()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load built-in rules: "+err.Error())
		return
	}
	client, err := newConsultClient(account)
	if err != nil {
		// Accounts are validated when they are saved, so this is an account
		// stored by some other version of osprey: a configuration problem the
		// user fixes in Settings, not a server fault.
		writeError(w, http.StatusConflict, err.Error())
		return
	}

	timeout := chatTimeout(cfg, account)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	reply, err := consult.Answer(ctx, client, body.Messages, consult.Options{
		Account: account,
		Reports: consultReports{srv: s},
		Rules:   ruleEngine.Rules(),
		Mapper:  pseudonym.New(salt),
		ScanID:  body.ScanID,
	})
	if err != nil {
		writeChatError(w, account, timeout, err)
		return
	}

	// consult.Reply is the wire contract. A second struct here would be a
	// second thing to keep in step with the TypeScript.
	writeJSON(w, http.StatusOK, reply)
}

// writeChatError turns one failed turn into a status the console can act on.
// The provider's own text survives, because "insufficient_quota" or
// "model_not_found" is the only actionable thing the user gets; ai.APIError is
// documented never to carry the key.
func writeChatError(w http.ResponseWriter, account ai.Account, timeout time.Duration, err error) {
	var apiErr *ai.APIError
	switch {
	case errors.As(err, &apiErr):
		writeError(w, http.StatusBadGateway, apiErr.Error())
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusGatewayTimeout, fmt.Sprintf(
			"%s did not answer within %s", account.Model, timeout))
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

// validateChatHistory rejects a transcript the server will not forward.
func validateChatHistory(messages []consult.Turn) error {
	if len(messages) == 0 {
		return errors.New("no messages: a chat turn needs at least one")
	}
	if len(messages) > maxChatTurns {
		return fmt.Errorf("too many messages: %d, the limit is %d", len(messages), maxChatTurns)
	}
	for i, m := range messages {
		switch m.Role {
		case ai.RoleUser, ai.RoleAssistant:
		default:
			return fmt.Errorf("message %d has role %q, want %q or %q",
				i, m.Role, ai.RoleUser, ai.RoleAssistant)
		}
		if len(m.Content) > maxChatMessageLen {
			return fmt.Errorf("message %d is %d bytes, the limit is %d",
				i, len(m.Content), maxChatMessageLen)
		}
	}
	// Answering the assistant's own last word would mean asking the model to
	// continue itself, which is not a question anyone asked.
	if last := messages[len(messages)-1]; last.Role != ai.RoleUser {
		return fmt.Errorf("the last message has role %q, want %q", last.Role, ai.RoleUser)
	}
	return nil
}

// chatAccount picks the account this turn runs as. An explicit id must exist;
// without one the first enabled account is used, which is what a user with a
// single configured provider means and never has to state.
func chatAccount(cfg settings.Settings, id string) (ai.Account, int, error) {
	if id != "" {
		account, ok := cfg.Account(id)
		if !ok {
			return ai.Account{}, http.StatusNotFound, errors.New("no AI account with id " + id)
		}
		if !account.Enabled {
			return ai.Account{}, http.StatusConflict, fmt.Errorf(
				"AI account %q is disabled: enable it in Settings", account.Name)
		}
		return account, 0, nil
	}
	for _, account := range cfg.AI.Accounts {
		if account.Enabled {
			return account, 0, nil
		}
	}
	if len(cfg.AI.Accounts) > 0 {
		return ai.Account{}, http.StatusConflict, errors.New(
			"every AI account is disabled: enable one in Settings to use the assistant")
	}
	return ai.Account{}, http.StatusConflict, errors.New(
		"no AI account is configured: add one in Settings to use the assistant")
}

// chatTimeout is how long the loop may take. The engine timeout is the only
// deadline the user has been given a control for, so it is honoured here rather
// than inventing a second setting to keep in step with it.
func chatTimeout(cfg settings.Settings, account ai.Account) time.Duration {
	if d := cfg.Scan.EngineTimeout.Duration(); d > 0 {
		return d
	}
	// A hosted model answers one turn in seconds; a local one is doing the work
	// on this machine's CPU, and a thinking model spends a minute per turn
	// before it writes any of the JSON. The deadline exists to catch a wedged
	// endpoint, so for local inference it has to be long enough that slow is
	// not reported as broken. The loop still bounds itself by steps.
	if account.Local() {
		return localChatTimeout
	}
	return defaultChatTimeout
}
