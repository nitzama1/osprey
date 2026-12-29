// Package alert delivers worker notifications to Slack and Teams incoming
// webhooks.
//
// This is the only place in osprey that sends finding text anywhere. It exists
// for the K8s worker (docs/01-mvp-scope.md §2), which is unattended: a drift
// nobody is told about is a drift nobody acts on. The webhook URL is supplied
// by the operator and is the sole destination — there is no vendor endpoint and
// nothing is sent unless a URL is configured.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nitzama1/osprey/internal/model"
)

// postTimeout bounds one webhook delivery. A hung chat endpoint must not stall
// the worker's scan loop behind it.
const postTimeout = 15 * time.Second

// bodyPeek caps how much of a webhook's error response is quoted back. Slack
// answers with a short reason ("invalid_token"); anything longer is a proxy's
// HTML error page and is not worth logging in full.
const bodyPeek = 512

// Alert is one notification. Lines are rendered as a list under the title, in
// the order given, so the caller controls what the reader sees first.
type Alert struct {
	Title    string
	Severity model.Severity
	Lines    []string
	// Footer identifies the scan or account the alert came from. It is the
	// difference between an actionable alert and "something, somewhere".
	Footer string
}

// Notifier delivers an alert. Implementations must be safe for concurrent use.
type Notifier interface {
	Notify(ctx context.Context, a Alert) error
}

// Multi fans one alert out to every configured destination. Every notifier is
// attempted even after one fails: a broken Slack URL must not silence Teams.
type Multi []Notifier

var _ Notifier = Multi(nil)

func (m Multi) Notify(ctx context.Context, a Alert) error {
	var errs []error
	for _, n := range m {
		if n == nil {
			continue
		}
		if err := n.Notify(ctx, a); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Empty reports whether there is nowhere to send. Callers use it to skip
// building alert text that no one would receive.
func (m Multi) Empty() bool {
	for _, n := range m {
		if n != nil {
			return false
		}
	}
	return true
}

// Slack posts to a Slack incoming webhook.
type Slack struct {
	URL    string
	Client *http.Client
}

var _ Notifier = Slack{}

func (s Slack) Notify(ctx context.Context, a Alert) error {
	// mrkdwn, not Block Kit: a single text field renders identically in the
	// desktop, mobile and email digests, and cannot be broken by a finding
	// title that happens to contain a character Block Kit treats as markup.
	var b strings.Builder
	fmt.Fprintf(&b, "*%s %s*", severityIcon(a.Severity), a.Title)
	for _, line := range a.Lines {
		b.WriteString("\n• ")
		b.WriteString(line)
	}
	if a.Footer != "" {
		b.WriteString("\n_")
		b.WriteString(a.Footer)
		b.WriteString("_")
	}

	return post(ctx, s.Client, s.URL, map[string]string{"text": b.String()})
}

// Teams posts an Adaptive Card to a Teams incoming webhook.
//
// The card format is deliberate: Microsoft is retiring Office 365 connectors
// and their MessageCard payload, and Workflows-based webhooks — the
// replacement — accept an Adaptive Card attachment. Sending the legacy shape
// would work today and silently stop working.
type Teams struct {
	URL    string
	Client *http.Client
}

var _ Notifier = Teams{}

func (t Teams) Notify(ctx context.Context, a Alert) error {
	body := []map[string]any{{
		"type":   "TextBlock",
		"text":   severityIcon(a.Severity) + " " + a.Title,
		"weight": "Bolder",
		"size":   "Medium",
		"wrap":   true,
	}}
	for _, line := range a.Lines {
		body = append(body, map[string]any{
			"type": "TextBlock",
			"text": "- " + line,
			"wrap": true,
		})
	}
	if a.Footer != "" {
		body = append(body, map[string]any{
			"type":     "TextBlock",
			"text":     a.Footer,
			"wrap":     true,
			"isSubtle": true,
			"spacing":  "Small",
		})
	}

	return post(ctx, t.Client, t.URL, map[string]any{
		"type": "message",
		"attachments": []map[string]any{{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"type":    "AdaptiveCard",
				"version": "1.4",
				"body":    body,
			},
		}},
	})
}

func post(ctx context.Context, client *http.Client, url string, payload any) error {
	if url == "" {
		return errors.New("alert: no webhook url")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("alert: encode payload: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, postTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("alert: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("alert: post webhook: %w", stripWebhookURL(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		// The body is drained so the connection can be reused across the many
		// alerts one worker cycle sends.
		io.Copy(io.Discard, io.LimitReader(resp.Body, bodyPeek))
		return nil
	}
	peek, _ := io.ReadAll(io.LimitReader(resp.Body, bodyPeek))
	return fmt.Errorf("alert: webhook returned %s: %s", resp.Status, strings.TrimSpace(string(peek)))
}

// stripWebhookURL removes the request URL from an HTTP client error. Slack and
// Teams both encode the delivery token in the URL path, and (*url.Error)'s
// default formatting is "Post \"<url>\": <cause>" — logging that string as-is
// would write a bearer secret to the worker's log on every network blip.
// (*url.Error).Unwrap returns the underlying cause without the URL; anything
// that is not a *url.Error is returned unchanged.
func stripWebhookURL(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) && uerr.Err != nil {
		return uerr.Err
	}
	return err
}

// severityIcon prefixes an alert so a reader triages it from the notification
// preview, before opening the channel.
func severityIcon(s model.Severity) string {
	switch s {
	case model.SeverityCritical:
		return "🔴"
	case model.SeverityHigh:
		return "🟠"
	case model.SeverityMedium:
		return "🟡"
	case model.SeverityLow:
		return "🔵"
	default:
		return "⚪"
	}
}
