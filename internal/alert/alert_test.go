package alert

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/nitzama1/osprey/internal/model"
)

func testAlert() Alert {
	return Alert{
		Title:    "2 new findings on 123456789012",
		Severity: model.SeverityCritical,
		Lines: []string{
			"critical AWS-0107 arn:aws:ec2:eu-west-1:123456789012:security-group/sg-1",
			"high CVE-2024-1234 1234.dkr.ecr.eu-west-1.amazonaws.com/api:v3",
		},
		Footer: "osprey scan 42",
	}
}

// capture records one webhook delivery.
type capture struct {
	mu      sync.Mutex
	calls   int
	body    []byte
	ctype   string
	status  int
	replyTo string
}

func (c *capture) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.calls++
		c.body = body
		c.ctype = r.Header.Get("Content-Type")
		status := c.status
		reply := c.replyTo
		c.mu.Unlock()

		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		if reply == "" {
			reply = "ok"
		}
		io.WriteString(w, reply)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSlackPayload(t *testing.T) {
	t.Parallel()

	c := &capture{}
	srv := c.server(t)

	if err := (Slack{URL: srv.URL}).Notify(context.Background(), testAlert()); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	if c.ctype != "application/json" {
		t.Errorf("content type = %q", c.ctype)
	}

	var payload struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(c.body, &payload); err != nil {
		t.Fatalf("payload is not JSON: %v\n%s", err, c.body)
	}
	// Every line has to survive: the alert is the only view an unattended
	// operator gets, and a dropped finding is a missed one.
	for _, want := range []string{"2 new findings on 123456789012", "AWS-0107", "CVE-2024-1234", "osprey scan 42"} {
		if !strings.Contains(payload.Text, want) {
			t.Errorf("slack text is missing %q:\n%s", want, payload.Text)
		}
	}
}

func TestTeamsSendsAnAdaptiveCard(t *testing.T) {
	t.Parallel()

	c := &capture{}
	srv := c.server(t)

	if err := (Teams{URL: srv.URL}).Notify(context.Background(), testAlert()); err != nil {
		t.Fatalf("Notify: %v", err)
	}

	var payload struct {
		Type        string `json:"type"`
		Attachments []struct {
			ContentType string `json:"contentType"`
			Content     struct {
				Type    string `json:"type"`
				Version string `json:"version"`
				Body    []struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"body"`
			} `json:"content"`
		} `json:"attachments"`
	}
	if err := json.Unmarshal(c.body, &payload); err != nil {
		t.Fatalf("payload is not JSON: %v\n%s", err, c.body)
	}

	if payload.Type != "message" || len(payload.Attachments) != 1 {
		t.Fatalf("payload = %+v, want one message attachment", payload)
	}
	att := payload.Attachments[0]
	// The Workflows webhook that replaces retired Office 365 connectors rejects
	// anything but this content type.
	if att.ContentType != "application/vnd.microsoft.card.adaptive" {
		t.Errorf("content type = %q", att.ContentType)
	}
	if att.Content.Type != "AdaptiveCard" {
		t.Errorf("card type = %q", att.Content.Type)
	}

	var text strings.Builder
	for _, block := range att.Content.Body {
		if block.Type != "TextBlock" {
			t.Errorf("unexpected block type %q", block.Type)
		}
		text.WriteString(block.Text)
		text.WriteByte('\n')
	}
	for _, want := range []string{"2 new findings", "AWS-0107", "CVE-2024-1234", "osprey scan 42"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("card is missing %q:\n%s", want, text.String())
		}
	}
}

func TestWebhookFailureIsReported(t *testing.T) {
	t.Parallel()

	c := &capture{status: http.StatusForbidden, replyTo: "invalid_token"}
	srv := c.server(t)

	err := (Slack{URL: srv.URL}).Notify(context.Background(), testAlert())
	if err == nil {
		t.Fatal("a 403 was reported as success")
	}
	// The remote reason is what tells the operator to rotate the URL, so it has
	// to survive into the error.
	if !strings.Contains(err.Error(), "invalid_token") {
		t.Errorf("error %q does not quote the webhook's reason", err)
	}
}

// The webhook URL is a bearer secret: Slack and Teams both encode the
// delivery token in the path, so *url.Error's default "Post \"<url>\": ..."
// formatting would write it straight into whatever logs the worker's error.
func TestPostErrorDoesNotLeakTheWebhookURL(t *testing.T) {
	t.Parallel()

	const secretURL = "http://127.0.0.1:1/services/SECRETTOKEN"
	err := (Slack{URL: secretURL}).Notify(context.Background(), testAlert())
	if err == nil {
		t.Fatal("a connection to a closed port was reported as success")
	}
	if strings.Contains(err.Error(), "SECRETTOKEN") {
		t.Fatalf("error leaked the webhook URL: %v", err)
	}
}

func TestNoURLIsAnError(t *testing.T) {
	t.Parallel()

	if err := (Slack{}).Notify(context.Background(), testAlert()); err == nil {
		t.Error("Slack with no URL reported success")
	}
	if err := (Teams{}).Notify(context.Background(), testAlert()); err == nil {
		t.Error("Teams with no URL reported success")
	}
}

// One dead destination must not silence the others, and the failure must still
// be reported rather than swallowed.
func TestMultiDeliversToEveryDestination(t *testing.T) {
	t.Parallel()

	good := &capture{}
	goodSrv := good.server(t)
	bad := &capture{status: http.StatusInternalServerError}
	badSrv := bad.server(t)

	m := Multi{Slack{URL: badSrv.URL}, Slack{URL: goodSrv.URL}, nil}
	err := m.Notify(context.Background(), testAlert())
	if err == nil {
		t.Fatal("a failing destination was reported as success")
	}
	if good.calls != 1 {
		t.Errorf("healthy destination received %d alerts, want 1", good.calls)
	}
	if bad.calls != 1 {
		t.Errorf("failing destination received %d alerts, want 1", bad.calls)
	}
}

func TestMultiEmpty(t *testing.T) {
	t.Parallel()

	if !(Multi{}).Empty() || !(Multi{nil, nil}).Empty() {
		t.Error("a notifier list with nothing in it reported destinations")
	}
	if (Multi{Slack{URL: "https://example.invalid"}}).Empty() {
		t.Error("a configured destination reported empty")
	}
}

func TestNotifyRespectsContext(t *testing.T) {
	t.Parallel()

	c := &capture{}
	srv := c.server(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := (Slack{URL: srv.URL}).Notify(ctx, testAlert())
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Notify error = %v, want context.Canceled", err)
	}
}
