package ai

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
	"unicode/utf8"
)

// schemaJSON is deliberately indented: the adapters must compact it, because
// its whitespace would otherwise be input tokens the per-unit budget of
// docs/03-ai-llm-strategy.md §2 pays for on every call.
const schemaJSON = `{
  "type": "object",
  "properties": {
    "verdict": { "type": "string" }
  },
  "required": ["verdict"]
}`

const compactSchemaJSON = `{"type":"object","properties":{"verdict":{"type":"string"}},"required":["verdict"]}`

// capture records the one request a test server received.
type capture struct {
	mu     sync.Mutex
	method string
	path   string
	header http.Header
	body   []byte
}

func (c *capture) record(r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.method, c.path, c.header, c.body = r.Method, r.URL.Path, r.Header.Clone(), body
}

// fields decodes the recorded request body as a JSON object, so a test can
// assert both the value of a field and whether it was sent at all.
func (c *capture) fields(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var got map[string]json.RawMessage
	if err := json.Unmarshal(c.body, &got); err != nil {
		t.Fatalf("request body is not a JSON object: %v (%s)", err, c.body)
	}
	return got
}

func (c *capture) get(t *testing.T, key string) string {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.header.Get(key)
}

// newServer replies with status and reply to whatever it is sent, recording the
// request. Every test in this package runs against it: nothing here touches the
// network.
func newServer(t *testing.T, status int, reply string) (*capture, string) {
	t.Helper()
	rec := &capture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, reply)
	}))
	t.Cleanup(srv.Close)
	return rec, srv.URL
}

func mustClient(t *testing.T, a Account) Client {
	t.Helper()
	c, err := NewClient(a, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func analysisRequest() Request {
	return Request{
		System:          "You analyse pseudonymized findings.",
		Messages:        []Message{{Role: RoleUser, Content: "unit res-a1b2c3 is internet facing"}},
		Schema:          json.RawMessage(schemaJSON),
		SchemaName:      "unit_verdict",
		MaxOutputTokens: 1500,
	}
}

func TestOpenAICompatibleSendsSchemaConstrainedRequest(t *testing.T) {
	t.Parallel()

	const reply = `{"model":"gpt-5-2025-08-01","choices":[{"message":{"role":"assistant","content":"{\"verdict\":\"exposed\"}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1234,"completion_tokens":56}}`

	tests := []struct {
		name     string
		provider Provider
		apiKey   string
		wantAuth string
		// OpenAI's current models reject max_tokens; Ollama and most
		// self-hosted gateways only understand it.
		wantTokenField string
		otherField     string
	}{
		{
			name:           "openai uses max_completion_tokens and bearer auth",
			provider:       ProviderOpenAI,
			apiKey:         "sk-live-key",
			wantAuth:       "Bearer sk-live-key",
			wantTokenField: "max_completion_tokens",
			otherField:     "max_tokens",
		},
		{
			name:           "ollama uses max_tokens and no auth header",
			provider:       ProviderOllama,
			wantTokenField: "max_tokens",
			otherField:     "max_completion_tokens",
		},
		{
			name:           "openai-compatible gateway with a key",
			provider:       ProviderOpenAICompatible,
			apiKey:         "gateway-token",
			wantAuth:       "Bearer gateway-token",
			wantTokenField: "max_tokens",
			otherField:     "max_completion_tokens",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec, url := newServer(t, http.StatusOK, reply)
			client := mustClient(t, Account{
				Name: "test", Provider: tc.provider, Model: "gpt-5",
				BaseURL: url + "/", APIKey: tc.apiKey, Tier: TierFrontier,
			})

			resp, err := client.Complete(context.Background(), analysisRequest())
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}

			if rec.method != http.MethodPost || rec.path != "/chat/completions" {
				t.Errorf("sent %s %s, want POST /chat/completions", rec.method, rec.path)
			}
			if got := rec.get(t, "Authorization"); got != tc.wantAuth {
				t.Errorf("Authorization = %q, want %q", got, tc.wantAuth)
			}

			fields := rec.fields(t)
			if got := string(fields["model"]); got != `"gpt-5"` {
				t.Errorf("model = %s, want \"gpt-5\"", got)
			}
			if got := string(fields["temperature"]); got != "0" {
				t.Errorf("temperature = %s, want 0 so a rerun does not reshuffle its narrative", got)
			}
			if got := string(fields[tc.wantTokenField]); got != "1500" {
				t.Errorf("%s = %s, want 1500", tc.wantTokenField, got)
			}
			if _, ok := fields[tc.otherField]; ok {
				t.Errorf("%s was sent as well; providers reject the pair", tc.otherField)
			}

			var msgs []wireMessage
			if err := json.Unmarshal(fields["messages"], &msgs); err != nil {
				t.Fatalf("messages: %v", err)
			}
			want := []wireMessage{
				{Role: "system", Content: "You analyse pseudonymized findings."},
				{Role: RoleUser, Content: "unit res-a1b2c3 is internet facing"},
			}
			if len(msgs) != len(want) || msgs[0] != want[0] || msgs[1] != want[1] {
				t.Errorf("messages = %+v, want the system prompt first then %+v", msgs, want)
			}

			var format openAIResponseFormat
			if err := json.Unmarshal(fields["response_format"], &format); err != nil {
				t.Fatalf("response_format: %v", err)
			}
			if format.Type != "json_schema" || !format.JSONSchema.Strict {
				t.Errorf("response_format = %+v, want type json_schema with strict:true", format)
			}
			if format.JSONSchema.Name != "unit_verdict" {
				t.Errorf("schema name = %q, want unit_verdict", format.JSONSchema.Name)
			}
			if got := string(format.JSONSchema.Schema); got != compactSchemaJSON {
				t.Errorf("schema = %s, want it compacted to %s", got, compactSchemaJSON)
			}

			if got := string(resp.Content); got != `{"verdict":"exposed"}` {
				t.Errorf("Content = %s, want the model's object", got)
			}
			// The response's own model id is reported, not the configured one:
			// "gpt-5" resolves to a dated snapshot, and the snapshot is what a
			// user needs when a verdict is questioned later.
			if resp.Model != "gpt-5-2025-08-01" {
				t.Errorf("Model = %q, want the model the provider reported", resp.Model)
			}
			if resp.Usage != (Usage{InputTokens: 1234, OutputTokens: 56}) {
				t.Errorf("Usage = %+v, want {1234 56}", resp.Usage)
			}
		})
	}
}

func TestAnthropicStatesSchemaInSystemPromptAndExtractsObject(t *testing.T) {
	t.Parallel()

	// A realistic Claude answer: prose around the object, a thinking block
	// before it, and a brace inside a string value.
	const reply = `{"model":"claude-sonnet-4-20250514",
	  "content":[
	    {"type":"thinking","text":"the unit {looks} exposed"},
	    {"type":"text","text":"Here is the verdict:\n{\"verdict\":\"exposed\",\"note\":\"policy allows ${aws:PrincipalArn} everywhere\"}\nLet me know if you need more."}
	  ],
	  "stop_reason":"end_turn",
	  "usage":{"input_tokens":2048,"output_tokens":128}}`

	rec, url := newServer(t, http.StatusOK, reply)
	client := mustClient(t, Account{
		Name: "work claude", Provider: ProviderAnthropic, Model: "claude-sonnet-4",
		BaseURL: url, APIKey: "sk-ant-key", Tier: TierFrontier,
	})

	resp, err := client.Complete(context.Background(), analysisRequest())
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}

	if rec.method != http.MethodPost || rec.path != "/messages" {
		t.Errorf("sent %s %s, want POST /messages", rec.method, rec.path)
	}
	if got := rec.get(t, "X-Api-Key"); got != "sk-ant-key" {
		t.Errorf("x-api-key = %q, want the account key", got)
	}
	if got := rec.get(t, "Anthropic-Version"); got != anthropicVersion {
		t.Errorf("anthropic-version = %q, want %q", got, anthropicVersion)
	}
	if got := rec.get(t, "Authorization"); got != "" {
		t.Errorf("Authorization = %q, want it unset: this API authenticates with x-api-key", got)
	}

	fields := rec.fields(t)
	if got := string(fields["model"]); got != `"claude-sonnet-4"` {
		t.Errorf("model = %s, want \"claude-sonnet-4\"", got)
	}
	if got := string(fields["max_tokens"]); got != "1500" {
		t.Errorf("max_tokens = %s, want 1500", got)
	}
	if _, ok := fields["response_format"]; ok {
		t.Error("response_format was sent; this endpoint has no schema mode and rejects it")
	}

	var system string
	if err := json.Unmarshal(fields["system"], &system); err != nil {
		t.Fatalf("system: %v", err)
	}
	if !strings.HasPrefix(system, "You analyse pseudonymized findings.") {
		t.Errorf("system = %q, want the caller's prompt first", system)
	}
	if !strings.Contains(system, compactSchemaJSON) {
		t.Errorf("system = %q, want the compacted schema stated in it", system)
	}
	if !strings.Contains(system, "unit_verdict") {
		t.Errorf("system = %q, want the schema name stated in it", system)
	}

	// The instruction must not leak into the user turn, where a crafted
	// resource name could sit next to it and try to talk over it.
	var msgs []wireMessage
	if err := json.Unmarshal(fields["messages"], &msgs); err != nil {
		t.Fatalf("messages: %v", err)
	}
	if len(msgs) != 1 || msgs[0].Role != RoleUser || strings.Contains(msgs[0].Content, "JSON Schema") {
		t.Errorf("messages = %+v, want only the caller's user turn", msgs)
	}

	want := `{"verdict":"exposed","note":"policy allows ${aws:PrincipalArn} everywhere"}`
	if got := string(resp.Content); got != want {
		t.Errorf("Content = %s, want %s", got, want)
	}
	if resp.Usage != (Usage{InputTokens: 2048, OutputTokens: 128}) {
		t.Errorf("Usage = %+v, want {2048 128}", resp.Usage)
	}
	if resp.Model != "claude-sonnet-4-20250514" {
		t.Errorf("Model = %q, want the model the provider reported", resp.Model)
	}
}

func TestNonSuccessCarriesProviderMessage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		provider      Provider
		status        int
		reply         string
		wantMessage   string
		wantRetryable bool
	}{
		{
			// The provider's own reason is the only actionable thing the user
			// gets, so it survives into the error.
			name:          "openai rate limit",
			provider:      ProviderOpenAI,
			status:        http.StatusTooManyRequests,
			reply:         `{"error":{"message":"Rate limit reached for gpt-5","type":"rate_limit_error","code":"rate_limit_exceeded"}}`,
			wantMessage:   "Rate limit reached for gpt-5",
			wantRetryable: true,
		},
		{
			name:        "openai quota",
			provider:    ProviderOpenAI,
			status:      http.StatusForbidden,
			reply:       `{"error":{"message":"You exceeded your current quota","type":"insufficient_quota"}}`,
			wantMessage: "You exceeded your current quota",
		},
		{
			// Ollama answers with a bare string in the error field.
			name:        "ollama model not found",
			provider:    ProviderOllama,
			status:      http.StatusNotFound,
			reply:       `{"error":"model \"llama9\" not found, try pulling it first"}`,
			wantMessage: `model "llama9" not found, try pulling it first`,
		},
		{
			// vLLM-style gateways put the reason at the top level.
			name:        "gateway top-level message",
			provider:    ProviderOpenAICompatible,
			status:      http.StatusBadRequest,
			reply:       `{"object":"error","message":"model_not_found","type":"invalid_request_error"}`,
			wantMessage: "model_not_found",
		},
		{
			// A proxy's non-JSON body still has to say something.
			name:          "html error page falls back to an excerpt",
			provider:      ProviderOpenAICompatible,
			status:        http.StatusBadGateway,
			reply:         "<html><body>502 Bad Gateway</body></html>",
			wantMessage:   "502 Bad Gateway",
			wantRetryable: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, url := newServer(t, tc.status, tc.reply)
			client := mustClient(t, Account{
				Name: "test", Provider: tc.provider, Model: "llama9",
				BaseURL: url, APIKey: "sk-live-key",
			})

			_, err := client.Complete(context.Background(), analysisRequest())
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("Complete() = %v, want an *APIError", err)
			}
			if apiErr.StatusCode != tc.status {
				t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, tc.status)
			}
			if !strings.Contains(apiErr.Message, tc.wantMessage) {
				t.Errorf("Message = %q, want it to contain %q", apiErr.Message, tc.wantMessage)
			}
			if !strings.Contains(apiErr.Error(), tc.wantMessage) {
				t.Errorf("Error() = %q, want it to contain %q", apiErr.Error(), tc.wantMessage)
			}
			if !strings.Contains(apiErr.Error(), "llama9") {
				t.Errorf("Error() = %q, want the model named", apiErr.Error())
			}
			if apiErr.Retryable() != tc.wantRetryable {
				t.Errorf("Retryable() = %v, want %v", apiErr.Retryable(), tc.wantRetryable)
			}
		})
	}
}

func TestAnthropicErrorIsAlsoAnAPIError(t *testing.T) {
	t.Parallel()

	_, url := newServer(t, http.StatusUnauthorized, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`)
	client := mustClient(t, Account{
		Name: "work claude", Provider: ProviderAnthropic, Model: "claude-sonnet-4",
		BaseURL: url, APIKey: "sk-ant-dead",
	})

	_, err := client.Complete(context.Background(), analysisRequest())
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("Complete() = %v, want an *APIError", err)
	}
	if apiErr.Message != "invalid x-api-key" {
		t.Errorf("Message = %q, want the provider's reason", apiErr.Message)
	}
	// A dead key must not be retried hourly by the autopilot.
	if apiErr.Retryable() {
		t.Error("Retryable() = true for 401, want false")
	}
}

func TestModelThatDoesNotReturnAnObjectIsReported(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		provider Provider
		reply    string
		wantErr  string
	}{
		{
			// Routine with small local models: they ignore the schema and
			// answer in prose. The useful outcome is an error naming the model,
			// so the user changes model or tier.
			name:     "prose instead of json",
			provider: ProviderOllama,
			reply:    `{"choices":[{"message":{"content":"Sure! The bucket looks publicly readable to me."},"finish_reason":"stop"}]}`,
			wantErr:  "did not return a JSON object",
		},
		{
			name:     "markdown fence is not salvaged",
			provider: ProviderOllama,
			reply:    "{\"choices\":[{\"message\":{\"content\":\"```json\\n{\\\"verdict\\\":\\\"exposed\\\"}\\n```\"},\"finish_reason\":\"stop\"}]}",
			wantErr:  "did not return a JSON object",
		},
		{
			// Valid JSON, wrong shape: every caller unmarshals into a struct.
			name:     "array instead of object",
			provider: ProviderOllama,
			reply:    `{"choices":[{"message":{"content":"[{\"verdict\":\"exposed\"}]"},"finish_reason":"stop"}]}`,
			wantErr:  "did not return a JSON object",
		},
		{
			name:     "empty content",
			provider: ProviderOllama,
			reply:    `{"choices":[{"message":{"content":""},"finish_reason":"stop"}]}`,
			wantErr:  "empty response",
		},
		{
			name:     "no choices at all",
			provider: ProviderOllama,
			reply:    `{"choices":[]}`,
			wantErr:  "returned no choices",
		},
		{
			// Truncation is reported as truncation: the caller can raise the
			// cap, which it cannot infer from "invalid JSON".
			name:     "output hit the token cap",
			provider: ProviderOllama,
			reply:    `{"choices":[{"message":{"content":"{\"verdict\":\"expos"},"finish_reason":"length"}]}`,
			wantErr:  "hit the 1500-token output cap",
		},
		{
			name:     "anthropic returned no object",
			provider: ProviderAnthropic,
			reply:    `{"content":[{"type":"text","text":"I cannot help with that."}],"stop_reason":"end_turn"}`,
			wantErr:  "returned no JSON object",
		},
		{
			name:     "anthropic object was cut off mid-string",
			provider: ProviderAnthropic,
			reply:    `{"content":[{"type":"text","text":"{\"verdict\":\"exp"}],"stop_reason":"max_tokens"}`,
			wantErr:  "hit the 1500-token output cap",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, url := newServer(t, http.StatusOK, tc.reply)
			client := mustClient(t, Account{
				Name: "laptop", Provider: tc.provider, Model: "llama3.1:8b",
				BaseURL: url, APIKey: "sk-ant-key", Tier: TierLocalSmall,
			})

			_, err := client.Complete(context.Background(), analysisRequest())
			if err == nil {
				t.Fatal("Complete() = nil error, want a failure")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Complete() = %v, want error containing %q", err, tc.wantErr)
			}
			if !strings.Contains(err.Error(), "llama3.1:8b") {
				t.Errorf("Complete() = %v, want the model named so the user knows what to change", err)
			}
		})
	}
}

func TestExtractJSONObject(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
		ok   bool
	}{
		{
			name: "bare object",
			in:   `{"a":1}`,
			want: `{"a":1}`,
			ok:   true,
		},
		{
			name: "object surrounded by prose",
			in:   "Certainly.\n{\"a\":1}\nHope that helps!",
			want: `{"a":1}`,
			ok:   true,
		},
		{
			name: "nested objects",
			in:   `prefix {"a":{"b":{"c":2}},"d":3} suffix`,
			want: `{"a":{"b":{"c":2}},"d":3}`,
			ok:   true,
		},
		{
			// The case naive brace counting gets wrong: an unbalanced brace
			// inside a string value would end the object early and hand the
			// caller a truncated fragment.
			name: "brace inside a string literal",
			in:   `{"note":"an unclosed { brace","a":1}`,
			want: `{"note":"an unclosed { brace","a":1}`,
			ok:   true,
		},
		{
			name: "closing brace inside a string literal",
			in:   `{"note":"} not the end","a":1}`,
			want: `{"note":"} not the end","a":1}`,
			ok:   true,
		},
		{
			// An escaped quote must not be read as the end of the string, or
			// the brace after it would be counted again.
			name: "escaped quote then brace",
			in:   `{"note":"she said \"{\" loudly","a":1}`,
			want: `{"note":"she said \"{\" loudly","a":1}`,
			ok:   true,
		},
		{
			name: "escaped backslash before a quote",
			in:   `{"path":"C:\\","a":{"b":1}}`,
			want: `{"path":"C:\\","a":{"b":1}}`,
			ok:   true,
		},
		{
			name: "markdown fence",
			in:   "```json\n{\"a\":1}\n```",
			want: `{"a":1}`,
			ok:   true,
		},
		{
			name: "no object at all",
			in:   "I cannot help with that.",
			ok:   false,
		},
		{
			name: "truncated object",
			in:   `{"a":{"b":1}`,
			ok:   false,
		},
		{
			name: "object never closed because the string never closed",
			in:   `{"a":"unterminated`,
			ok:   false,
		},
		{
			name: "empty text",
			in:   "",
			ok:   false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := extractJSONObject(tc.in)
			if ok != tc.ok {
				t.Fatalf("extractJSONObject(%q) ok = %v, want %v (got %q)", tc.in, ok, tc.ok, got)
			}
			if got != tc.want {
				t.Fatalf("extractJSONObject(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if ok && !json.Valid([]byte(got)) {
				t.Errorf("extractJSONObject(%q) = %q, which is not valid JSON", tc.in, got)
			}
		})
	}
}

func TestAPIKeyNeverAppearsInAnError(t *testing.T) {
	t.Parallel()

	const key = "sk-live-do-not-leak-me"

	tests := []struct {
		name     string
		provider Provider
		status   int
		reply    string
	}{
		{
			// The one path where a key could realistically come back: a
			// gateway that echoes the request, headers and all, in its 400.
			name:     "gateway echoes the request headers",
			provider: ProviderOpenAICompatible,
			status:   http.StatusBadRequest,
			reply:    `{"error":{"message":"unexpected request: authorization=Bearer ` + key + `"}}`,
		},
		{
			name:     "openai rejects the key",
			provider: ProviderOpenAI,
			status:   http.StatusUnauthorized,
			reply:    `{"error":{"message":"Incorrect API key provided: sk-l***-me"}}`,
		},
		{
			name:     "anthropic rejects the key",
			provider: ProviderAnthropic,
			status:   http.StatusUnauthorized,
			reply:    `{"error":{"message":"invalid x-api-key"}}`,
		},
		{
			name:     "model answered in prose",
			provider: ProviderOpenAI,
			status:   http.StatusOK,
			reply:    `{"choices":[{"message":{"content":"no idea, sorry"},"finish_reason":"stop"}]}`,
		},
		{
			name:     "response body is not json",
			provider: ProviderAnthropic,
			status:   http.StatusOK,
			reply:    "not json at all",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, url := newServer(t, tc.status, tc.reply)
			client := mustClient(t, Account{
				Name: "test", Provider: tc.provider, Model: "gpt-5",
				BaseURL: url, APIKey: key,
			})

			_, err := client.Complete(context.Background(), analysisRequest())
			if err == nil {
				t.Fatal("Complete() = nil error, want a failure")
			}
			if strings.Contains(err.Error(), key) {
				t.Fatalf("error leaks the API key: %v", err)
			}
		})
	}
}

func TestTransportFailureIsWrappedWithoutTheKey(t *testing.T) {
	t.Parallel()

	const key = "sk-live-do-not-leak-me"
	// A server that is closed before the call: the transport error must name
	// the endpoint, and cannot name the credential, which only ever travels in
	// a header.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()

	client := mustClient(t, Account{Name: "test", Provider: ProviderOpenAI, Model: "gpt-5", BaseURL: url, APIKey: key})
	_, err := client.Complete(context.Background(), analysisRequest())
	if err == nil {
		t.Fatal("Complete() = nil error, want a connection failure")
	}
	if strings.Contains(err.Error(), key) {
		t.Fatalf("error leaks the API key: %v", err)
	}
	if !strings.Contains(err.Error(), "call openai endpoint") {
		t.Errorf("Complete() = %v, want an error naming the failed call", err)
	}
}

func TestCompleteHonoursContextCancellation(t *testing.T) {
	t.Parallel()

	// The per-request context is the real deadline, not the client timeout.
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})

	client := mustClient(t, Account{Name: "laptop", Provider: ProviderOllama, Model: "llama3.1:8b", BaseURL: srv.URL})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := client.Complete(ctx, analysisRequest()); !errors.Is(err, context.Canceled) {
		t.Fatalf("Complete() = %v, want context.Canceled", err)
	}
}

func TestNewClientRejectsUnusableAccountsAndPicksTheAdapter(t *testing.T) {
	t.Parallel()

	if _, err := NewClient(Account{Name: "x", Provider: ProviderOpenAI, Model: "gpt-5"}, nil); err == nil {
		t.Error("NewClient() = nil error for an account with no key, want the validation failure")
	}
	if _, err := NewClient(Account{Name: "x", Provider: "bedrock", Model: "claude"}, nil); err == nil {
		t.Error("NewClient() = nil error for an unknown provider, want a failure")
	}

	tests := []struct {
		provider  Provider
		anthropic bool
	}{
		{ProviderOpenAI, false},
		{ProviderOllama, false},
		{ProviderOpenAICompatible, false},
		{ProviderAnthropic, true},
	}
	for _, tc := range tests {
		t.Run(string(tc.provider), func(t *testing.T) {
			t.Parallel()
			c, err := NewClient(Account{
				Name: "x", Provider: tc.provider, Model: "m",
				BaseURL: "https://llm.internal/v1", APIKey: "k",
			}, nil)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			switch client := c.(type) {
			case *anthropicClient:
				if !tc.anthropic {
					t.Fatalf("provider %s got the anthropic adapter", tc.provider)
				}
				// A default client must still have a timeout, or a wedged
				// connection pins an autopilot goroutine forever.
				if client.http.Timeout == 0 {
					t.Error("default http client has no timeout")
				}
			case *openAIClient:
				if tc.anthropic {
					t.Fatalf("provider %s got the chat-completions adapter", tc.provider)
				}
				if client.http.Timeout == 0 {
					t.Error("default http client has no timeout")
				}
			default:
				t.Fatalf("provider %s got %T", tc.provider, c)
			}
		})
	}
}

func TestRequestDefaultsAndRejections(t *testing.T) {
	t.Parallel()

	rec, url := newServer(t, http.StatusOK, `{"choices":[{"message":{"content":"{\"verdict\":\"ok\"}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}`)
	client := mustClient(t, Account{Name: "laptop", Provider: ProviderOllama, Model: "llama3.1:8b", BaseURL: url})

	// A request with no messages cannot be answered, and every provider
	// reports it as an opaque 400.
	if _, err := client.Complete(context.Background(), Request{System: "s"}); err == nil {
		t.Error("Complete() = nil error for a request with no messages, want a failure")
	}

	// A broken schema must be caught before the model is asked to satisfy it.
	if _, err := client.Complete(context.Background(), Request{
		Messages: []Message{{Content: "hi"}},
		Schema:   json.RawMessage(`{"type":`),
	}); err == nil || !strings.Contains(err.Error(), "schema is not valid JSON") {
		t.Errorf("Complete() = %v, want the invalid schema named", err)
	}

	// No schema, no output cap and no role: the defaults apply and the call
	// still works, because the degraded path in docs/03 §1 must stay usable.
	if _, err := client.Complete(context.Background(), Request{Messages: []Message{{Content: "hi"}}}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	fields := rec.fields(t)
	if got := string(fields["max_tokens"]); got != "2048" {
		t.Errorf("max_tokens = %s, want the 2k output budget of docs/03 §2", got)
	}
	if _, ok := fields["response_format"]; ok {
		t.Error("response_format was sent for a request with no schema")
	}
	var msgs []wireMessage
	if err := json.Unmarshal(fields["messages"], &msgs); err != nil {
		t.Fatalf("messages: %v", err)
	}
	if len(msgs) != 1 || msgs[0].Role != RoleUser {
		t.Errorf("messages = %+v, want one user turn and no system message", msgs)
	}
}

func TestErrorExcerptIsBoundedAndPrintable(t *testing.T) {
	t.Parallel()

	// A misconfigured endpoint answers with a whole HTML page or a dump of the
	// request; quoting all of it into an error would flood a log with material
	// nobody reads.
	long := strings.Repeat("é", 4096)
	got := excerpt(long)
	if len(got) > messageExcerptBytes+len("…") {
		t.Errorf("excerpt kept %d bytes, want at most %d", len(got), messageExcerptBytes)
	}
	if !strings.HasSuffix(got, "…") {
		t.Errorf("excerpt = %q, want a truncation marker", got)
	}
	// The cut must fall on a rune boundary: a message ending in half a rune
	// renders as a replacement character in every log viewer.
	if !utf8.ValidString(got) {
		t.Errorf("excerpt = %q, which is not valid UTF-8", got)
	}

	// Anything within the cap survives untouched apart from surrounding
	// whitespace, because the provider's exact words are the actionable part.
	if got := excerpt("  insufficient_quota\n"); got != "insufficient_quota" {
		t.Errorf("excerpt = %q, want the provider's message verbatim", got)
	}
}
