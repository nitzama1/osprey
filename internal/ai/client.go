package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

// defaultTimeout bounds one completion when the caller supplies no HTTP
// client. It is generous because a 70B model on a laptop CPU is slow, and the
// per-request context — which the autopilot sets from its own budget — is the
// deadline that actually matters. This one only stops a wedged connection from
// pinning a goroutine forever.
const defaultTimeout = 3 * time.Minute

// defaultOutputTokens is the ≤2k output budget of
// docs/03-ai-llm-strategy.md §2, applied when a Request does not state one. It
// is a default, not a clamp: the final reduce pass over 20 unit verdicts may
// legitimately ask for more, and enforcing the budget is the pipeline's job.
const defaultOutputTokens = 2048

// defaultSchemaName is used when a Request names no schema. OpenAI requires a
// name on a json_schema response format and rejects one with spaces.
const defaultSchemaName = "osprey_analysis"

// anthropicVersion is the only API version this adapter's request and response
// shapes are known to match.
const anthropicVersion = "2023-06-01"

const (
	// errorBodyBytes caps how much of a failure response is read. Enough to
	// hold a provider's JSON error envelope, not enough for a proxy's HTML.
	errorBodyBytes = 8 << 10
	// messageExcerptBytes caps what is quoted back to the user in an error.
	messageExcerptBytes = 512
	// responseBodyBytes caps a success response. A 2k-token completion is a
	// few KB; anything near this limit is a misbehaving endpoint, and reading
	// it unbounded would let one hand osprey an out-of-memory condition.
	responseBodyBytes = 1 << 20
)

// Message is one turn of the conversation. Role is RoleUser or RoleAssistant;
// an empty role is read as RoleUser, which is what a single-shot analysis
// request always is.
type Message struct{ Role, Content string }

// Request is one completion. Schema is the JSON schema the response object
// must satisfy — it is what keeps the model an analyst: it can only fill in
// fields osprey declared, never propose an action.
type Request struct {
	System          string
	Messages        []Message
	Schema          json.RawMessage // JSON schema the response object must satisfy
	SchemaName      string
	MaxOutputTokens int
}

// Usage is what the call cost, as reported by the provider. The autopilot
// records it so a user can see the budget of docs/03-ai-llm-strategy.md §2
// being honoured rather than take it on faith.
//
// The tags exist because the consult endpoint returns this type verbatim to
// the console, and every other JSON field this product emits is snake_case.
// Nothing marshalled it before, so there is no older shape to preserve.
type Usage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
}

// Response is a completed analysis. Content is guaranteed to be a syntactically
// valid JSON object; whether it satisfies Request.Schema is the caller's
// business, because only the caller knows the Go type it unmarshals into.
type Response struct {
	Content json.RawMessage // the model's JSON object, already validated as JSON
	Usage   Usage
	Model   string
}

// Client performs one completion against one account. Implementations are safe
// for concurrent use: the pipeline runs attack-surface units in parallel and
// shares a client per account.
type Client interface {
	Complete(ctx context.Context, req Request) (Response, error)
}

// APIError reports a provider's non-2xx response. It is a distinct type
// because the autopilot must react differently to the cases: a 401 means the
// stored key is dead and the account should be disabled rather than retried
// hourly, a 429 means back off.
//
// Message is a bounded excerpt of the provider's own text. That text
// ("insufficient_quota", "model_not_found") is the only actionable thing the
// user gets, so it is preserved rather than flattened into "request failed".
// It never contains the API key: the key travels only in a request header.
type APIError struct {
	Provider   Provider
	Model      string
	StatusCode int
	Status     string
	Message    string
}

var _ error = (*APIError)(nil)

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("ai: %s model %q: provider returned %s", e.Provider, e.Model, e.Status)
	}
	return fmt.Sprintf("ai: %s model %q: provider returned %s: %s", e.Provider, e.Model, e.Status, e.Message)
}

// Retryable reports whether the same request could succeed later. Rate limits,
// request timeouts and server faults are transient; everything else is a
// configuration or quota problem that another attempt only makes worse.
func (e *APIError) Retryable() bool {
	return e.StatusCode == http.StatusTooManyRequests ||
		e.StatusCode == http.StatusRequestTimeout ||
		e.StatusCode >= 500
}

// NewClient returns the adapter for a's provider. A nil hc gets a client with
// defaultTimeout; callers that already have a configured transport (proxy
// settings, a test server) pass their own.
func NewClient(a Account, hc *http.Client) (Client, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	if hc == nil {
		hc = &http.Client{Timeout: defaultTimeout}
	}
	t := transport{account: a, http: hc}
	switch a.Provider {
	case ProviderAnthropic:
		return &anthropicClient{transport: t}, nil
	case ProviderOpenAI, ProviderOllama, ProviderOpenRouter, ProviderOpenAICompatible:
		return &openAIClient{transport: t}, nil
	default:
		// Unreachable: Validate has already rejected every other provider.
		// Stated anyway so that adding a Provider constant without an adapter
		// fails loudly here instead of silently speaking the wrong protocol.
		return nil, fmt.Errorf("ai: no adapter for provider %q", a.Provider)
	}
}

// transport is the HTTP plumbing both adapters share.
type transport struct {
	account Account
	http    *http.Client
}

// post sends payload as JSON to path under the account's endpoint and returns
// the response body. A non-2xx status is returned as *APIError and the body is
// never returned to the caller in that case, so no error path can accidentally
// carry a full provider response.
func (t transport) post(ctx context.Context, path string, payload any, setHeaders func(http.Header)) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("ai: encode %s request: %w", t.account.Provider, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.account.Endpoint()+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("ai: build %s request: %w", t.account.Provider, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	setHeaders(req.Header)

	resp, err := t.http.Do(req)
	if err != nil {
		// Safe to wrap verbatim: the transport error quotes the URL, and the
		// credential is only ever in a header.
		return nil, fmt.Errorf("ai: call %s endpoint: %w", t.account.Provider, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		peek, _ := io.ReadAll(io.LimitReader(resp.Body, errorBodyBytes))
		return nil, &APIError{
			Provider:   t.account.Provider,
			Model:      t.account.Model,
			StatusCode: resp.StatusCode,
			Status:     resp.Status,
			Message:    t.redact(providerMessage(peek)),
		}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, responseBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("ai: read %s response: %w", t.account.Provider, err)
	}
	return raw, nil
}

// redact removes the account's key from provider-supplied text. Nothing osprey
// sends contains the key outside a request header, but a gateway that echoes
// the request back in its 400 body would otherwise write the credential into an
// error that gets logged and pasted into a bug report.
func (t transport) redact(s string) string {
	key := strings.TrimSpace(t.account.APIKey)
	if key == "" || !strings.Contains(s, key) {
		return s
	}
	return strings.ReplaceAll(s, key, "[redacted]")
}

// openAIClient speaks chat-completions: OpenAI itself, Ollama's /v1, and every
// gateway that copied the shape.
type openAIClient struct{ transport }

var _ Client = (*openAIClient)(nil)

// wireMessage is the {role, content} pair both providers happen to serialize a
// turn as, which is the only thing their request bodies have in common.
type wireMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAISchema struct {
	Name   string          `json:"name"`
	Strict bool            `json:"strict"`
	Schema json.RawMessage `json:"schema"`
}

type openAIResponseFormat struct {
	Type       string       `json:"type"`
	JSONSchema openAISchema `json:"json_schema"`
}

type openAIRequest struct {
	Model    string        `json:"model"`
	Messages []wireMessage `json:"messages"`
	// Zero temperature because a rerun of the same scan must not reshuffle its
	// own triage narrative; a user comparing two runs is looking for drift in
	// their cloud, not in the sampler.
	Temperature float64 `json:"temperature"`
	// Exactly one of these is sent. OpenAI's current models reject max_tokens
	// outright, while Ollama and most self-hosted gateways only understand it,
	// so the field name is chosen by provider rather than guessed.
	MaxTokens           int                   `json:"max_tokens,omitempty"`
	MaxCompletionTokens int                   `json:"max_completion_tokens,omitempty"`
	ResponseFormat      *openAIResponseFormat `json:"response_format,omitempty"`
}

type openAIResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

func (c *openAIClient) Complete(ctx context.Context, req Request) (Response, error) {
	if err := validateRequest(req); err != nil {
		return Response{}, err
	}
	maxOut := outputTokens(req)
	body := openAIRequest{
		Model:    c.account.Model,
		Messages: wireMessages(req),
	}
	if c.account.Provider == ProviderOpenAI {
		body.MaxCompletionTokens = maxOut
	} else {
		body.MaxTokens = maxOut
	}
	if len(req.Schema) > 0 {
		schema, err := compactJSON(req.Schema)
		if err != nil {
			return Response{}, err
		}
		body.ResponseFormat = &openAIResponseFormat{
			Type: "json_schema",
			JSONSchema: openAISchema{
				Name: schemaName(req),
				// strict:true is the whole point of this adapter: it makes the
				// provider, not osprey, enforce that the model cannot return a
				// field osprey did not declare.
				Strict: true,
				Schema: schema,
			},
		}
	}

	raw, err := c.post(ctx, "/chat/completions", body, c.setHeaders)
	if err != nil {
		return Response{}, err
	}
	var parsed openAIResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return Response{}, fmt.Errorf("ai: decode %s response for model %q: %w", c.account.Provider, c.account.Model, err)
	}
	if len(parsed.Choices) == 0 {
		return Response{}, fmt.Errorf("ai: %s returned no choices for model %q", c.account.Provider, c.account.Model)
	}
	if parsed.Choices[0].FinishReason == "length" {
		return Response{}, fmt.Errorf("ai: model %q hit the %d-token output cap before finishing its JSON; raise MaxOutputTokens or send a smaller unit", c.account.Model, maxOut)
	}

	model := parsed.Model
	if model == "" {
		model = c.account.Model
	}
	content, err := c.object(parsed.Choices[0].Message.Content)
	if err != nil {
		return Response{}, err
	}
	return Response{
		Content: content,
		Usage:   Usage{InputTokens: parsed.Usage.PromptTokens, OutputTokens: parsed.Usage.CompletionTokens},
		Model:   model,
	}, nil
}

// object turns the model's message content into the response object.
//
// It is deliberately strict, with no attempt to fish an object out of prose or
// out of a markdown fence. This adapter asked for a strict json_schema
// response; a model that answered with anything else ignored the schema, so
// whatever could be salvaged would not satisfy it either. Small local models
// do this routinely, and the useful outcome is an error naming the model so the
// user switches models or tier — not a half-parsed verdict.
func (c *openAIClient) object(content string) (json.RawMessage, error) {
	obj, err := jsonObject(content)
	if err != nil {
		return nil, fmt.Errorf("ai: %s model %q did not return a JSON object (%w): %s",
			c.account.Provider, c.account.Model, err, excerpt(content))
	}
	return obj, nil
}

func (c *openAIClient) setHeaders(h http.Header) {
	// Absent on a local Ollama, which has no auth; Validate has already
	// insisted on a key for the hosted providers.
	if key := strings.TrimSpace(c.account.APIKey); key != "" {
		h.Set("Authorization", "Bearer "+key)
	}
	// OpenRouter also reads optional HTTP-Referer and X-Title headers and uses
	// them to attribute traffic on its public leaderboards. They are
	// deliberately not sent: they would tell a broker which product is asking,
	// on behalf of a user who chose this tool partly so that nobody is told
	// anything. The request works without them.
}

// wireMessages builds the chat-completions message array with the system
// prompt first, which is where every implementation of that API expects it.
// Anthropic carries the system prompt out of band and so does not use this.
func wireMessages(req Request) []wireMessage {
	msgs := make([]wireMessage, 0, len(req.Messages)+1)
	if req.System != "" {
		msgs = append(msgs, wireMessage{Role: "system", Content: req.System})
	}
	for _, m := range req.Messages {
		msgs = append(msgs, wireMessage{Role: role(m.Role), Content: m.Content})
	}
	return msgs
}

// anthropicClient speaks the messages endpoint.
type anthropicClient struct{ transport }

var _ Client = (*anthropicClient)(nil)

type anthropicRequest struct {
	Model     string        `json:"model"`
	System    string        `json:"system,omitempty"`
	Messages  []wireMessage `json:"messages"`
	MaxTokens int           `json:"max_tokens"`
}

type anthropicResponse struct {
	Model   string `json:"model"`
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StopReason string `json:"stop_reason"`
	Usage      struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

func (c *anthropicClient) Complete(ctx context.Context, req Request) (Response, error) {
	if err := validateRequest(req); err != nil {
		return Response{}, err
	}
	system := req.System
	if len(req.Schema) > 0 {
		// This endpoint has no response_format, so the schema can only be
		// stated in the prompt. It goes in the system block rather than the
		// user turn to keep it out of the pseudonymized finding text, where a
		// crafted resource name could otherwise sit next to the instructions
		// and try to talk over them.
		instruction, err := schemaInstruction(schemaName(req), req.Schema)
		if err != nil {
			return Response{}, err
		}
		if system != "" {
			system += "\n\n"
		}
		system += instruction
	}

	maxOut := outputTokens(req)
	msgs := make([]wireMessage, 0, len(req.Messages))
	for _, m := range req.Messages {
		msgs = append(msgs, wireMessage{Role: role(m.Role), Content: m.Content})
	}
	body := anthropicRequest{
		Model:     c.account.Model,
		System:    system,
		Messages:  msgs,
		MaxTokens: maxOut,
	}

	raw, err := c.post(ctx, "/messages", body, c.setHeaders)
	if err != nil {
		return Response{}, err
	}
	var parsed anthropicResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return Response{}, fmt.Errorf("ai: decode anthropic response for model %q: %w", c.account.Model, err)
	}
	if parsed.StopReason == "max_tokens" {
		return Response{}, fmt.Errorf("ai: model %q hit the %d-token output cap before finishing its JSON; raise MaxOutputTokens or send a smaller unit", c.account.Model, maxOut)
	}

	var text strings.Builder
	for _, block := range parsed.Content {
		// Only text blocks carry the answer. Skipping the rest by type rather
		// than taking the first block keeps a thinking block, or a future block
		// type, from being mistaken for the verdict.
		if block.Type == "text" {
			text.WriteString(block.Text)
		}
	}
	candidate, ok := extractJSONObject(text.String())
	if !ok {
		return Response{}, fmt.Errorf("ai: anthropic model %q returned no JSON object: %s", c.account.Model, excerpt(text.String()))
	}
	content, err := jsonObject(candidate)
	if err != nil {
		return Response{}, fmt.Errorf("ai: anthropic model %q did not return a JSON object (%w): %s", c.account.Model, err, excerpt(candidate))
	}

	model := parsed.Model
	if model == "" {
		model = c.account.Model
	}
	return Response{
		Content: content,
		Usage:   Usage{InputTokens: parsed.Usage.InputTokens, OutputTokens: parsed.Usage.OutputTokens},
		Model:   model,
	}, nil
}

func (c *anthropicClient) setHeaders(h http.Header) {
	h.Set("x-api-key", strings.TrimSpace(c.account.APIKey))
	h.Set("anthropic-version", anthropicVersion)
}

// schemaInstruction states the schema in prose for a provider with no
// schema-constrained response mode. The schema is compacted first: its
// whitespace would otherwise be input tokens the per-unit budget of
// docs/03-ai-llm-strategy.md §2 pays for on every single call.
func schemaInstruction(name string, schema json.RawMessage) (string, error) {
	compact, err := compactJSON(schema)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(len(compact) + 256)
	b.WriteString("Reply with a single JSON object and nothing else: no prose before or after it, no markdown code fence. ")
	b.WriteString("The object must validate against this JSON Schema (")
	b.WriteString(name)
	b.WriteString("):\n")
	b.Write(compact)
	return b.String(), nil
}

// extractJSONObject returns the first balanced top-level {...} run in s.
//
// The scan is string-aware, because model output routinely contains a brace
// inside a string value — a policy fragment quoted back, a description
// mentioning ${var} — and counting braces naively would end the object early
// and produce a truncated fragment that then fails to parse for a reason the
// user cannot act on.
//
// Only the first candidate is considered. A later object would more likely be
// an example the model quoted than the answer, and silently preferring it would
// make the failure mode "wrong verdict" instead of "reported error".
func extractJSONObject(s string) (string, bool) {
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return "", false
	}
	depth := 0
	inString := false
	escaped := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1], true
			}
		}
	}
	// Unbalanced: the model was cut off mid-object.
	return "", false
}

// jsonObject validates that s is exactly one JSON object and returns it.
//
// An array or a scalar is refused even though both are valid JSON: every
// caller unmarshals into a struct, and "expected object, got array" reported
// here names the model that misbehaved, whereas the same failure inside the
// caller names only a field.
func jsonObject(s string) (json.RawMessage, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty response")
	}
	if s[0] != '{' {
		return nil, errors.New("response is not a JSON object")
	}
	if !json.Valid([]byte(s)) {
		return nil, errors.New("response is not valid JSON")
	}
	return json.RawMessage(s), nil
}

// providerMessage pulls the human-readable reason out of an error body, or
// falls back to a bounded excerpt of it. The shapes differ by vendor — OpenAI
// and Anthropic nest {"error":{"message":...}}, Ollama returns
// {"error":"..."}, vLLM puts message at the top level — and the reason is the
// only part worth showing a user.
func providerMessage(body []byte) string {
	var env struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
	}
	if err := json.Unmarshal(body, &env); err == nil {
		var nested struct {
			Message string `json:"message"`
			Type    string `json:"type"`
		}
		if json.Unmarshal(env.Error, &nested) == nil && nested.Message != "" {
			return excerpt(nested.Message)
		}
		var plain string
		if json.Unmarshal(env.Error, &plain) == nil && plain != "" {
			return excerpt(plain)
		}
		if env.Message != "" {
			return excerpt(env.Message)
		}
	}
	return excerpt(string(body))
}

// excerpt bounds untrusted text for inclusion in an error message. The cut is
// taken on a rune boundary so a truncated provider message stays printable.
func excerpt(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= messageExcerptBytes {
		return s
	}
	cut := messageExcerptBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// compactJSON strips insignificant whitespace, and in doing so validates. A
// schema that is not JSON is a programmer error in the prompt package, and
// catching it here means the model is never asked to satisfy a broken schema.
func compactJSON(raw json.RawMessage) (json.RawMessage, error) {
	var buf bytes.Buffer
	buf.Grow(len(raw))
	if err := json.Compact(&buf, raw); err != nil {
		return nil, fmt.Errorf("ai: request schema is not valid JSON: %w", err)
	}
	return buf.Bytes(), nil
}

func validateRequest(req Request) error {
	if len(req.Messages) == 0 {
		return errors.New("ai: request has no messages")
	}
	return nil
}

// role defaults an unset role to user: a single-shot analysis request has no
// assistant turn, and an empty role is rejected by both providers with a 400
// that says nothing useful.
func role(r string) string {
	if r == "" {
		return RoleUser
	}
	return r
}

func schemaName(req Request) string {
	if req.SchemaName != "" {
		return req.SchemaName
	}
	return defaultSchemaName
}

func outputTokens(req Request) int {
	if req.MaxOutputTokens > 0 {
		return req.MaxOutputTokens
	}
	return defaultOutputTokens
}
