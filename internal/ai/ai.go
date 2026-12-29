// Package ai is osprey's boundary to a large language model.
//
// The model is an analyst, never a driver. Everything osprey does — which
// resources to scan, which rules to evaluate, which remediation template to
// render — is decided by deterministic Go, and the model is asked only to
// return schema-constrained JSON about material it has already been given.
// That is not a stylistic preference: finding text is attacker-influenceable
// (an attacker names an S3 bucket, or writes a CVE description), so a model
// that could choose actions would be a model an attacker could steer. There is
// no tool calling here, no shell, and no cloud write path.
//
// Nothing identifying reaches an endpoint either: callers pseudonymize through
// internal/pseudonym first. See docs/03-ai-llm-strategy.md §1 and §2.
//
// This file owns account configuration — what the user typed and whether it
// can work at all. client.go owns the wire protocols.
package ai

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// Provider names the wire protocol an account speaks. It is not the vendor: it
// is the shape of the HTTP API, which is why every self-hosted gateway,
// LiteLLM proxy and vLLM server collapses onto openai-compatible.
type Provider string

const (
	// ProviderOpenAI is api.openai.com and its chat-completions shape.
	ProviderOpenAI Provider = "openai"
	// ProviderAnthropic is api.anthropic.com's messages endpoint, which is a
	// different request and response shape and has no JSON-schema mode.
	ProviderAnthropic Provider = "anthropic"
	// ProviderOllama is a local Ollama daemon, which serves the
	// chat-completions shape at /v1. This is the zero-leak configuration of
	// docs/03-ai-llm-strategy.md §1: inference never leaves the machine.
	ProviderOllama Provider = "ollama"
	// ProviderOpenRouter is openrouter.ai, a broker that serves many vendors'
	// models behind the chat-completions shape. It is a distinct constant
	// rather than an openai-compatible account with a base URL typed in,
	// because it has one default endpoint worth filling in for the user and
	// because it is worth stating plainly what it means: the prompt reaches
	// OpenRouter and then whichever upstream serves the model, so it is two
	// parties rather than one.
	//
	// Schema-constrained responses depend on the model chosen: OpenRouter
	// forwards response_format only to upstreams that implement it, and a
	// model that ignores it fails the client's JSON-object check with the
	// provider's own message rather than silently returning prose.
	ProviderOpenRouter Provider = "openrouter"
	// ProviderOpenAICompatible is any other endpoint speaking
	// chat-completions. It has no default base URL, because there is nothing
	// sensible to guess.
	ProviderOpenAICompatible Provider = "openai-compatible"
)

// Tier is the capability class of an account's model, from
// docs/03-ai-llm-strategy.md §1. It exists because an 8B local model that is
// perfectly good at restating a finding will invent attack paths when asked to
// hypothesize, and an invented attack path costs a user an afternoon.
type Tier string

const (
	// TierFrontier is a current-generation hosted model (BYOK).
	TierFrontier Tier = "frontier"
	// TierLocalLarge is a 70B-class local model: same tasks as frontier, but
	// the caller flags its verdicts as lower-confidence.
	TierLocalLarge Tier = "local-large"
	// TierLocalSmall is an 8B-class local model: explanation only.
	TierLocalSmall Tier = "local-small"
)

// Task is a unit of work the AI layer asks a model to perform. Tiers gate
// tasks, so every new task must be added here and considered against each
// tier rather than smuggled in as a free-text prompt.
type Task string

const (
	// TaskSummarize restates deterministic findings in prose. It invents
	// nothing, so every tier may do it.
	TaskSummarize Task = "summarize"
	// TaskPrioritize ranks attack-surface units and writes the narrative that
	// justifies the order.
	TaskPrioritize Task = "prioritize"
	// TaskHypothesize proposes toxic combinations the rule engine has no rule
	// for. This is the task small models get wrong most expensively.
	TaskHypothesize Task = "hypothesize"
)

// Message roles. Only these two appear in Request.Messages; the system prompt
// travels in Request.System because Anthropic carries it out of band.
const (
	RoleUser      = "user"
	RoleAssistant = "assistant"
)

// Allows reports whether a model of this tier may perform task.
//
// An unrecognized tier is treated as the most restrictive one rather than
// rejected: a tier string is advisory metadata about a model, and an account
// stored by a newer osprey must degrade to summarizing rather than become
// unusable. An unrecognized task is refused outright, because a task nobody
// has weighed against the tiers has not been granted to anything.
func (t Tier) Allows(task Task) bool {
	switch task {
	case TaskSummarize, TaskPrioritize, TaskHypothesize:
	default:
		return false
	}
	switch t {
	case TierFrontier, TierLocalLarge:
		return true
	default:
		return task == TaskSummarize
	}
}

// Account is one configured model endpoint. Users may hold several — a work
// OpenAI key, a local Ollama — and the autopilot picks per task by Tier.
type Account struct {
	ID       string   `json:"id"`   // opaque, stable, assigned by the caller
	Name     string   `json:"name"` // human label, e.g. "work openai"
	Provider Provider `json:"provider"`
	BaseURL  string   `json:"base_url"` // empty = provider default
	Model    string   `json:"model"`
	APIKey   string   `json:"api_key"` // secret; never logged, never echoed
	Tier     Tier     `json:"tier"`
	Enabled  bool     `json:"enabled"`
}

// String renders an account without its key. It exists so that the obvious
// mistake — logging an account with %v while debugging a provider error —
// cannot leak the credential.
func (a Account) String() string {
	key := "no key"
	if strings.TrimSpace(a.APIKey) != "" {
		key = "key set"
	}
	return fmt.Sprintf("ai account %q (%s/%s, %s, %s)", a.Name, a.Provider, a.Model, a.Tier, key)
}

// DefaultBaseURL is the endpoint used when Account.BaseURL is empty. It is
// empty for openai-compatible, which therefore requires an explicit base URL.
func (a Account) DefaultBaseURL() string {
	switch a.Provider {
	case ProviderOpenAI:
		return "https://api.openai.com/v1"
	case ProviderAnthropic:
		return "https://api.anthropic.com/v1"
	case ProviderOpenRouter:
		return "https://openrouter.ai/api/v1"
	case ProviderOllama:
		return "http://localhost:11434/v1"
	default:
		return ""
	}
}

// Endpoint is the base URL requests are built on, with any trailing slash
// removed so callers can concatenate a rooted path.
func (a Account) Endpoint() string {
	base := strings.TrimSpace(a.BaseURL)
	if base == "" {
		base = a.DefaultBaseURL()
	}
	return strings.TrimRight(base, "/")
}

// Validate rejects an account that cannot work, at the moment the user saves
// it. The alternative is a scheduled autopilot run failing at 3am with a
// provider's 404, which is a much worse place to learn that a base URL was a
// hostname with no scheme.
func (a Account) Validate() error {
	if strings.TrimSpace(a.Name) == "" {
		return errors.New("ai: account name is required")
	}
	switch a.Provider {
	case ProviderOpenAI, ProviderAnthropic, ProviderOllama, ProviderOpenRouter, ProviderOpenAICompatible:
	default:
		return fmt.Errorf("ai: account %q has unknown provider %q (want openai, anthropic, ollama, openrouter or openai-compatible)", a.Name, a.Provider)
	}
	if strings.TrimSpace(a.Model) == "" {
		return fmt.Errorf("ai: account %q has no model", a.Name)
	}
	if err := a.validateBaseURL(); err != nil {
		return err
	}
	// A local endpoint usually has no auth at all, and demanding a key there
	// only teaches users to type a placeholder. The hosted providers cannot
	// work without one, so an empty key is a configuration error we can name
	// now instead of surfacing as a 401 later.
	if strings.TrimSpace(a.APIKey) == "" {
		switch a.Provider {
		case ProviderOpenAI, ProviderAnthropic, ProviderOpenRouter:
			return fmt.Errorf("ai: account %q needs an API key for provider %s", a.Name, a.Provider)
		}
	}
	// Tier is deliberately not validated: see Tier.Allows.
	return nil
}

func (a Account) validateBaseURL() error {
	base := strings.TrimSpace(a.BaseURL)
	if base == "" {
		if a.DefaultBaseURL() == "" {
			return fmt.Errorf("ai: account %q needs a base URL: provider %s has no default endpoint", a.Name, a.Provider)
		}
		return nil
	}
	u, err := url.Parse(base)
	if err != nil {
		return fmt.Errorf("ai: account %q base URL %q is not a URL: %w", a.Name, base, err)
	}
	if u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("ai: account %q base URL must be an http:// or https:// URL, got %q", a.Name, base)
	}
	if u.Scheme == "http" && !loopbackHost(u.Hostname()) {
		return fmt.Errorf("ai: account %q base URL %q is plaintext http to a remote host; use https", a.Name, base)
	}
	return nil
}

// Local reports whether this account's inference happens on this machine, and
// therefore whether any prompt leaves it. It is the single fact that decides
// what the privacy contract means for an account, so the console shows it
// rather than making a user infer it from a URL.
func (a Account) Local() bool {
	if a.Provider == ProviderOllama && a.BaseURL == "" {
		return true
	}
	u, err := url.Parse(a.Endpoint())
	if err != nil {
		return false
	}
	return loopbackHost(u.Hostname())
}

// loopbackHost reports whether plaintext http is acceptable for host.
//
// A local Ollama listens on 127.0.0.1 with no TLS, and requiring https there
// would make the zero-leak mode of docs/03-ai-llm-strategy.md §1 impossible to
// configure. Every other host must use TLS: a prompt carries pseudonymized
// findings, and over plaintext anything on the path reads them — pseudonyms
// hide whose infrastructure it is, not what is wrong with it.
//
// A hostname that happens to resolve to loopback is refused, because deciding
// that would mean a DNS lookup whose answer can change after the account is
// saved.
func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}
