package ai

import (
	"strings"
	"testing"
)

func TestValidateAcceptsWorkableAccountsAndNamesWhatIsWrong(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		account Account
		// wantErr is a substring the message must contain, so the test pins
		// the reason rather than merely that something failed.
		wantErr string
	}{
		{
			name:    "hosted account with key",
			account: Account{Name: "work openai", Provider: ProviderOpenAI, Model: "gpt-5", APIKey: "sk-live", Tier: TierFrontier},
		},
		{
			name:    "ollama needs no key and no base url",
			account: Account{Name: "laptop", Provider: ProviderOllama, Model: "llama3.1:8b", Tier: TierLocalSmall},
		},
		{
			name:    "missing name",
			account: Account{Provider: ProviderOllama, Model: "llama3.1:8b"},
			wantErr: "account name is required",
		},
		{
			name:    "unknown provider",
			account: Account{Name: "x", Provider: "bedrock", Model: "claude"},
			wantErr: `unknown provider "bedrock"`,
		},
		{
			name:    "missing model",
			account: Account{Name: "x", Provider: ProviderOllama},
			wantErr: "has no model",
		},
		{
			// The whole point of the openai-compatible provider is that osprey
			// cannot guess where it lives, so an empty base URL is unusable.
			name:    "openai-compatible without base url",
			account: Account{Name: "gateway", Provider: ProviderOpenAICompatible, Model: "mixtral"},
			wantErr: "needs a base URL",
		},
		{
			name:    "openai-compatible with base url",
			account: Account{Name: "gateway", Provider: ProviderOpenAICompatible, Model: "mixtral", BaseURL: "https://llm.internal/v1"},
		},
		{
			name:    "hosted account without key",
			account: Account{Name: "work openai", Provider: ProviderOpenAI, Model: "gpt-5"},
			wantErr: "needs an API key",
		},
		{
			name:    "anthropic without key",
			account: Account{Name: "work claude", Provider: ProviderAnthropic, Model: "claude-sonnet-4"},
			wantErr: "needs an API key",
		},
		{
			name:    "base url without scheme",
			account: Account{Name: "gateway", Provider: ProviderOpenAICompatible, Model: "m", BaseURL: "llm.internal/v1"},
			wantErr: "must be an http:// or https:// URL",
		},
		{
			name:    "base url with unsupported scheme",
			account: Account{Name: "gateway", Provider: ProviderOpenAICompatible, Model: "m", BaseURL: "ftp://llm.internal/v1"},
			wantErr: "must be an http:// or https:// URL",
		},
		{
			name:    "unparseable base url",
			account: Account{Name: "gateway", Provider: ProviderOpenAICompatible, Model: "m", BaseURL: "http://[::1"},
			wantErr: "is not a URL",
		},
		// The loopback-only http rule: a local Ollama has no TLS, but a remote
		// plaintext endpoint would ship prompts in clear text.
		{
			name:    "plaintext http to localhost",
			account: Account{Name: "laptop", Provider: ProviderOllama, Model: "m", BaseURL: "http://localhost:11434/v1"},
		},
		{
			name:    "plaintext http to loopback ipv4",
			account: Account{Name: "laptop", Provider: ProviderOllama, Model: "m", BaseURL: "http://127.0.0.1:11434/v1"},
		},
		{
			name:    "plaintext http to loopback ipv6",
			account: Account{Name: "laptop", Provider: ProviderOllama, Model: "m", BaseURL: "http://[::1]:11434/v1"},
		},
		{
			name:    "plaintext http to remote host",
			account: Account{Name: "shared ollama", Provider: ProviderOllama, Model: "m", BaseURL: "http://ollama.internal:11434/v1"},
			wantErr: "plaintext http to a remote host",
		},
		{
			name:    "plaintext http to remote address",
			account: Account{Name: "shared ollama", Provider: ProviderOllama, Model: "m", BaseURL: "http://10.0.0.7:11434/v1"},
			wantErr: "plaintext http to a remote host",
		},
		{
			name:    "https to remote host",
			account: Account{Name: "shared ollama", Provider: ProviderOllama, Model: "m", BaseURL: "https://ollama.internal/v1"},
		},
		{
			// An unknown tier degrades at task-gating time rather than making
			// the account unloadable; see Tier.Allows.
			name:    "unknown tier is not a validation failure",
			account: Account{Name: "laptop", Provider: ProviderOllama, Model: "m", Tier: "quantum"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.account.Validate()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("Validate() = %v, want nil", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("Validate() = nil, want error containing %q", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestEndpointResolvesDefaultsAndDropsTrailingSlash(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		account  Account
		wantBase string // DefaultBaseURL
		want     string // Endpoint
	}{
		{
			name:     "openai default",
			account:  Account{Provider: ProviderOpenAI},
			wantBase: "https://api.openai.com/v1",
			want:     "https://api.openai.com/v1",
		},
		{
			name:     "anthropic default",
			account:  Account{Provider: ProviderAnthropic},
			wantBase: "https://api.anthropic.com/v1",
			want:     "https://api.anthropic.com/v1",
		},
		{
			name:     "ollama default",
			account:  Account{Provider: ProviderOllama},
			wantBase: "http://localhost:11434/v1",
			want:     "http://localhost:11434/v1",
		},
		{
			name:     "openai-compatible has no default",
			account:  Account{Provider: ProviderOpenAICompatible},
			wantBase: "",
			want:     "",
		},
		{
			// Callers concatenate a rooted path, so a pasted URL ending in a
			// slash must not produce //chat/completions.
			name:     "explicit base url wins and loses its trailing slash",
			account:  Account{Provider: ProviderOpenAI, BaseURL: " https://llm.internal/v1/// "},
			wantBase: "https://api.openai.com/v1",
			want:     "https://llm.internal/v1",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.account.DefaultBaseURL(); got != tc.wantBase {
				t.Errorf("DefaultBaseURL() = %q, want %q", got, tc.wantBase)
			}
			if got := tc.account.Endpoint(); got != tc.want {
				t.Errorf("Endpoint() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTierGatesTasks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		tier Tier
		task Task
		want bool
	}{
		{TierFrontier, TaskSummarize, true},
		{TierFrontier, TaskPrioritize, true},
		{TierFrontier, TaskHypothesize, true},
		// Local large does everything; the caller is what marks its verdicts
		// lower-confidence, per docs/03-ai-llm-strategy.md §1.
		{TierLocalLarge, TaskSummarize, true},
		{TierLocalLarge, TaskPrioritize, true},
		{TierLocalLarge, TaskHypothesize, true},
		// An 8B model restating a finding is useful; the same model inventing
		// attack paths costs a user an afternoon.
		{TierLocalSmall, TaskSummarize, true},
		{TierLocalSmall, TaskPrioritize, false},
		{TierLocalSmall, TaskHypothesize, false},
		// Unknown and unset tiers fall back to the most restrictive tier.
		{"", TaskSummarize, true},
		{"", TaskHypothesize, false},
		{"quantum", TaskSummarize, true},
		{"quantum", TaskPrioritize, false},
		// A task nobody has weighed against the tiers is granted to nothing,
		// including frontier.
		{TierFrontier, "write-terraform", false},
		{TierFrontier, "", false},
	}

	for _, tc := range tests {
		t.Run(string(tc.tier)+"/"+string(tc.task), func(t *testing.T) {
			t.Parallel()
			if got := tc.tier.Allows(tc.task); got != tc.want {
				t.Errorf("Tier(%q).Allows(%q) = %v, want %v", tc.tier, tc.task, got, tc.want)
			}
		})
	}
}

func TestAccountStringOmitsTheKey(t *testing.T) {
	t.Parallel()

	const key = "sk-do-not-print-me"
	a := Account{ID: "acct-1", Name: "work openai", Provider: ProviderOpenAI, Model: "gpt-5", APIKey: key, Tier: TierFrontier}

	got := a.String()
	if strings.Contains(got, key) {
		t.Fatalf("String() leaks the API key: %s", got)
	}
	if !strings.Contains(got, "key set") {
		t.Errorf("String() = %q, want it to report that a key is configured", got)
	}
	if got := (Account{Name: "laptop", Provider: ProviderOllama, Model: "m"}).String(); !strings.Contains(got, "no key") {
		t.Errorf("String() = %q, want it to report a missing key", got)
	}
}

// OpenRouter is a broker rather than a first-party provider, so the three facts
// that make it work are worth pinning: the default endpoint, that a key is
// required (it authenticates every request), and that it speaks the OpenAI
// shape rather than getting its own adapter.
func TestOpenRouterAccounts(t *testing.T) {
	t.Parallel()

	base := Account{Name: "router", Provider: ProviderOpenRouter, Model: "anthropic/claude-sonnet-4", Tier: TierFrontier}

	t.Run("default endpoint", func(t *testing.T) {
		acct := base
		acct.APIKey = "sk-or-test"
		if got, want := acct.Endpoint(), "https://openrouter.ai/api/v1"; got != want {
			t.Errorf("Endpoint() = %q, want %q", got, want)
		}
	})

	t.Run("a key is required", func(t *testing.T) {
		if err := base.Validate(); err == nil {
			t.Fatal("Validate() accepted an OpenRouter account with no API key")
		} else if !strings.Contains(err.Error(), "needs an API key") {
			t.Errorf("Validate() error = %v, want it to name the missing key", err)
		}
	})

	t.Run("valid with a key", func(t *testing.T) {
		acct := base
		acct.APIKey = "sk-or-test"
		if err := acct.Validate(); err != nil {
			t.Errorf("Validate() = %v, want nil", err)
		}
	})

	// A broker is never local: the prompt leaves the machine, and the console
	// shows that fact rather than making the user infer it.
	t.Run("never local", func(t *testing.T) {
		acct := base
		acct.APIKey = "sk-or-test"
		if acct.Local() {
			t.Error("Local() = true for a hosted broker")
		}
	})

	t.Run("uses the openai adapter", func(t *testing.T) {
		acct := base
		acct.APIKey = "sk-or-test"
		c, err := NewClient(acct, nil)
		if err != nil {
			t.Fatalf("NewClient() = %v", err)
		}
		if _, ok := c.(*openAIClient); !ok {
			t.Errorf("NewClient() returned %T, want *openAIClient", c)
		}
	})
}
