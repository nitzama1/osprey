import { useEffect, useRef, useState } from 'react';

/**
 * Which API a request is spoken in. All but Anthropic use the OpenAI
 * chat-completions shape; `openai-compatible` is anything else that also does,
 * at a URL you supply — a proxy, a gateway, or another machine on the LAN.
 *
 * `openrouter` is a broker: the prompt reaches OpenRouter and then whichever
 * upstream serves the model you named, so it is two parties rather than one.
 */
export type AIProvider =
  | 'openai'
  | 'anthropic'
  | 'ollama'
  | 'openrouter'
  | 'openai-compatible';

/**
 * What a model is trusted with. The tier is a gate rather than a label: a
 * local-small model may only restate deterministic findings, while the larger
 * tiers may also rank them and propose combinations.
 */
export type AITier = 'frontier' | 'local-large' | 'local-small';

/**
 * A stored account as the server reports it. The API key is replaced by the one
 * bit this page is allowed to know about it, because the server never reads a
 * secret back out.
 */
export interface AIAccount {
  id: string;
  name: string;
  provider: AIProvider;
  base_url: string;
  model: string;
  tier: AITier;
  enabled: boolean;
  api_key_set: boolean;
}

/**
 * An account as this page submits it. `api_key` is absent when the user typed
 * nothing, which on an edit means "keep the key that is already stored".
 */
export interface AIAccountDraft {
  name: string;
  provider: AIProvider;
  base_url: string;
  model: string;
  tier: AITier;
  enabled: boolean;
  api_key?: string;
}

/** The schedule osprey analyses on, and the limits it runs under. */
export interface Autopilot {
  enabled: boolean;
  account_id: string;
  interval: string;
  scan_first: boolean;
  alert: boolean;
  monthly_token_budget: number;
}

/**
 * Which control a failed write belongs to. The autopilot switch and the account
 * form are two panels on one page, and a message printed under the wrong one is
 * a message the user does not connect to what they just did.
 */
export type WriteScope = 'account' | 'autopilot';

/**
 * Every write is owned by the caller. The callbacks are fire-and-forget, and
 * `busy`, `error` and `errorScope` are how the caller reports back on one:
 * `busy` while a request is in flight, `error` naming what failed when it did,
 * and `errorScope` saying which panel the user was in when it failed.
 */
export interface AIAccountsProps {
  accounts: AIAccount[];
  autopilot: Autopilot;
  busy: boolean;
  error: string;
  errorScope: WriteScope | '';
  onAdd: (draft: AIAccountDraft) => void;
  onUpdate: (id: string, draft: AIAccountDraft) => void;
  onDelete: (id: string) => void;
  onTest: (id: string) => void;
  onAutopilotChange: (next: Autopilot) => void;
  testResults: Record<string, { ok: boolean; detail: string }>;
}

const PROVIDER_LABEL: Record<AIProvider, string> = {
  openai: 'OpenAI',
  anthropic: 'Anthropic',
  ollama: 'Ollama',
  openrouter: 'OpenRouter',
  'openai-compatible': 'OpenAI-compatible',
};

/**
 * The endpoint used when the base URL is left empty, written without a scheme.
 *
 * The scheme is omitted deliberately: these are labels describing where the Go
 * server will connect, and the console's build-time privacy audit fails on any
 * absolute URL in the bundle. That check is worth more than the four characters
 * — it is what proves the page loads nothing from anywhere but this binary — so
 * the label bends rather than the guard.
 *
 * An OpenAI-compatible endpoint has no default by definition: the point of that
 * provider is pointing osprey at something it has never heard of.
 */
const PROVIDER_BASE_URL: Record<AIProvider, string> = {
  openai: 'api.openai.com/v1',
  anthropic: 'api.anthropic.com/v1',
  ollama: 'localhost:11434/v1',
  openrouter: 'openrouter.ai/api/v1',
  'openai-compatible': '',
};

const PROVIDER_MODEL_HINT: Record<AIProvider, string> = {
  openai: 'gpt-…',
  anthropic: 'claude-…',
  ollama: 'llama3.1:70b',
  openrouter: 'vendor/model, as OpenRouter lists it',
  'openai-compatible': 'the model id this endpoint serves',
};

const PROVIDER_KEY_HINT: Record<AIProvider, string> = {
  openai: 'sk-…',
  anthropic: 'sk-ant-…',
  ollama: 'not needed for a local Ollama server',
  openrouter: 'sk-or-…',
  'openai-compatible': 'whatever this endpoint expects, if anything',
};

/**
 * Whether a new account is useless without a key. Ollama authenticates nothing,
 * and a self-hosted OpenAI-compatible endpoint frequently does not either, so
 * demanding a key there would block a working configuration.
 */
const PROVIDER_NEEDS_KEY: Record<AIProvider, boolean> = {
  openai: true,
  anthropic: true,
  ollama: false,
  openrouter: true,
  'openai-compatible': false,
};

/**
 * The tier that follows from the provider. Only a provider change applies it, so
 * an operator who deliberately downgrades a tier keeps that choice.
 */
const PROVIDER_TIER: Record<AIProvider, AITier> = {
  openai: 'frontier',
  anthropic: 'frontier',
  ollama: 'local-large',
  openrouter: 'frontier',
  'openai-compatible': 'frontier',
};

const TIER_LABEL: Record<AITier, string> = {
  frontier: 'Frontier',
  'local-large': 'Local large',
  'local-small': 'Local small',
};

const TIER_NOTE: Record<AITier, string> = {
  frontier:
    'Hosted GPT or Claude class. Allowed every analysis task: ranking, narratives and combination hypotheses.',
  'local-large':
    '70B class or better. Same tasks as frontier, with its verdicts marked lower-confidence.',
  'local-small':
    '8B class. Restricted to summarising findings the rule engine already produced — it is never asked to hypothesise, because a model this size invents combinations that are not there.',
};

/** Fields of an account draft other than the write-only key. */
type Fields = Omit<AIAccountDraft, 'api_key'>;

const BLANK: Fields = {
  name: '',
  provider: 'openai',
  base_url: '',
  model: '',
  tier: 'frontier',
  enabled: true,
};

/**
 * Where a request will actually go, so the page can name the host instead of
 * assuming the provider default was left alone.
 */
interface Endpoint {
  host: string;
  /** On this machine, and therefore no network egress at all. */
  local: boolean;
  /** Off this machine over plain HTTP: key and digest would be readable on the wire. */
  insecure: boolean;
}

const NO_ENDPOINT: Endpoint = { host: '', local: false, insecure: false };

function endpointOf(provider: AIProvider, baseURL: string): Endpoint {
  const raw = baseURL.trim() || PROVIDER_BASE_URL[provider];
  if (!raw) return NO_ENDPOINT;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return NO_ENDPOINT;
  }
  const host = url.hostname;
  const local =
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host === '::1' ||
    host === '[::1]' ||
    host.endsWith('.localhost');
  return { host: url.host, local, insecure: !local && url.protocol !== 'https:' };
}

/**
 * The first reason this draft cannot be saved, phrased as what to do about it.
 * Empty means it can be saved.
 */
function problemWith(
  fields: Fields,
  key: string,
  editing: boolean,
  endpoint: Endpoint,
): string {
  if (!fields.name.trim()) {
    return 'Give the account a name. It is how autopilot and the CLI refer to it.';
  }
  if (!fields.model.trim()) {
    // The field's placeholder already shows the shape, so repeating it here
    // would read as "gpt-…." with the sentence's own full stop after it.
    return 'Name the model to call. osprey does not pick one for you.';
  }
  if (!fields.base_url.trim() && !PROVIDER_BASE_URL[fields.provider]) {
    return `${PROVIDER_LABEL[fields.provider]} has no default endpoint: paste the base URL it serves, usually ending in /v1.`;
  }
  if (!endpoint.host) {
    // Written without a literal URL for the same reason as PROVIDER_BASE_URL:
    // the bundle audit fails on any absolute URL, guard before convenience.
    return 'That base URL does not parse. Include the scheme — https, or http for a local endpoint.';
  }
  // Only on add: an empty key on an edit means "keep the stored one", which is
  // the whole point of a write-only field.
  if (!editing && !key && PROVIDER_NEEDS_KEY[fields.provider]) {
    return `${PROVIDER_LABEL[fields.provider]} rejects an unauthenticated request. Paste the API key.`;
  }
  return '';
}

/**
 * Why autopilot will not do anything, if it will not. An enabled schedule that
 * silently never runs is the worst state this page can be left in, so each of
 * these is stated on the panel rather than discovered from an empty history.
 */
function autopilotProblem(autopilot: Autopilot, accounts: AIAccount[]): string {
  if (!autopilot.enabled) return '';
  const account = accounts.find((a) => a.id === autopilot.account_id);
  if (!account) {
    return 'Autopilot is on, but the account it should run as is not in this list. Pick one.';
  }
  if (!account.enabled) {
    return `Autopilot is on and set to run as ${account.name}, which is disabled. Enable the account or choose another.`;
  }
  if (!autopilot.interval.trim()) {
    return 'Autopilot is on with no interval. Give it one, for example 6h.';
  }
  return '';
}

/**
 * AI accounts and the autopilot schedule that uses them.
 *
 * Two things on this page are worth reading before touching a field. Keys are
 * write-only: the server reports that one is stored and never sends the value
 * back, so an empty key box on an edit means "leave the stored key alone" and
 * there is nothing here to leak into a screenshot. And autonomy here is narrow
 * on purpose — the model is handed a pseudonymized digest and returns JSON. It
 * is stated in full on the page rather than in a comment, because the operator
 * is the one who has to decide whether that trade is acceptable.
 *
 * Every write is owned by the caller. This view holds only what the user is
 * currently typing, which is why the form clears on a completed save and keeps
 * everything on a failed one.
 */
export function AIAccounts({
  accounts,
  autopilot,
  busy,
  error,
  errorScope,
  onAdd,
  onUpdate,
  onDelete,
  onTest,
  onAutopilotChange,
  testResults,
}: AIAccountsProps): React.JSX.Element {
  const [editing, setEditing] = useState('');
  const [fields, setFields] = useState<Fields>(BLANK);
  // The key lives apart from the rest of the draft and starts empty on every
  // load and every edit, because the server has no value to prefill it with.
  const [key, setKey] = useState('');
  // A blank-form complaint before the user has tried to save is nagging, so the
  // problem text waits for a submit.
  const [attempted, setAttempted] = useState(false);
  // Deleting an account discards a secret that cannot be read back, so the
  // button asks twice. An inline second click beats a modal: it keeps the row,
  // and the row is what says which account is about to go.
  const [confirming, setConfirming] = useState('');

  const edited = editing ? accounts.find((a) => a.id === editing) : undefined;
  const endpoint = endpointOf(fields.provider, fields.base_url);
  const problem = problemWith(fields, key, editing !== '', endpoint);
  const scheduleProblem = autopilotProblem(autopilot, accounts);
  // A refused autopilot change is reported under the autopilot switch, not under
  // the account form the user never touched. A failed read has no scope and
  // stays where every other configuration failure has always appeared.
  const accountError = errorScope === 'autopilot' ? '' : error;
  const scheduleError = errorScope === 'autopilot' ? error : '';

  // The caller owns the request, so the only evidence this page gets that a
  // write landed is a finished `busy` with no error. Clearing on click instead
  // would throw away everything typed the moment a save failed, and the API key
  // is the one field nobody can retype from memory. `accounts` is a dependency
  // on purpose: a caller that completes the write without ever flipping `busy`
  // still re-renders with the new list, and that is the same evidence.
  const submitted = useRef(false);
  useEffect(() => {
    if (!submitted.current || busy) return;
    submitted.current = false;
    if (accountError) return;
    setEditing('');
    setFields(BLANK);
    setKey('');
    setAttempted(false);
  }, [busy, accountError, accounts]);

  const startEdit = (account: AIAccount) => {
    setEditing(account.id);
    setFields({
      name: account.name,
      provider: account.provider,
      base_url: account.base_url,
      model: account.model,
      tier: account.tier,
      enabled: account.enabled,
    });
    setKey('');
    setAttempted(false);
  };

  const cancelEdit = () => {
    setEditing('');
    setFields(BLANK);
    setKey('');
    setAttempted(false);
  };

  const submit = () => {
    setAttempted(true);
    if (problem || busy) return;
    const draft: AIAccountDraft = {
      name: fields.name.trim(),
      provider: fields.provider,
      base_url: fields.base_url.trim(),
      model: fields.model.trim(),
      tier: fields.tier,
      enabled: fields.enabled,
    };
    if (key) draft.api_key = key;
    submitted.current = true;
    if (editing) onUpdate(editing, draft);
    else onAdd(draft);
  };

  const patchSchedule = (next: Partial<Autopilot>) =>
    onAutopilotChange({ ...autopilot, ...next });

  return (
    <section>
      <h1>
        AI accounts{' '}
        {accounts.length > 0 ? (
          <span className="count">{accounts.length}</span>
        ) : null}
      </h1>
      <p className="lede">
        One or more model endpoints, stored in <code>~/.osprey/osprey.db</code>{' '}
        alongside everything else osprey knows. Nothing on this page changes what
        a scan finds: the rule engine runs the same way with no account
        configured at all, and analysis is the layer on top.
      </p>

      <div className="panel settings-section ai-scope">
        <h2>What autopilot actually does</h2>
        <p>
          Autopilot is a timer, not an agent. On each tick osprey runs the scan
          itself, ranks the results with the deterministic rule engine,
          serialises the top units into a digest and asks the model for one
          schema-constrained JSON verdict per unit. The plan is fixed Go code:
          the model selects nothing, calls nothing and writes nothing — it cannot
          start a scan, run a command or touch your cloud. Before the digest is
          built, every ARN becomes an HMAC id and account ids and IP addresses
          are masked, so the model can tell you an entry point is exposed without
          ever learning its name, and osprey maps the ids back locally when it
          shows you the verdict. Finding titles and descriptions do reach the
          model, and those strings can be written by whoever named the resource
          or authored the CVE text, so treat a verdict as a lead to check rather
          than a fact to act on.
        </p>
        <p className="sub">
          Ollama on localhost is the only configuration here where nothing leaves
          the machine. Every other provider — including an OpenAI-compatible
          endpoint you host yourself — sends the pseudonymized digest across the
          network to that endpoint.
        </p>
      </div>

      <div className="panel settings-section">
        <h2>Configured accounts</h2>
        {accounts.length > 0 ? (
          <p className="sub">
            Test sends one small request and reports what came back. It is the
            only thing on this page that talks to a provider.
          </p>
        ) : null}

        {accounts.length === 0 ? (
          <p className="empty">
            <strong>No AI accounts yet.</strong> Analysis and autopilot stay off
            until one is configured; scans, rules and attack paths work without
            it.
          </p>
        ) : (
          <ul className="tool-list">
            {accounts.map((account) => {
              const result = testResults[account.id];
              const where =
                account.base_url || PROVIDER_BASE_URL[account.provider];
              return (
                <li key={account.id}>
                  <div className="tool-head">
                    <strong>{account.name}</strong>
                    <code>{account.model}</code>
                    <span className="pill ai-tier">
                      {TIER_LABEL[account.tier]}
                    </span>
                    {account.enabled ? null : (
                      <span className="pill ai-off">Disabled</span>
                    )}
                    {/* Four buttons repeated down the list all read "Test",
                        "Edit", "Delete" out of context, so each one names the
                        account it acts on for anything not looking at the row. */}
                    <span className="ai-acts">
                      <button
                        type="button"
                        disabled={busy}
                        aria-label={`Test ${account.name}`}
                        onClick={() => onTest(account.id)}
                      >
                        Test
                      </button>
                      {/* Sending the row back without an api_key leaves the
                          stored key in place, so a quick enable or disable
                          cannot cost anyone their credential. */}
                      <button
                        type="button"
                        disabled={busy}
                        aria-label={`${account.enabled ? 'Disable' : 'Enable'} ${account.name}`}
                        onClick={() =>
                          onUpdate(account.id, {
                            name: account.name,
                            provider: account.provider,
                            base_url: account.base_url,
                            model: account.model,
                            tier: account.tier,
                            enabled: !account.enabled,
                          })
                        }
                      >
                        {account.enabled ? 'Disable' : 'Enable'}
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        aria-label={`Edit ${account.name}`}
                        onClick={() => startEdit(account)}
                      >
                        Edit
                      </button>
                      {confirming === account.id ? (
                        <>
                          <button
                            type="button"
                            disabled={busy}
                            aria-label={`Confirm deleting ${account.name}`}
                            onClick={() => {
                              setConfirming('');
                              onDelete(account.id);
                            }}
                          >
                            Confirm delete
                          </button>
                          <button
                            type="button"
                            aria-label={`Keep ${account.name}`}
                            onClick={() => setConfirming('')}
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          disabled={busy}
                          aria-label={`Delete ${account.name}`}
                          onClick={() => setConfirming(account.id)}
                        >
                          Delete
                        </button>
                      )}
                    </span>
                  </div>
                  <p className="tool-detail">
                    {PROVIDER_LABEL[account.provider]} ·{' '}
                    {where || 'no endpoint set'} ·{' '}
                    {account.api_key_set ? 'key stored' : 'no key stored'}
                  </p>
                  {confirming === account.id ? (
                    <p className="tool-detail">
                      Deleting this account removes the stored key with it. There
                      is no copy: osprey cannot read a key back out, so it cannot
                      hand you one to save first.
                    </p>
                  ) : null}
                  {result ? (
                    <p className={`tool-detail ${result.ok ? 'ai-ok' : 'error'}`}>
                      {result.ok ? 'Answered a test request' : 'Test failed'}
                      {result.detail ? ` — ${result.detail}` : ''}
                    </p>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </div>

      <div className="panel settings-section">
        <h2>{edited ? `Edit ${edited.name}` : 'Add an account'}</h2>
        <p className="sub">
          The model is called with a JSON schema and given no tools, so the same
          account cannot be used for anything but analysis.
        </p>

        <div className="toolbar">
          <label className="field grow">
            Name
            <input
              type="text"
              value={fields.name}
              placeholder="work openai"
              onChange={(e) => setFields({ ...fields, name: e.currentTarget.value })}
            />
          </label>

          <label className="field">
            Provider
            <select
              value={fields.provider}
              onChange={(e) => {
                const provider = e.currentTarget.value as AIProvider;
                // The endpoint belongs to the provider it was typed for, and the
                // tier follows from the provider, so both reset together. The
                // placeholder then shows the new default.
                setFields({
                  ...fields,
                  provider,
                  base_url: '',
                  tier: PROVIDER_TIER[provider],
                });
              }}
            >
              {(Object.keys(PROVIDER_LABEL) as AIProvider[]).map((p) => (
                <option key={p} value={p}>
                  {PROVIDER_LABEL[p]}
                </option>
              ))}
            </select>
          </label>

          <label className="field">
            Tier
            <select
              value={fields.tier}
              onChange={(e) =>
                setFields({ ...fields, tier: e.currentTarget.value as AITier })
              }
            >
              {(Object.keys(TIER_LABEL) as AITier[]).map((t) => (
                <option key={t} value={t}>
                  {TIER_LABEL[t]}
                </option>
              ))}
            </select>
          </label>
        </div>

        <div className="toolbar">
          <label className="field grow">
            Model
            <input
              type="text"
              value={fields.model}
              placeholder={PROVIDER_MODEL_HINT[fields.provider]}
              onChange={(e) =>
                setFields({ ...fields, model: e.currentTarget.value })
              }
            />
          </label>

          <label className="field grow">
            Base URL
            <input
              type="text"
              value={fields.base_url}
              placeholder={
                PROVIDER_BASE_URL[fields.provider] ||
                'your-endpoint/v1 — required, this provider has no default'
              }
              onChange={(e) =>
                setFields({ ...fields, base_url: e.currentTarget.value })
              }
            />
          </label>
        </div>

        <div className="toolbar">
          <label className="field grow">
            API key
            <input
              type="password"
              value={key}
              autoComplete="off"
              placeholder={
                edited?.api_key_set
                  ? 'Stored — type to replace'
                  : PROVIDER_KEY_HINT[fields.provider]
              }
              onChange={(e) => setKey(e.currentTarget.value)}
            />
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={fields.enabled}
              onChange={(e) =>
                setFields({ ...fields, enabled: e.currentTarget.checked })
              }
            />
            Available for analysis and autopilot
          </label>
        </div>

        {/* Each of these is a separate claim — what this tier may do, where the
            request goes, what an empty key box means — so they are spaced apart
            rather than left to run together into one paragraph-shaped blur. */}
        <div className="ai-notes">
          {edited ? (
            <p className="sub">
              {edited.api_key_set
                ? 'A key is stored for this account. Leave the box empty and it stays as it is — osprey never sends a key back, so this box cannot show you the one you already have.'
                : 'No key is stored for this account. Leaving the box empty keeps it that way.'}
            </p>
          ) : null}

          <p className="sub">
            {TIER_LABEL[fields.tier]}: {TIER_NOTE[fields.tier]}
          </p>

          {endpoint.host ? (
            <p className="sub">
              {endpoint.local
                ? `Requests go to ${endpoint.host} on this machine. No digest, prompt or key crosses the network.`
                : `Pseudonymized digests are sent to ${endpoint.host}. Whoever runs that endpoint sees the digest and can retain it under their own terms.`}
            </p>
          ) : null}

          {endpoint.insecure ? (
            <p className="tool-detail error">
              {endpoint.host} is off this machine and reached over plain HTTP:
              the API key and every digest would be readable by anything on the
              path. Use HTTPS, or point this at localhost.
            </p>
          ) : null}

          {attempted && problem ? (
            <p className="tool-detail error" role="alert">
              {problem}
            </p>
          ) : null}

          {accountError ? (
            <p className="tool-detail error" role="alert">
              {accountError}
            </p>
          ) : null}
        </div>

        <div className="toolbar save-bar" style={{ marginBottom: 0 }}>
          <button
            type="button"
            className="primary"
            disabled={busy}
            onClick={submit}
          >
            {busy ? 'Saving…' : edited ? 'Save account' : 'Add account'}
          </button>
          {edited ? (
            <button type="button" disabled={busy} onClick={cancelEdit}>
              Cancel
            </button>
          ) : null}
          <span className="sub">
            Stored locally. The key is sent to the provider you chose and nowhere
            else.
          </span>
        </div>
      </div>

      <div className="panel settings-section">
        <h2>Autopilot</h2>
        <p className="sub">
          Unattended analysis on a schedule. Off by default: with autopilot
          disabled, analysis happens only when you ask for it.
        </p>

        <div className="toolbar">
          <label className="check">
            <input
              type="checkbox"
              checked={autopilot.enabled}
              onChange={(e) => patchSchedule({ enabled: e.currentTarget.checked })}
            />
            Run analysis on a schedule
          </label>
        </div>

        <div className="toolbar">
          <label className="field grow">
            Run as
            <select
              value={autopilot.account_id}
              onChange={(e) => patchSchedule({ account_id: e.currentTarget.value })}
            >
              <option value="">No account chosen</option>
              {accounts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} · {a.model}
                  {a.enabled ? '' : ' (disabled)'}
                </option>
              ))}
            </select>
          </label>

          <label className="field">
            Every
            <input
              type="text"
              value={autopilot.interval}
              placeholder="6h"
              onChange={(e) => patchSchedule({ interval: e.currentTarget.value })}
            />
          </label>

          <label className="field">
            Monthly token budget
            <input
              type="text"
              inputMode="numeric"
              value={
                autopilot.monthly_token_budget === 0
                  ? ''
                  : String(autopilot.monthly_token_budget)
              }
              placeholder="2000000 (empty = no cap)"
              onChange={(e) =>
                patchSchedule({
                  monthly_token_budget: Number(e.currentTarget.value) || 0,
                })
              }
            />
          </label>
        </div>

        <div className="toolbar">
          <label className="check">
            <input
              type="checkbox"
              checked={autopilot.scan_first}
              onChange={(e) =>
                patchSchedule({ scan_first: e.currentTarget.checked })
              }
            />
            Scan before analysing
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={autopilot.alert}
              onChange={(e) => patchSchedule({ alert: e.currentTarget.checked })}
            />
            Alert through the configured webhooks
          </label>
        </div>

        <p className="sub ai-prose">
          Without the scan, each run analyses the newest scan already in the
          database, so the verdict is only as current as that scan. The budget
          counts input plus output tokens across the calendar month and stops the
          model calls once it is spent; a full scan runs on the order of 200k
          tokens at the default of twenty units, which is what makes an unbounded
          schedule expensive rather than merely noisy. A local account spends
          your own hardware instead, so the cap matters mainly for a hosted
          provider.
        </p>

        {scheduleProblem ? (
          <p className="tool-detail error">{scheduleProblem}</p>
        ) : null}

        {scheduleError ? (
          <p className="tool-detail error" role="alert">
            {scheduleError}
          </p>
        ) : null}
      </div>
    </section>
  );
}
