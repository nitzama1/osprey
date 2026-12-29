// Typed mirror of the frozen HTTP contract served by `osprey serve`.
// Field names match the Go JSON tags exactly; nothing here reshapes the
// backend's vocabulary, because two names for one concept is how a UI starts
// lying about what the scanner found.

export const SEVERITIES = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
  'unknown',
] as const;

export type Severity = (typeof SEVERITIES)[number];

/** Rank for sorting: lower is more urgent. Unknown severities sort last. */
export function severityRank(s: string): number {
  const i = (SEVERITIES as readonly string[]).indexOf(s);
  return i === -1 ? SEVERITIES.length : i;
}

export function severityLabel(s: string): string {
  return (s || 'unknown').toUpperCase();
}

/** CSS class suffix; unrecognised severities fall back to the neutral tone. */
export function severityClass(s: string): string {
  return (SEVERITIES as readonly string[]).includes(s)
    ? `sev-${s}`
    : 'sev-unknown';
}

export interface Health {
  status: string;
  version: string;
  licensed: boolean;
  /**
   * The entitlement, mirrored here so the header can show a trial without a
   * second request. Empty when the server could not read the trial clock:
   * unknown is not expired, and a chip drawn on a failed read would be a lie.
   */
  state: LicenseState | '';
  /**
   * Whole days left in a trial, with part days rounded up: the last day of a
   * running trial is 1, and only a finished trial is 0. Meaningless outside a
   * trial; a free install reports 0.
   */
  days_left: number;
}

export interface Profiles {
  profiles: string[];
  regions: string[];
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  unknown: number;
}

export interface ScanSummary {
  id: number;
  target: string;
  started_at: string;
  finished_at: string;
  partial: boolean;
  total: number;
  counts: SeverityCounts;
}

export interface ScanList {
  scans: ScanSummary[];
}

export interface ScannerError {
  scanner: string;
  stage: string;
  error: string;
  stderr?: string;
}

export interface Finding {
  id: string;
  source: string;
  rule_id: string;
  severity: Severity;
  resource_arn: string;
  resource_type: string;
  region: string;
  title: string;
  description: string;
  remediation_template_id?: string;
  first_seen: string;
  last_seen: string;
}

export interface Combination {
  rule_id: string;
  title: string;
  severity: Severity;
  description: string;
  remediation: string;
  resources: string[] | null;
  evidence: string[] | null;
}

export interface AttackPath {
  technique_id: string;
  technique: string;
  severity: Severity;
  principal: string;
  target: string;
  steps: string[] | null;
}

export interface SeverityCount {
  severity: Severity;
  count: number;
}

export interface Report {
  schema_version: string;
  summary: { total: number; counts: SeverityCount[] | null };
  generated_at: string;
  tool: string;
  version: string;
  account: string;
  target: string;
  partial: boolean;
  errors: ScannerError[] | null;
  findings: Finding[] | null;
  combinations: Combination[] | null;
  attack_paths: AttackPath[] | null;
}

export interface Rule {
  id: string;
  title: string;
  severity: Severity;
  description: string;
  remediation: string;
}

export interface RuleList {
  rules: Rule[];
}

export type JobState = 'running' | 'done' | 'error';
export type JobStage =
  | 'identity'
  | 'tools'
  | 'collect'
  | 'graph'
  | 'scan'
  | 'analyze'
  | 'done';

/** Options for POST /api/scans; every engine beyond the native collectors is opt-in. */
export interface ScanOptions {
  profile: string;
  region: string;
  withProwler: boolean;
  withTrivy: boolean;
  terraformDirs: string[];
}

export interface Job {
  id: string;
  state: JobState;
  stage: JobStage;
  detail: string;
  progress: string[] | null;
  scan_id: number;
  error: string;
}

export interface JobList {
  jobs: Job[];
}

/** Stored configuration. Secrets are reported as set or not, never returned. */
export interface Settings {
  scan: {
    profile: string;
    region: string;
    with_prowler: boolean;
    with_trivy: boolean;
    terraform_dirs: string[];
    max_images: number;
    engine_timeout: string;
  };
  tools: { prowler_path: string; trivy_path: string };
  worker: {
    interval: string;
    poll_interval: string;
    cloudtrail_disabled: boolean;
    slack_webhook_set: boolean;
    teams_webhook_set: boolean;
  };
  console: { port: number };
  license: { token_set: boolean; from_environment: boolean };
  defaults: {
    console_port: number;
    worker_interval: string;
    worker_poll_interval: string;
    max_images: number;
  };
  /**
   * Present when the server could not read the stored row, in which case every
   * value above is a built-in default and saving replaces the unreadable row.
   */
  problem?: string;
}

/**
 * A settings patch. Every field is optional and an omitted one keeps its stored
 * value, which is what lets a section be saved without holding the secrets in
 * another — the page is never given them to hold.
 */
export type SettingsPatch = {
  scan?: Partial<Settings['scan']>;
  tools?: Partial<Settings['tools']>;
  worker?: Partial<
    Omit<Settings['worker'], 'slack_webhook_set' | 'teams_webhook_set'>
  > & { slack_webhook?: string; teams_webhook?: string };
  console?: Partial<Settings['console']>;
  license?: { token?: string };
};

export type ToolState =
  | 'ready'
  | 'off-pin'
  | 'not-installed'
  | 'not-downloaded'
  | 'error';

export interface Tool {
  name: string;
  version: string;
  source: string;
  state: ToolState;
  path: string;
  detail: string;
  installable: boolean;
}

export interface ToolList {
  tools: Tool[];
}

/** An AI account as the server reports it: never the key, only whether one is set. */
export interface AIAccount {
  id: string;
  name: string;
  provider: 'openai' | 'anthropic' | 'ollama' | 'openrouter' | 'openai-compatible';
  base_url: string;
  model: string;
  tier: 'frontier' | 'local-large' | 'local-small';
  enabled: boolean;
  api_key_set: boolean;
  /** True when inference happens on this machine, so no prompt leaves it. */
  local: boolean;
}

export interface AutopilotConfig {
  enabled: boolean;
  account_id: string;
  interval: string;
  scan_first: boolean;
  alert: boolean;
  monthly_token_budget: number;
  spent: number;
  min_interval: string;
}

export interface AIConfig {
  accounts: AIAccount[];
  autopilot: AutopilotConfig;
}

export interface AIAccountPatch {
  name?: string;
  provider?: AIAccount['provider'];
  base_url?: string;
  model?: string;
  tier?: AIAccount['tier'];
  enabled?: boolean;
  /** Omit to keep the stored key; send "" to clear it. */
  api_key?: string;
}

export interface AutopilotPatch {
  enabled?: boolean;
  account_id?: string;
  interval?: string;
  scan_first?: boolean;
  alert?: boolean;
  monthly_token_budget?: number;
}

/** One risk the model described, about one pseudonymized unit. */
export interface AIRisk {
  unit: string;
  severity: string;
  title: string;
  why: string;
  next_step: string;
  confidence: string;
}

export interface AIVerdict {
  summary: string;
  risks: AIRisk[] | null;
  hypotheses?: { title: string; why: string; confidence: string }[] | null;
  truncated?: boolean;
  notes?: string[] | null;
}

export interface AIReview {
  id: number;
  account_name: string;
  provider: string;
  model: string;
  created_at: string;
  unit_count: number;
  input_tokens: number;
  output_tokens: number;
  verdict?: AIVerdict;
  error?: string;
}

/** One tool the model ran while answering. Shown so an answer can be checked. */
export interface ChatStep {
  tool: string;
  summary: string;
}

/**
 * The scan a `start_scan` proposal would run, in the server's own field names.
 * Deliberately not `ScanOptions`: that is this client's shape, and a proposal
 * the user confirmed has to run with the options they read, so the two are
 * mapped across one field at a time rather than passed through.
 */
export interface ChatScanRequest {
  profile?: string;
  region?: string;
  with_prowler?: boolean;
  with_trivy?: boolean;
  terraform_dirs?: string[];
}

/**
 * Something the model wants osprey to do. Only `navigate` is applied by the
 * console on its own, because it is a hash change and reversible; every other
 * kind is a proposal that a real click has to confirm. Finding text is written
 * by whoever named the resource or authored the CVE description, so a model
 * must never be able to reach a mutation on its own.
 */
export interface ChatAction {
  kind: 'navigate' | 'start_scan' | 'run_review' | 'install_tool';
  /** The sentence the user is confirming. */
  label: string;
  route?: string;
  scan_id?: number;
  scan?: ChatScanRequest;
  tool?: string;
}

export interface ChatTurn {
  role: 'user' | 'assistant';
  content: string;
}

export interface ChatReply {
  reply: string;
  steps: ChatStep[];
  action?: ChatAction | null;
  model: string;
  usage: { input_tokens: number; output_tokens: number };
}

/**
 * One product, one gate. `free` is what every production build reports for
 * now: every feature, no trial clock, no key needed. `licensed` is a verified
 * token, which still verifies and still reports so while osprey is free.
 * `trial` and `expired` are the dormant paywall: the 30-day clock that starts
 * on first use and lives in the local database, and that clock run out with no
 * usable token. They come back only when internal/entitle's FreeForNow is
 * turned off, so the console keeps rendering them rather than lose the wording
 * the day pricing returns.
 */
export type LicenseState = 'free' | 'licensed' | 'trial' | 'expired';

export interface LicenseStatus {
  state: LicenseState;
  licensed: boolean;
  licensee?: string;
  tier?: string;
  seats?: number;
  expires_at?: string;
  features: string[];
  source: string;
  trial_started?: string;
  trial_ends?: string;
  /**
   * Whole days left in the trial, part days rounded up, so the last day is 1
   * and only a finished trial is 0.
   */
  days_left: number;
  /**
   * Why a token present on this machine cannot be used. Set independently of
   * `state`: a trial can be running *because* a pasted token was rejected, and
   * showing only the trial would hide the thing the user needs to fix.
   */
  problem?: string;
}

/**
 * A failed request must say what failed and what the user can do, so the error
 * carries the endpoint and the server's own message rather than "fetch failed".
 */
export class ApiError extends Error {
  readonly path: string;
  readonly status: number;

  constructor(path: string, status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.path = path;
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      ...init,
      headers: { Accept: 'application/json', ...(init?.headers ?? {}) },
    });
  } catch {
    // No status: the local server is not listening, or the page outlived it.
    throw new ApiError(
      path,
      0,
      'Cannot reach the osprey server on this machine. Is `osprey serve` still running?',
    );
  }

  const text = await res.text();
  if (!res.ok) {
    let message = `${res.status} ${res.statusText || 'request failed'}`;
    if (text) {
      try {
        const body = JSON.parse(text) as { error?: string };
        if (body.error) message = body.error;
      } catch {
        message = text.slice(0, 300);
      }
    }
    throw new ApiError(path, res.status, message);
  }

  if (!text) throw new ApiError(path, res.status, 'Server returned an empty body.');
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new ApiError(path, res.status, 'Server returned malformed JSON.');
  }
}

/**
 * Paths are origin-absolute on purpose. The server serves the app shell for any
 * extensionless path, so a hand-typed or stale URL like `/scans/1` can become the
 * document base — and a relative `api/health` would resolve to
 * `/scans/api/health` and 404. `/api/...` is depth-independent.
 */
export const api = {
  health: () => request<Health>('/api/health'),
  profiles: () => request<Profiles>('/api/profiles'),
  scans: () => request<ScanList>('/api/scans'),
  /**
   * One scan by id. `scans()` returns the newest hundred, so this is how a
   * bookmark to an older scan is resolved: absence from that list is not
   * absence from the database.
   */
  scan: (id: number) => request<ScanSummary>(`/api/scans/${id}`),
  report: (id: number) => request<Report>(`/api/scans/${id}/report`),
  rules: () => request<RuleList>('/api/rules'),
  job: (id: string) => request<Job>(`/api/jobs/${encodeURIComponent(id)}`),
  jobs: () => request<JobList>('/api/jobs'),
  startScan: (opts: ScanOptions) =>
    request<{ job_id: string }>('/api/scans', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        profile: opts.profile,
        region: opts.region,
        with_prowler: opts.withProwler,
        with_trivy: opts.withTrivy,
        terraform_dirs: opts.terraformDirs,
      }),
    }),
  settings: () => request<Settings>('/api/settings'),
  saveSettings: (patch: SettingsPatch) =>
    request<Settings>('/api/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    }),
  tools: () => request<ToolList>('/api/tools'),
  installTool: (name: string) =>
    request<Tool>(`/api/tools/${encodeURIComponent(name)}/install`, {
      method: 'POST',
    }),
  license: () => request<LicenseStatus>('/api/license'),
  ai: () => request<AIConfig>('/api/ai/accounts'),
  addAIAccount: (patch: AIAccountPatch) =>
    request<AIConfig>('/api/ai/accounts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    }),
  updateAIAccount: (id: string, patch: AIAccountPatch) =>
    request<AIConfig>(`/api/ai/accounts/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    }),
  deleteAIAccount: (id: string) =>
    request<AIConfig>(`/api/ai/accounts/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  testAIAccount: (id: string) =>
    request<{ ok: boolean; detail: string }>(
      `/api/ai/accounts/${encodeURIComponent(id)}/test`,
      { method: 'POST' },
    ),
  saveAutopilot: (patch: AutopilotPatch) =>
    request<AIConfig>('/api/ai/autopilot', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    }),
  reviews: (scanId: number) =>
    request<{ reviews: AIReview[] }>(`/api/scans/${scanId}/reviews`),
  startReview: (scanId: number, accountId?: string) =>
    request<{ started: boolean; account_id: string }>(`/api/scans/${scanId}/review`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ account_id: accountId ?? '' }),
    }),
  chat: (body: { account_id?: string; messages: ChatTurn[]; scan_id?: number }) =>
    request<ChatReply>('/api/ai/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
};
