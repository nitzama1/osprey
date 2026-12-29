import { useEffect, useState } from 'react';
import {
  api,
  ApiError,
  type LicenseState,
  type LicenseStatus,
  type Settings as StoredSettings,
  type SettingsPatch,
  type Tool,
} from '../api';
import { useAIConfig } from '../aiconfig';
import { useAsync } from '../hooks';
import { ErrorBox, Loading } from '../ui';
import { AIAccounts } from './AIAccounts';

/**
 * Everything osprey can be configured with, in one place.
 *
 * These are defaults, not overrides — the same values the CLI reads, with an
 * explicit flag always winning. That is why each field says what happens when
 * it is left empty: a settings page whose blank fields mean something unstated
 * is a page you have to read the source to use.
 *
 * Secrets are write-only. The server reports whether a webhook or a license
 * token is set and never sends the value back, so nothing here can leak one
 * into a screenshot or a screen share.
 */
export function Settings() {
  const stored = useAsync('settings', api.settings);

  return (
    <section>
      <h1>Settings</h1>
      <p className="lede">
        Defaults for every scan, stored in <code>~/.osprey/osprey.db</code> and
        shared with the command line. A flag always wins over a setting, so
        nothing here changes what an explicit <code>osprey scan aws --region …</code>{' '}
        does. Run <code>osprey config show</code> to see the same values from a
        terminal.
      </p>

      {stored.state.status === 'loading' ? (
        <Loading what="settings" />
      ) : stored.state.status === 'error' ? (
        <ErrorBox
          what="the settings"
          message={stored.state.message}
          detail={stored.state.detail}
          onRetry={stored.reload}
        />
      ) : (
        <>
          {/* The server answers with defaults and this note rather than an
              error when the stored row will not parse, because a 500 here was
              a dead end: the page could not render and the save that would
              overwrite the bad row failed the same way. */}
          {stored.state.data.problem ? (
            <p className="ai-note error">
              Stored settings could not be read: {stored.state.data.problem}
            </p>
          ) : null}
          <SettingsForm initial={stored.state.data} />
        </>
      )}
    </section>
  );
}

function SettingsForm({ initial }: { initial: StoredSettings }) {
  const profiles = useAsync('profiles', api.profiles);
  const available = profiles.state.status === 'ok' ? profiles.state.data : null;

  // The save response is the new stored state, so it replaces this snapshot
  // directly. Re-fetching instead would unmount the form mid-confirmation:
  // the "Saved" note would vanish with it, and every field would flash through
  // a loading state on its way back to the value just written.
  const [current, setCurrent] = useState(initial);

  const [scan, setScan] = useState(current.scan);
  const [tools, setTools] = useState(current.tools);
  const [worker, setWorker] = useState(current.worker);
  const [consolePort, setConsolePort] = useState(current.console.port);
  // Secrets start empty because the server never sends them. An empty box means
  // "leave whatever is stored alone"; the Clear button is how you remove one.
  const [slack, setSlack] = useState('');
  const [teams, setTeams] = useState('');
  const [licenseToken, setLicenseToken] = useState('');

  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');
  const [saved, setSaved] = useState(false);
  const [terraformDraft, setTerraformDraft] = useState('');

  // A save is worth confirming, but a permanent "Saved" badge is a lie the
  // moment the next edit is typed.
  useEffect(() => {
    if (!saved) return;
    const timer = window.setTimeout(() => setSaved(false), 2500);
    return () => window.clearTimeout(timer);
  }, [saved]);

  const save = async (patch: SettingsPatch) => {
    setSaving(true);
    setSaveError('');
    try {
      setCurrent(await api.saveSettings(patch));
      setSlack('');
      setTeams('');
      setLicenseToken('');
      setSaved(true);
    } catch (err) {
      setSaveError(
        err instanceof ApiError ? err.message : 'Could not save the settings.',
      );
    } finally {
      setSaving(false);
    }
  };

  const saveAll = () => {
    const patch: SettingsPatch = {
      scan: {
        profile: scan.profile,
        region: scan.region,
        with_prowler: scan.with_prowler,
        with_trivy: scan.with_trivy,
        terraform_dirs: scan.terraform_dirs,
        max_images: scan.max_images,
        engine_timeout: scan.engine_timeout,
      },
      tools: { prowler_path: tools.prowler_path, trivy_path: tools.trivy_path },
      worker: {
        interval: worker.interval,
        poll_interval: worker.poll_interval,
        cloudtrail_disabled: worker.cloudtrail_disabled,
      },
      console: { port: consolePort },
    };
    // Only send a secret the user actually typed: an untouched box must not
    // overwrite a stored value with an empty string.
    if (slack) patch.worker!.slack_webhook = slack;
    if (teams) patch.worker!.teams_webhook = teams;
    if (licenseToken) patch.license = { token: licenseToken };
    void save(patch);
  };

  const addTerraformDir = () => {
    const dir = terraformDraft.trim();
    if (!dir || scan.terraform_dirs.includes(dir)) return;
    setScan({ ...scan, terraform_dirs: [...scan.terraform_dirs, dir] });
    setTerraformDraft('');
  };

  return (
    <>
      <Section
        title="Scan defaults"
        blurb="Used by a scan started here and by osprey scan aws when the matching flag is absent."
      >
        <div className="toolbar">
          <label className="field">
            AWS profile
            <select
              value={scan.profile}
              onChange={(e) => setScan({ ...scan, profile: e.currentTarget.value })}
            >
              <option value="">Default credential chain</option>
              {available?.profiles.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
          </label>

          <label className="field">
            Region
            <select
              value={scan.region}
              onChange={(e) => setScan({ ...scan, region: e.currentTarget.value })}
            >
              <option value="">Profile or AWS_REGION</option>
              {available?.regions.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </label>

          <label className="field">
            Image cap
            <input
              type="text"
              inputMode="numeric"
              value={scan.max_images === 0 ? '' : String(scan.max_images)}
              placeholder={`${current.defaults.max_images} (negative = no cap)`}
              onChange={(e) =>
                setScan({ ...scan, max_images: Number(e.currentTarget.value) || 0 })
              }
            />
          </label>

          <label className="field">
            Engine timeout
            <input
              type="text"
              value={scan.engine_timeout}
              placeholder="30m Prowler, 10m per Trivy target"
              onChange={(e) =>
                setScan({ ...scan, engine_timeout: e.currentTarget.value })
              }
            />
          </label>
        </div>

        <div className="toolbar" style={{ marginBottom: 0 }}>
          <label className="check">
            <input
              type="checkbox"
              checked={scan.with_prowler}
              onChange={(e) =>
                setScan({ ...scan, with_prowler: e.currentTarget.checked })
              }
            />
            Run Prowler on every scan
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={scan.with_trivy}
              onChange={(e) =>
                setScan({ ...scan, with_trivy: e.currentTarget.checked })
              }
            />
            Scan ECR images with Trivy on every scan
          </label>
        </div>

        <div className="field-block">
          <span className="field-label">Terraform directories</span>
          <p className="sub">
            Scanned with <code>trivy config</code> on every pass. Absolute paths
            only: a worker and a shell start in different directories.
          </p>
          {scan.terraform_dirs.length > 0 ? (
            <ul className="path-list">
              {scan.terraform_dirs.map((dir) => (
                <li key={dir}>
                  <code>{dir}</code>
                  <button
                    type="button"
                    onClick={() =>
                      setScan({
                        ...scan,
                        terraform_dirs: scan.terraform_dirs.filter((d) => d !== dir),
                      })
                    }
                  >
                    Remove
                  </button>
                </li>
              ))}
            </ul>
          ) : null}
          <div className="toolbar" style={{ marginBottom: 0 }}>
            <input
              type="text"
              className="grow"
              value={terraformDraft}
              placeholder="/Users/you/infra/prod"
              onChange={(e) => setTerraformDraft(e.currentTarget.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  addTerraformDir();
                }
              }}
            />
            <button type="button" onClick={addTerraformDir}>
              Add directory
            </button>
          </div>
        </div>
      </Section>

      <EnginesSection tools={tools} onToolsChange={setTools} />

      <AISection />

      <Section
        title="Worker"
        blurb="Defaults for osprey worker — the unattended mode that rescans on a schedule and alerts on what changed."
      >
        <div className="toolbar">
          <label className="field">
            Rescan every
            <input
              type="text"
              value={worker.interval}
              placeholder={current.defaults.worker_interval}
              onChange={(e) =>
                setWorker({ ...worker, interval: e.currentTarget.value })
              }
            />
          </label>
          <label className="field">
            CloudTrail poll every
            <input
              type="text"
              value={worker.poll_interval}
              placeholder={current.defaults.worker_poll_interval}
              onChange={(e) =>
                setWorker({ ...worker, poll_interval: e.currentTarget.value })
              }
            />
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={!worker.cloudtrail_disabled}
              onChange={(e) =>
                setWorker({
                  ...worker,
                  cloudtrail_disabled: !e.currentTarget.checked,
                })
              }
            />
            Watch high-risk CloudTrail events
          </label>
        </div>

        <SecretField
          label="Slack webhook"
          hint="hooks.slack.com/services/…"
          isSet={current.worker.slack_webhook_set}
          value={slack}
          onChange={setSlack}
          onClear={() => void save({ worker: { slack_webhook: '' } })}
          busy={saving}
        />
        <SecretField
          label="Teams webhook"
          hint="…logic.azure.com/workflows/… (Workflows webhook)"
          isSet={current.worker.teams_webhook_set}
          value={teams}
          onChange={setTeams}
          onClear={() => void save({ worker: { teams_webhook: '' } })}
          busy={saving}
        />
        <p className="sub">
          Webhook URLs are bearer credentials and the only thing osprey sends
          anywhere but your cloud provider: alert text, when the worker finds
          something new. They must use HTTPS, are stored in your local database,
          and are never shown again once saved.
        </p>
      </Section>

      <Section
        title="Console"
        blurb="This window. A port change applies the next time the console starts."
      >
        <div className="toolbar" style={{ marginBottom: 0 }}>
          <label className="field">
            Port
            <input
              type="text"
              inputMode="numeric"
              value={consolePort === 0 ? '' : String(consolePort)}
              placeholder={String(current.defaults.console_port)}
              onChange={(e) => setConsolePort(Number(e.currentTarget.value) || 0)}
            />
          </label>
        </div>
      </Section>

      <LicenseSection
        current={current}
        token={licenseToken}
        onToken={setLicenseToken}
        onClear={() => void save({ license: { token: '' } })}
        busy={saving}
      />

      {saveError ? (
        <div style={{ marginTop: '1rem' }}>
          <ErrorBox what="the settings" message={saveError} onRetry={saveAll} />
        </div>
      ) : null}

      <div className="toolbar save-bar">
        <button type="button" className="primary" disabled={saving} onClick={saveAll}>
          {saving ? 'Saving…' : 'Save settings'}
        </button>
        {saved ? <span className="saved-note">Saved</span> : null}
        <span className="sub">
          Stored locally. Nothing here is sent anywhere.
        </span>
      </div>
    </>
  );
}

/**
 * AI accounts and the schedule they run on. It saves itself rather than
 * participating in the page's Save button: an account is a record with a
 * server-assigned id and a write-only key, not a field that can sit in a draft
 * beside a port number.
 */
function AISection() {
  const ai = useAIConfig();

  if (ai.loading) return <Loading what="AI accounts" />;
  if (!ai.config) {
    return (
      <ErrorBox
        what="the AI accounts"
        message={ai.error || 'The AI configuration could not be read.'}
        onRetry={ai.reload}
      />
    );
  }

  return (
    <AIAccounts
      accounts={ai.config.accounts}
      autopilot={ai.config.autopilot}
      busy={ai.busy}
      error={ai.error}
      errorScope={ai.errorScope}
      testResults={ai.testResults}
      onAdd={ai.add}
      onUpdate={ai.update}
      onDelete={ai.remove}
      onTest={ai.test}
      onAutopilotChange={ai.setAutopilot}
    />
  );
}

function Section({
  title,
  blurb,
  children,
}: {
  title: string;
  blurb: string;
  children: React.ReactNode;
}) {
  return (
    <div className="panel settings-section">
      <h2>{title}</h2>
      <p className="sub">{blurb}</p>
      {children}
    </div>
  );
}

/**
 * A secret the server will not read back. The box is always empty on load, so
 * the only way to see a stored value is to have kept it elsewhere — which is
 * the point.
 */
function SecretField({
  label,
  hint,
  isSet,
  value,
  onChange,
  onClear,
  busy,
}: {
  label: string;
  hint: string;
  isSet: boolean;
  value: string;
  onChange: (v: string) => void;
  onClear: () => void;
  busy: boolean;
}) {
  return (
    <div className="toolbar" style={{ marginBottom: 0, marginTop: '0.6rem' }}>
      <label className="field grow">
        {label}
        <input
          type="password"
          value={value}
          autoComplete="off"
          placeholder={isSet ? 'Stored — type to replace' : hint}
          onChange={(e) => onChange(e.currentTarget.value)}
        />
      </label>
      {isSet ? (
        <button type="button" disabled={busy} onClick={onClear}>
          Clear
        </button>
      ) : null}
    </div>
  );
}

/** Pinned engines and whether this machine can run them. */
function EnginesSection({
  tools,
  onToolsChange,
}: {
  tools: StoredSettings['tools'];
  onToolsChange: (t: StoredSettings['tools']) => void;
}) {
  const list = useAsync('tools', api.tools);
  const [installing, setInstalling] = useState('');
  const [installError, setInstallError] = useState('');

  const install = async (name: string) => {
    setInstalling(name);
    setInstallError('');
    try {
      await api.installTool(name);
      list.reload();
    } catch (err) {
      setInstallError(
        err instanceof ApiError ? err.message : `Could not install ${name}.`,
      );
    } finally {
      setInstalling('');
    }
  };

  return (
    <Section
      title="Scanner engines"
      blurb="osprey runs pinned upstream releases as subprocesses; it links no scanner code and ships no scanner binary."
    >
      {list.state.status === 'loading' ? (
        <Loading what="engine status" />
      ) : list.state.status === 'error' ? (
        <ErrorBox
          what="the engine status"
          message={list.state.message}
          detail={list.state.detail}
          onRetry={list.reload}
        />
      ) : (
        <ul className="tool-list">
          {list.state.data.tools.map((tool) => (
            <ToolRow
              key={tool.name}
              tool={tool}
              busy={installing === tool.name}
              onInstall={() => void install(tool.name)}
            />
          ))}
        </ul>
      )}

      {installError ? <p className="tool-detail error">{installError}</p> : null}

      <div className="toolbar" style={{ marginTop: '0.75rem', marginBottom: 0 }}>
        <label className="field grow">
          Prowler executable
          <input
            type="text"
            value={tools.prowler_path}
            placeholder="found on PATH"
            onChange={(e) =>
              onToolsChange({ ...tools, prowler_path: e.currentTarget.value })
            }
          />
        </label>
        <label className="field grow">
          Trivy executable
          <input
            type="text"
            value={tools.trivy_path}
            placeholder="~/.osprey/tools — downloaded and checksum-verified"
            onChange={(e) =>
              onToolsChange({ ...tools, trivy_path: e.currentTarget.value })
            }
          />
        </label>
      </div>
    </Section>
  );
}

const TOOL_STATE_LABEL: Record<Tool['state'], string> = {
  ready: 'Ready',
  'off-pin': 'Off pin',
  'not-installed': 'Not installed',
  'not-downloaded': 'Not downloaded',
  error: 'Unusable',
};

function ToolRow({
  tool,
  busy,
  onInstall,
}: {
  tool: Tool;
  busy: boolean;
  onInstall: () => void;
}) {
  return (
    <li>
      <div className="tool-head">
        <strong>{tool.name}</strong>
        <code>{tool.version}</code>
        <span className={`pill tool-${tool.state}`}>
          {TOOL_STATE_LABEL[tool.state]}
        </span>
        {tool.installable && tool.state !== 'ready' ? (
          <button type="button" disabled={busy} onClick={onInstall}>
            {busy ? 'Installing…' : 'Download and verify'}
          </button>
        ) : null}
      </div>
      {tool.path ? <code className="tool-detail">{tool.path}</code> : null}
      {tool.detail ? <p className="tool-detail">{tool.detail}</p> : null}
    </li>
  );
}

const STATE_LABEL: Record<LicenseState, string> = {
  free: 'Free',
  licensed: 'Licensed',
  trial: 'Trial',
  expired: 'Trial ended',
};

/**
 * How much trial is left, in the words a person would use for it. days_left
 * rounds part days up (internal/entitle daysLeft), so the last day is 1 and a
 * running trial is never 0 — testing for 0 here left "Ends today" unreachable.
 */
function trialLeft(license: LicenseStatus): string {
  if (license.state === 'expired') return 'No time left';
  if (license.days_left === 1) return 'Ends today';
  return `${license.days_left} days left`;
}

/**
 * Trial and licence instants are UTC, and the CLI, `osprey license` and every
 * 402 quote the UTC calendar date. Rendering the browser's local date instead
 * put this page a day out from the enforcement everywhere east or west of
 * Greenwich: "Ends 1/4/2026" here against "the trial ended on 2026-03-31" in
 * the refusal.
 */
function utcDate(instant: string): string {
  return new Date(instant).toLocaleDateString(undefined, { timeZone: 'UTC' });
}

function LicenseSection({
  current,
  token,
  onToken,
  onClear,
  busy,
}: {
  current: StoredSettings;
  token: string;
  onToken: (v: string) => void;
  onClear: () => void;
  busy: boolean;
}) {
  const status = useAsync('license', api.license);
  const license: LicenseStatus | null =
    status.state.status === 'ok' ? status.state.data : null;

  return (
    <Section
      title="License"
      blurb="Verification of a token is an offline signature check: no request leaves this machine."
    >
      {/* A failed read used to render nothing at all here: no status, no
          countdown, no message — on the one page the header's "Scanning
          paused" chip sends the user to. */}
      {status.state.status === 'error' ? (
        <ErrorBox
          what="the license status"
          message={status.state.message}
          detail={status.state.detail}
          onRetry={status.reload}
        />
      ) : null}
      {license ? (
        <>
          <dl className="facts">
            <div>
              <dt>Status</dt>
              <dd>{STATE_LABEL[license.state]}</dd>
            </div>
            {/* A free install has no trial clock at all, so a Trial row there
                would print "0 days left" — a countdown to a cutoff that does
                not exist. */}
            {license.state === 'licensed' || license.state === 'free' ? null : (
              <div>
                <dt>Trial</dt>
                <dd>{trialLeft(license)}</dd>
              </div>
            )}
            {(license.state === 'trial' || license.state === 'expired') &&
            license.trial_ends ? (
              <div>
                <dt>{license.state === 'expired' ? 'Ended' : 'Ends'}</dt>
                <dd>{utcDate(license.trial_ends)}</dd>
              </div>
            ) : null}
            {license.licensee ? (
              <div>
                <dt>Licensed to</dt>
                <dd>{license.licensee}</dd>
              </div>
            ) : null}
            {license.tier ? (
              <div>
                <dt>Tier</dt>
                <dd>
                  {license.tier}
                  {license.seats ? ` · ${license.seats} seat(s)` : ''}
                </dd>
              </div>
            ) : null}
            {license.expires_at ? (
              <div>
                <dt>Expires</dt>
                <dd>{utcDate(license.expires_at)}</dd>
              </div>
            ) : null}
            {license.source ? (
              <div>
                <dt>Token from</dt>
                <dd>
                  {license.source === 'environment'
                    ? '$OSPREY_LICENSE'
                    : 'these settings'}
                </dd>
              </div>
            ) : null}
          </dl>

          {/* A rejected token is reported beside the trial, never instead of it:
              a trial quietly running because a pasted token failed its signature
              check is exactly the situation where the user needs to be told the
              token failed, while they still have days left to fix it. */}
          {license.problem ? (
            <p className="sub error">
              The license token on this machine was not accepted: {license.problem}
            </p>
          ) : null}

          <p className="sub">
            {license.state === 'free'
              ? 'osprey is free for now: scanning, correlation and AI run with no time limit and no license key.'
              : license.state === 'licensed'
                ? 'Scanning, correlation and AI run with no time limit on this machine.'
                : license.state === 'trial'
                  ? 'Everything is available until the trial ends. After that, scanning, importing scanner output and AI stop; every scan already recorded stays readable, and osprey report keeps working.'
                  : 'Scanning, importing scanner output and AI are paused. Every scan already recorded is still readable, and osprey report still works. Paste a license token below to resume.'}
          </p>
        </>
      ) : null}

      {current.license.from_environment ? (
        <p className="sub">
          <code>$OSPREY_LICENSE</code> is set and takes precedence: a token saved
          here would be stored but not used until that variable is unset.
        </p>
      ) : null}

      <SecretField
        label="License token"
        // Purchase wording only once the status says there is a price: while
        // it loads, a free install would otherwise flash "your purchase email".
        hint={
          !license
            ? 'paste a signed license token'
            : license.state === 'free'
              ? 'not needed while osprey is free'
              : 'paste the token from your purchase email'
        }
        isSet={current.license.token_set}
        value={token}
        onChange={onToken}
        onClear={onClear}
        busy={busy}
      />
    </Section>
  );
}
