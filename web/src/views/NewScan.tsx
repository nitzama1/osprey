import { useEffect, useRef, useState } from 'react';
import { api, type JobStage } from '../api';
import { useAsync } from '../hooks';
import { href } from '../route';
import { type ScanJob } from '../scanjob';
import { Empty, ErrorBox, Loading } from '../ui';

const STAGES: { key: JobStage; label: string }[] = [
  { key: 'identity', label: 'Identity' },
  { key: 'collect', label: 'Collect' },
  { key: 'graph', label: 'Graph' },
  { key: 'scan', label: 'Engines' },
  { key: 'analyze', label: 'Analyze' },
  { key: 'done', label: 'Done' },
];


/**
 * A scan takes about half a minute against a real account. Half a minute of a
 * static screen reads as a hung application, so the job's own progress lines are
 * streamed as they arrive: the feed is the difference between "working" and
 * "broken".
 */
export function NewScan({
  scan,
  onFinished,
}: {
  scan: ScanJob;
  onFinished: (scanId: number) => void;
}) {
  const profiles = useAsync('profiles', api.profiles);

  const [profile, setProfile] = useState('');
  const [region, setRegion] = useState('');
  const [withProwler, setWithProwler] = useState(false);
  const [withTrivy, setWithTrivy] = useState(false);
  const [terraformDir, setTerraformDir] = useState('');
  const [chosen, setChosen] = useState(false);
  const logRef = useRef<HTMLDivElement | null>(null);

  // The scan itself is owned by the app: it keeps running, and keeps being
  // polled, when this view unmounts because the user opened another tab.
  const { job, running, startError, startBlocked, pollError } = scan;

  // Preselect sensible defaults once, then leave the operator's choice alone.
  const available = profiles.state.status === 'ok' ? profiles.state.data : null;
  useEffect(() => {
    if (!available || chosen) return;
    setProfile(
      available.profiles.includes('default')
        ? 'default'
        : available.profiles[0] ?? '',
    );
    setRegion(
      available.regions.includes('us-east-1')
        ? 'us-east-1'
        : available.regions[0] ?? '',
    );
    setChosen(true);
  }, [available, chosen]);

  const progress = job?.progress ?? [];

  // Follow the tail of the feed as lines arrive.
  useEffect(() => {
    const el = logRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [progress.length]);

  const finished = job !== null && job.state === 'done';

  // On completion, go straight to the results. The short pause lets the
  // "Scan complete" state and the final progress line register before the
  // dashboard replaces them.
  const finishedId = finished && job.scan_id > 0 ? job.scan_id : 0;
  useEffect(() => {
    if (finishedId === 0) return;
    const timer = window.setTimeout(() => onFinished(finishedId), 1200);
    return () => window.clearTimeout(timer);
  }, [finishedId, onFinished]);

  const start = () =>
    void scan.start({
      profile,
      region,
      withProwler,
      withTrivy,
      terraformDirs: terraformDir.trim() ? [terraformDir.trim()] : [],
    });

  // 'tools' is engine provisioning, which happens only when an external engine
  // was requested. It maps onto the identity step rather than getting a step of
  // its own that would sit permanently idle for a native-only scan.
  const stageState = (key: JobStage): 'done' | 'active' | 'todo' => {
    if (!job) return 'todo';
    const current = job.stage === 'tools' ? 'identity' : job.stage;
    const at = STAGES.findIndex((s) => s.key === current);
    const mine = STAGES.findIndex((s) => s.key === key);
    if (job.state === 'done') return 'done';
    if (mine < at) return 'done';
    if (mine === at) return 'active';
    return 'todo';
  };

  return (
    <section>
      <h1>New scan</h1>
      <p className="lede">
        osprey reads your account through the AWS SDK using credentials already
        on this machine. The scan is read-only, runs here, and writes its results
        to <code>~/.osprey/osprey.db</code>. Nothing is uploaded anywhere.
      </p>

      {profiles.state.status === 'loading' ? (
        <Loading what="AWS profiles" />
      ) : profiles.state.status === 'error' ? (
        <ErrorBox
          what="the AWS profile list"
          message={profiles.state.message}
          detail={profiles.state.detail}
          onRetry={profiles.reload}
        />
      ) : (
        <>
          {available && available.profiles.length === 0 ? (
            <Empty headline="No AWS profiles found on this machine.">
              osprey read <code>~/.aws/credentials</code> and{' '}
              <code>~/.aws/config</code> and found no named profiles. Configure
              one with <code>aws configure --profile my-profile</code>, or leave
              the profile empty to use the SDK's default credential chain
              (environment variables, SSO cache or instance role).
            </Empty>
          ) : null}

          <div className="panel" style={{ marginTop: '0.75rem' }}>
            <div className="toolbar" style={{ marginBottom: 0 }}>
              <label className="field">
                AWS profile
                <select
                  value={profile}
                  disabled={running}
                  onChange={(e) => setProfile(e.currentTarget.value)}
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
                  value={region}
                  disabled={running}
                  onChange={(e) => setRegion(e.currentTarget.value)}
                >
                  {/* Empty means the one region the profile or $AWS_REGION
                      names, not every region: awsscan.LoadConfig only calls
                      WithRegion when this is set, and fails outright when
                      neither supplies one. Promising "all enabled regions"
                      here made a single-region scan read as account-wide
                      coverage — in a product whose own banner insists the
                      absence of a finding is not evidence of security. */}
                  <option value="">Profile or $AWS_REGION</option>
                  {available?.regions.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <div
              className="toolbar"
              style={{ marginBottom: 0, marginTop: '0.75rem' }}
            >
              <label className="check">
                <input
                  type="checkbox"
                  checked={withProwler}
                  disabled={running}
                  onChange={(e) => setWithProwler(e.currentTarget.checked)}
                />
                Prowler CSPM scan
              </label>

              <label className="check">
                <input
                  type="checkbox"
                  checked={withTrivy}
                  disabled={running}
                  onChange={(e) => setWithTrivy(e.currentTarget.checked)}
                />
                Trivy image scan (ECR only)
              </label>

              <label className="field grow">
                Terraform directory
                <input
                  type="text"
                  value={terraformDir}
                  disabled={running}
                  placeholder="/path/to/terraform — optional, scanned with trivy config"
                  onChange={(e) => setTerraformDir(e.currentTarget.value)}
                />
              </label>

              <button
                type="button"
                className="primary"
                disabled={running}
                onClick={start}
              >
                {running ? 'Scanning…' : 'Start scan'}
              </button>
            </div>
            <p className="sub" style={{ marginTop: '0.6rem' }}>
              Only profile names are read from your AWS configuration; no
              credential material is sent to the console. Prowler and Trivy are
              optional and each adds minutes to a scan: Trivy is downloaded from
              its upstream release on first use and checksum-verified, while
              Prowler must already be installed — run{' '}
              <code>osprey tools list</code> to see what this machine has.
            </p>
          </div>

          {/* A refused scan is not a failed load: nothing is wrong with the
              server, and Retry would be refused the same way. So the 402's own
              sentence stands on its own, next to the one link that fixes it. */}
          {startBlocked ? (
            <div
              className="card sev-critical"
              style={{ marginTop: '1rem' }}
              role="alert"
            >
              <h2>Scanning is paused</h2>
              <p>{startError}</p>
              <p className="sub">
                Nothing you have already collected is affected: every recorded
                scan is still readable here, and <code>osprey report</code> still
                works. Add a license token in{' '}
                <a href={href({ view: 'settings' })}>Settings</a> to scan again.
              </p>
            </div>
          ) : startError ? (
            <div style={{ marginTop: '1rem' }}>
              <ErrorBox what="the scan" message={startError} onRetry={start} />
            </div>
          ) : null}

          {job ? (
            <div
              className={`card ${job.state === 'error' ? 'sev-critical' : 'sev-info'}`}
              style={{ marginTop: '1.25rem' }}
            >
              <h2>
                {running
                  ? 'Scan running'
                  : finished
                    ? 'Scan complete'
                    : 'Scan failed'}
              </h2>
              <p className="sub">
                Job <code>{job.id}</code>
                {job.detail ? ` · ${job.detail}` : ''}
              </p>

              <ol className="stages" aria-label="Scan stages">
                {STAGES.map((s) => (
                  <li key={s.key} data-state={stageState(s.key)}>
                    {s.label}
                  </li>
                ))}
              </ol>

              {progress.length > 0 ? (
                <div
                  className="log"
                  ref={logRef}
                  role="log"
                  aria-live="polite"
                  aria-label="Scan progress"
                  tabIndex={0}
                >
                  {progress.map((line, i) => (
                    <span className="line" key={`${i}-${line}`}>
                      {line}
                    </span>
                  ))}
                </div>
              ) : running ? (
                <p className="loading" role="status">
                  <span className="sweep" aria-hidden="true">
                    <i />
                  </span>
                  <span>Waiting for the first progress line…</span>
                </p>
              ) : null}

              {pollError ? (
                <p className="empty" role="status" style={{ marginTop: '0.6rem' }}>
                  {pollError} Still retrying — the scan itself may have completed.
                </p>
              ) : null}

              {job.state === 'error' ? (
                <div style={{ marginTop: '0.75rem' }}>
                  <p>
                    {job.error ||
                      'The scan reported a failure without a message. Re-run with the CLI for full output.'}
                  </p>
                  <button type="button" onClick={start}>
                    Try again
                  </button>
                </div>
              ) : null}

              {finished ? (
                <div className="row" style={{ marginTop: '0.75rem' }}>
                  {job.scan_id > 0 ? (
                    <>
                      <button
                        type="button"
                        className="primary"
                        onClick={() => onFinished(job.scan_id)}
                      >
                        Open scan #{job.scan_id}
                      </button>
                      <span className="sub" role="status">
                        Opening the results…
                      </span>
                    </>
                  ) : (
                    <p className="empty">
                      The job finished without recording a scan id, so there is
                      nothing to open. Check the scan list on the dashboard, and
                      re-run from the CLI with <code>osprey scan aws</code> if it
                      is missing.
                    </p>
                  )}
                </div>
              ) : null}
            </div>
          ) : null}
        </>
      )}
    </section>
  );
}
