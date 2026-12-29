import type { ReactNode } from 'react';
import {
  SEVERITIES,
  severityClass,
  severityLabel,
  type ScannerError,
  type Severity,
} from './api';

/**
 * Severity badge. The word is the payload; the colour behind it is redundant
 * reinforcement, so the whole console stays legible in greyscale and for
 * colour-blind readers.
 */
export function SeverityPill({ severity }: { severity: string }) {
  return (
    <span className={`pill ${severityClass(severity)}`}>
      {severityLabel(severity)}
    </span>
  );
}

/**
 * An ARN, shown so that it neither shreds the layout nor hides the part that
 * matters. The value is split at its last separator: the `arn:aws:…:` prefix is
 * boilerplate and collapses with an ellipsis when space runs short, while the
 * final segment — the actual resource name — always stays readable. The complete
 * value is on hover via `title` and permanently via the disclosure.
 */
export function Arn({
  value,
  label = 'resource',
}: {
  value: string;
  label?: string;
}) {
  if (!value) return <span className="empty">—</span>;

  const cut = Math.max(value.lastIndexOf('/'), value.lastIndexOf(':'));
  const head = cut > 0 && cut < value.length - 1 ? value.slice(0, cut + 1) : '';
  const tail = head ? value.slice(cut + 1) : value;

  return (
    <details className="arn-full">
      <summary title={value} aria-label={`${label}: ${value}`}>
        <span className="arn">
          {head ? <span className="head">{head}</span> : null}
          <span className="tail">{tail}</span>
        </span>
      </summary>
      <p className="full">{value}</p>
    </details>
  );
}

export function Loading({ what }: { what: string }) {
  return (
    <div className="panel">
      <p className="loading" role="status">
        <span className="sweep" aria-hidden="true">
          <i />
        </span>
        <span>Loading {what}…</span>
      </p>
    </div>
  );
}

/**
 * A failure the user can act on. Never a blank panel and never a spinner that
 * spins forever: it says what broke, where, and offers the retry.
 */
export function ErrorBox({
  what,
  message,
  detail,
  onRetry,
}: {
  what: string;
  message: string;
  detail?: string;
  onRetry?: () => void;
}) {
  return (
    <div className="errbox" role="alert">
      <h3>Could not load {what}</h3>
      <p>{message}</p>
      <p className="sub">
        The osprey console talks only to the local server started by{' '}
        <code>osprey serve</code>. If that process has stopped, restart it and
        retry.
      </p>
      {detail ? <p className="what">{detail}</p> : null}
      {onRetry ? (
        <p className="acts">
          <button type="button" onClick={onRetry}>
            Retry
          </button>
        </p>
      ) : null}
    </div>
  );
}

/** An empty state that still tells the operator something true and useful. */
export function Empty({
  headline,
  children,
}: {
  headline: string;
  children?: ReactNode;
}) {
  return (
    <div className="panel">
      <p className="empty">
        <strong>{headline}</strong>
      </p>
      {children ? <p className="empty">{children}</p> : null}
    </div>
  );
}

/**
 * Severity histogram. Counts are the primary encoding, the bar width is a
 * second one, and the label is spelled out. Severities with a zero count are
 * dropped rather than padding the headline with noughts — same rule the HTML
 * report follows.
 */
export function SeverityHistogram({
  counts,
  total,
}: {
  counts: Partial<Record<Severity, number>>;
  total: number;
}) {
  const rows = SEVERITIES.map((s) => ({ severity: s, count: counts[s] ?? 0 })).filter(
    (r) => r.count > 0,
  );

  if (rows.length === 0) {
    return (
      <Empty headline="No findings in this scan.">
        Either the account is genuinely clean for the rules that ran, or the scan
        did not reach the resources you expected — check the scan status above
        before treating this as a clean bill of health.
      </Empty>
    );
  }

  const max = Math.max(...rows.map((r) => r.count));
  return (
    <>
      <ul className="counts">
        {rows.map((r) => (
          <li key={r.severity} className={severityClass(r.severity)}>
            <span className="n">{r.count}</span>
            <span className="l">{severityLabel(r.severity)}</span>
            <span
              className="bar"
              style={{ width: `${Math.max(6, (r.count / max) * 100)}%` }}
              aria-hidden="true"
            />
          </li>
        ))}
      </ul>
      <p className="total">
        {total} finding{total === 1 ? '' : 's'} in total.
      </p>
    </>
  );
}

/**
 * The partial-scan banner. Showing incomplete results as if they were complete
 * is the worst thing this UI could do, so this is loud, lists every collector
 * error, and states the consequence in words.
 */
export function PartialBanner({ errors }: { errors: ScannerError[] }) {
  return (
    <section className="banner" role="alert" aria-labelledby="partial-h">
      <h2 id="partial-h">Partial scan — these results are incomplete</h2>
      <p>
        At least one collector failed. Everything below covers only the work that
        finished, so the absence of a finding is <strong>not</strong> evidence of
        a secure configuration.
      </p>
      {errors.length > 0 ? (
        <div className="tablewrap" style={{ marginTop: '0.7rem' }}>
          <table>
            <caption>
              {errors.length} collector error{errors.length === 1 ? '' : 's'}
            </caption>
            <thead>
              <tr>
                <th scope="col">Scanner</th>
                <th scope="col">Stage</th>
                <th scope="col">Error</th>
              </tr>
            </thead>
            <tbody>
              {errors.map((e, i) => (
                <tr key={`${e.scanner}-${e.stage}-${i}`}>
                  <td>
                    <code>{e.scanner || '—'}</code>
                  </td>
                  <td>
                    <code>{e.stage || '—'}</code>
                  </td>
                  <td>
                    <div>{e.error || 'no message reported'}</div>
                    {e.stderr ? <p className="full">{e.stderr}</p> : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="empty">
          The scan was marked partial but reported no collector errors. Treat the
          coverage as unverified.
        </p>
      )}
    </section>
  );
}

/** Local time, or the raw string when the backend sends something unparseable. */
export function when(value: string): string {
  if (!value) return '—';
  const t = new Date(value);
  if (Number.isNaN(t.getTime())) return value;
  return t.toLocaleString();
}
