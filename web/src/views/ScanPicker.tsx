import { href } from '../route';
import type { ScanSummary } from '../api';
import { when } from '../ui';

/**
 * Which scan am I looking at, and is it complete. Shown above every
 * scan-scoped view so the answer is never more than a glance away — reading a
 * findings table without knowing its provenance is how stale posture gets
 * treated as current.
 */
export function ScanPicker({
  scans,
  activeId,
  onChange,
}: {
  scans: ScanSummary[];
  activeId: number;
  onChange: (id: number) => void;
}) {
  const active = scans.find((s) => s.id === activeId);

  return (
    <div className="panel" style={{ marginBottom: '1.25rem' }}>
      <div className="toolbar" style={{ marginBottom: 0 }}>
        <label className="field">
          Scan
          <select
            value={activeId}
            onChange={(e) => onChange(Number(e.currentTarget.value))}
          >
            {scans.map((s, i) => (
              <option key={s.id} value={s.id}>
                #{s.id} · {s.target || 'unknown target'} · {when(s.finished_at || s.started_at)}
                {s.partial ? ' · PARTIAL' : ''}
                {i === 0 ? ' · newest' : ''}
              </option>
            ))}
          </select>
        </label>

        {active ? (
          <dl className="meta" style={{ margin: 0 }}>
            <div>
              <dt>Target</dt>
              <dd>
                <code>{active.target || '—'}</code>
              </dd>
            </div>
            <div>
              <dt>Started</dt>
              <dd>{when(active.started_at)}</dd>
            </div>
            <div>
              <dt>Finished</dt>
              <dd>{when(active.finished_at)}</dd>
            </div>
            <div>
              <dt>Findings</dt>
              <dd>{active.total}</dd>
            </div>
            <div>
              <dt>Coverage</dt>
              <dd>{active.partial ? 'Partial' : 'Complete'}</dd>
            </div>
          </dl>
        ) : null}

        <span style={{ marginLeft: 'auto' }}>
          <a href={href({ view: 'newscan' })}>Run a new scan</a>
        </span>
      </div>
    </div>
  );
}
