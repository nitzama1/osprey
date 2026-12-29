import { useMemo, useState } from 'react';
import { SEVERITIES, severityRank, type Report } from '../api';
import { href } from '../route';
import { Empty, PartialBanner, when } from '../ui';
import { PathCard } from './PathCard';

/**
 * Every privilege-escalation path in the scan. Grouping by technique is the
 * useful cut: one misconfigured trust policy usually produces a dozen paths,
 * and fixing the technique retires all of them at once.
 */
export function AttackPaths({
  report,
  scanId,
}: {
  report: Report;
  scanId: number;
}) {
  const paths = report.attack_paths ?? [];
  const [technique, setTechnique] = useState('');

  const techniques = useMemo(() => {
    const byId = new Map<string, { label: string; count: number }>();
    for (const p of paths) {
      const id = p.technique_id || 'unknown';
      const row = byId.get(id);
      if (row) row.count += 1;
      else byId.set(id, { label: p.technique || id, count: 1 });
    }
    return [...byId.entries()].sort((a, b) => b[1].count - a[1].count);
  }, [paths]);

  const shown = useMemo(() => {
    const filtered = technique
      ? paths.filter((p) => (p.technique_id || 'unknown') === technique)
      : paths;
    return [...filtered].sort((a, b) => {
      const bySeverity = severityRank(a.severity) - severityRank(b.severity);
      if (bySeverity !== 0) return bySeverity;
      return (a.technique_id || '').localeCompare(b.technique_id || '');
    });
  }, [paths, technique]);

  const bySeverity = SEVERITIES.map((s) => ({
    severity: s,
    count: paths.filter((p) => p.severity === s).length,
  })).filter((r) => r.count > 0);

  return (
    <>
      {report.partial ? <PartialBanner errors={report.errors ?? []} /> : null}

      <section>
        <p>
          <a href={href({ view: 'dashboard', scanId })}>← Scan #{scanId}</a>
        </p>
        <h1>
          Privilege-escalation paths <span className="count">{paths.length}</span>
        </h1>
        <p className="lede">
          Each path is a route a principal can walk to privileges it was never
          granted directly, collected from scan #{scanId} of{' '}
          {report.target || 'this account'} on {when(report.generated_at)}. Cut
          any single hop and the path is gone.
        </p>

        {paths.length === 0 ? (
          <Empty headline="No privilege-escalation paths found in this scan.">
            No principal in the collected identity graph can reach privileges
            beyond the ones attached to it.{' '}
            {report.partial
              ? 'Parts of this scan did not run, so read that together with the warning above.'
              : 'Re-run after any change to role trust policies or iam:PassRole grants.'}
          </Empty>
        ) : (
          <>
            <div className="toolbar">
              <label className="field">
                Technique
                <select
                  value={technique}
                  onChange={(e) => setTechnique(e.currentTarget.value)}
                >
                  <option value="">All techniques ({paths.length})</option>
                  {techniques.map(([id, row]) => (
                    <option key={id} value={id}>
                      {row.label} ({row.count})
                    </option>
                  ))}
                </select>
              </label>
              <p className="sub" style={{ marginLeft: 'auto' }}>
                {bySeverity
                  .map((r) => `${r.count} ${r.severity}`)
                  .join(' · ')}
              </p>
            </div>

            {shown.length > 0 ? (
              shown.map((p, i) => (
                <PathCard key={`${p.technique_id}-${p.principal}-${p.target}-${i}`} path={p} />
              ))
            ) : (
              <Empty headline="No paths match that technique filter.">
                <button type="button" onClick={() => setTechnique('')}>
                  Show all {paths.length} paths
                </button>
              </Empty>
            )}
          </>
        )}
      </section>
    </>
  );
}
