import { useMemo, useState } from 'react';
import {
  SEVERITIES,
  severityLabel,
  severityRank,
  type Finding,
  type Report,
  type Severity,
} from '../api';
import { href } from '../route';
import { Arn, Empty, PartialBanner, SeverityPill, when } from '../ui';

type SortKey = 'severity' | 'rule_id' | 'resource_arn' | 'region' | 'source';

const COLUMNS: { key: SortKey; label: string }[] = [
  { key: 'severity', label: 'Severity' },
  { key: 'rule_id', label: 'Rule' },
  { key: 'resource_arn', label: 'Resource' },
  { key: 'region', label: 'Region' },
  { key: 'source', label: 'Source' },
];

/**
 * The raw finding list, last in the product's value order but the one screen
 * people will scroll for hours. So: sortable, filterable, and built so that a
 * 200-character ARN cannot widen the page or get shredded one glyph per line.
 */
export function Findings({ report, scanId }: { report: Report; scanId: number }) {
  const findings = report.findings ?? [];
  const [sortKey, setSortKey] = useState<SortKey>('severity');
  const [descending, setDescending] = useState(false);
  const [query, setQuery] = useState('');
  const [muted, setMuted] = useState<Partial<Record<Severity, true>>>({});

  const perSeverity = useMemo(() => {
    const tally: Partial<Record<Severity, number>> = {};
    for (const f of findings) tally[f.severity] = (tally[f.severity] ?? 0) + 1;
    return tally;
  }, [findings]);

  const activeSeverities = SEVERITIES.filter((s) => (perSeverity[s] ?? 0) > 0);

  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const filtered = findings.filter((f) => {
      if (muted[f.severity]) return false;
      if (!needle) return true;
      return (
        f.rule_id.toLowerCase().includes(needle) ||
        f.resource_arn.toLowerCase().includes(needle) ||
        f.resource_type.toLowerCase().includes(needle) ||
        f.title.toLowerCase().includes(needle)
      );
    });

    const compare = (a: Finding, b: Finding): number => {
      if (sortKey === 'severity') {
        const bySeverity = severityRank(a.severity) - severityRank(b.severity);
        if (bySeverity !== 0) return bySeverity;
        return a.rule_id.localeCompare(b.rule_id);
      }
      const primary = (a[sortKey] || '').localeCompare(b[sortKey] || '');
      if (primary !== 0) return primary;
      // Ties fall back to urgency: an alphabetical sort should still put the
      // critical row above the informational one.
      return severityRank(a.severity) - severityRank(b.severity);
    };

    const sorted = [...filtered].sort(compare);
    return descending ? sorted.reverse() : sorted;
  }, [findings, query, muted, sortKey, descending]);

  const filtering = query.trim() !== '' || Object.keys(muted).length > 0;

  return (
    <>
      {report.partial ? <PartialBanner errors={report.errors ?? []} /> : null}

      <section>
        <p>
          <a href={href({ view: 'dashboard', scanId })}>← Scan #{scanId}</a>
        </p>
        <h1>
          Findings <span className="count">{findings.length}</span>
        </h1>
        <p className="lede">
          Every check that fired in scan #{scanId} of{' '}
          {report.target || 'this account'} on {when(report.generated_at)}. This
          is the completeness view; the exploitable risk is on the{' '}
          <a href={href({ view: 'dashboard', scanId })}>dashboard</a>.
        </p>

        {findings.length === 0 ? (
          <Empty headline="This scan produced no findings.">
            {report.partial
              ? 'Parts of the scan did not run, so this is not a clean bill of health — see the warning above.'
              : 'Every check that ran passed. Re-run after any infrastructure change.'}
          </Empty>
        ) : (
          <>
            <div className="toolbar">
              <label className="field grow">
                Filter
                <input
                  type="search"
                  value={query}
                  placeholder="rule id, ARN, resource type or title"
                  onChange={(e) => setQuery(e.currentTarget.value)}
                />
              </label>

              <div className="field">
                Severity
                <div className="chips" role="group" aria-label="Filter by severity">
                  {activeSeverities.map((s) => {
                    const on = !muted[s];
                    return (
                      <button
                        key={s}
                        type="button"
                        className="chip"
                        aria-pressed={on}
                        onClick={() =>
                          setMuted((prev) => {
                            const next = { ...prev };
                            if (next[s]) delete next[s];
                            else next[s] = true;
                            return next;
                          })
                        }
                      >
                        {severityLabel(s)}
                        <span className="k">{perSeverity[s] ?? 0}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {filtering ? (
                <button
                  type="button"
                  onClick={() => {
                    setQuery('');
                    setMuted({});
                  }}
                >
                  Clear filters
                </button>
              ) : null}
            </div>

            <div className="tablewrap">
              <table className="findings">
                <caption aria-live="polite">
                  Showing {rows.length} of {findings.length} findings, sorted by{' '}
                  {COLUMNS.find((c) => c.key === sortKey)?.label.toLowerCase()}{' '}
                  {descending ? 'descending' : 'ascending'}. Select a resource to
                  expand its full ARN.
                </caption>
                <thead>
                  <tr>
                    {COLUMNS.map((col) => {
                      const active = sortKey === col.key;
                      return (
                        <th
                          key={col.key}
                          scope="col"
                          aria-sort={
                            active
                              ? descending
                                ? 'descending'
                                : 'ascending'
                              : 'none'
                          }
                        >
                          <button
                            type="button"
                            className="sort"
                            onClick={() => {
                              if (active) setDescending((d) => !d);
                              else {
                                setSortKey(col.key);
                                setDescending(false);
                              }
                            }}
                            title={`Sort by ${col.label.toLowerCase()}`}
                          >
                            {col.label}
                            <span className="caret" aria-hidden="true">
                              {active ? (descending ? '▼' : '▲') : '↕'}
                            </span>
                          </button>
                        </th>
                      );
                    })}
                    <th scope="col">Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((f) => (
                    <tr key={f.id}>
                      <td>
                        <SeverityPill severity={f.severity} />
                      </td>
                      <td>
                        <code>{f.rule_id}</code>
                      </td>
                      <td>
                        <Arn value={f.resource_arn} />
                        {f.resource_type ? (
                          <div className="ids">{f.resource_type}</div>
                        ) : null}
                      </td>
                      <td>{f.region || '—'}</td>
                      <td>{f.source || '—'}</td>
                      <td>
                        <div className="title">{f.title}</div>
                        {f.description ? (
                          <div className="desc">{f.description}</div>
                        ) : null}
                        {f.remediation_template_id ? (
                          <div className="fix">
                            Fix template: <code>{f.remediation_template_id}</code>
                          </div>
                        ) : null}
                        <div className="ids">
                          id {f.id} · first seen {when(f.first_seen)} · last seen{' '}
                          {when(f.last_seen)}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {rows.length === 0 ? (
              <div style={{ marginTop: '0.75rem' }}>
                <Empty headline="No findings match the current filters.">
                  {findings.length} finding{findings.length === 1 ? '' : 's'} exist
                  in this scan.{' '}
                  <button
                    type="button"
                    onClick={() => {
                      setQuery('');
                      setMuted({});
                    }}
                  >
                    Clear filters
                  </button>
                </Empty>
              </div>
            ) : null}
          </>
        )}
      </section>
    </>
  );
}
