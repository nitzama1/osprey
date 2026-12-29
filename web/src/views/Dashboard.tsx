import {
  SEVERITIES,
  severityClass,
  severityRank,
  type Report,
  type ScanSummary,
  type Severity,
} from '../api';
import { href } from '../route';
import { AIReview } from './AIReview';
import {
  Arn,
  Empty,
  PartialBanner,
  SeverityHistogram,
  SeverityPill,
  when,
} from '../ui';
import { PathCard } from './PathCard';

const PREVIEW_PATHS = 5;
const PREVIEW_FINDINGS = 8;

/**
 * The dashboard is ordered by how much the information is worth, not by how
 * easy it is to produce: toxic combinations, then privilege-escalation paths,
 * then the raw finding list. Every other tool already hands you the finding
 * list; the correlation is the reason this one exists, so it goes on top.
 */
export function Dashboard({
  report,
  scan,
}: {
  report: Report;
  scan: ScanSummary;
}) {
  const combinations = report.combinations ?? [];
  const paths = report.attack_paths ?? [];
  const findings = report.findings ?? [];
  const errors = report.errors ?? [];

  const counts: Partial<Record<Severity, number>> = {};
  for (const row of report.summary?.counts ?? []) counts[row.severity] = row.count;
  // Fall back to the scan-list histogram if the report omits the summary.
  if ((report.summary?.counts ?? []).length === 0) {
    for (const s of SEVERITIES) {
      const n = scan.counts?.[s] ?? 0;
      if (n > 0) counts[s] = n;
    }
  }
  const total = report.summary?.total ?? scan.total ?? findings.length;

  // Combinations keep their engine order within a severity, so the index stays
  // a stable handle for the detail route.
  const rankedCombos = combinations
    .map((c, index) => ({ c, index }))
    .sort((a, b) => severityRank(a.c.severity) - severityRank(b.c.severity));

  const rankedPaths = [...paths].sort(
    (a, b) => severityRank(a.severity) - severityRank(b.severity),
  );

  const topFindings = [...findings]
    .sort((a, b) => severityRank(a.severity) - severityRank(b.severity))
    .slice(0, PREVIEW_FINDINGS);

  const clean =
    combinations.length === 0 && paths.length === 0 && findings.length === 0;

  return (
    <>
      {report.partial ? <PartialBanner errors={errors} /> : null}

      <section>
        <h1>
          Scan #{scan.id} — {report.target || scan.target || 'unknown target'}
        </h1>
        <p className="lede">
          Correlated locally by {report.tool || 'osprey'}
          {report.version ? ` ${report.version}` : ''} on{' '}
          {when(report.generated_at)}. {combinations.length} toxic combination
          {combinations.length === 1 ? '' : 's'}, {paths.length} privilege-escalation
          path{paths.length === 1 ? '' : 's'}, {total} finding
          {total === 1 ? '' : 's'}.
        </p>

        {clean && !report.partial ? (
          <section className="banner good" aria-label="Clean scan">
            <h2>No findings</h2>
            <p>
              This scan produced no findings, no toxic combinations and no
              privilege-escalation paths. Posture is a moving target — re-run
              after any infrastructure change.
            </p>
          </section>
        ) : null}

        <h2>Findings by severity</h2>
        <SeverityHistogram counts={counts} total={total} />
      </section>

      <section aria-labelledby="combos-h">
        <div className="spread">
          <h2 id="combos-h">
            Toxic combinations <span className="count">{combinations.length}</span>
          </h2>
        </div>
        <p className="lede">
          Signals that are tolerable alone and exploitable together. Fix these
          first.
        </p>
        {rankedCombos.length > 0 ? (
          rankedCombos.map(({ c, index }) => {
            const evidence = c.evidence ?? [];
            const resources = c.resources ?? [];
            return (
              <a
                key={`${c.rule_id}-${index}`}
                className={`card ${severityClass(c.severity)}`}
                href={href({ view: 'combination', scanId: scan.id, index })}
              >
                <h3>
                  <SeverityPill severity={c.severity} />
                  <span>{c.title || c.rule_id}</span>
                </h3>
                <p className="rule">
                  <code>{c.rule_id}</code> · {resources.length} resource
                  {resources.length === 1 ? '' : 's'} · {evidence.length} evidence
                  line{evidence.length === 1 ? '' : 's'}
                </p>
                {c.description ? <p>{c.description}</p> : null}
                {evidence.length > 0 ? (
                  <>
                    <h4>Why this fired</h4>
                    <ul className="evidence">
                      {evidence.slice(0, 3).map((e, i) => (
                        <li key={`${i}-${e}`}>
                          <span className="n" aria-hidden="true">
                            {i + 1}
                          </span>
                          <span>{e}</span>
                        </li>
                      ))}
                    </ul>
                  </>
                ) : null}
                <p className="more">
                  {evidence.length > 3
                    ? `Open for all ${evidence.length} evidence lines, resources and remediation →`
                    : 'Open for resources and remediation →'}
                </p>
              </a>
            );
          })
        ) : (
          <Empty headline="No toxic combinations matched this scan.">
            The built-in rules found no exploitable chain across identity,
            exposure and configuration. See{' '}
            <a href={href({ view: 'rules' })}>Rules</a> for what was evaluated
            {report.partial ? ', and read the partial-scan warning above' : ''}.
          </Empty>
        )}
      </section>

      <section aria-labelledby="paths-h">
        <div className="spread">
          <h2 id="paths-h">
            Privilege-escalation paths <span className="count">{paths.length}</span>
          </h2>
          {paths.length > PREVIEW_PATHS ? (
            <a href={href({ view: 'paths', scanId: scan.id })}>
              All {paths.length} paths →
            </a>
          ) : null}
        </div>
        <p className="lede">
          Identity routes from a principal to privileges it was never granted
          directly.
        </p>
        {rankedPaths.length > 0 ? (
          <>
            {rankedPaths.slice(0, PREVIEW_PATHS).map((p, i) => (
              <PathCard key={`${p.technique_id}-${i}`} path={p} />
            ))}
            {paths.length > PREVIEW_PATHS ? (
              <p>
                <a href={href({ view: 'paths', scanId: scan.id })}>
                  Show the remaining {paths.length - PREVIEW_PATHS} path
                  {paths.length - PREVIEW_PATHS === 1 ? '' : 's'} →
                </a>
              </p>
            ) : null}
          </>
        ) : (
          <Empty headline="No privilege-escalation paths found.">
            No principal in the collected graph can reach privileges beyond the
            ones attached to it. That is the desired state, and it changes the
            moment a new role trust or <code>iam:PassRole</code> grant appears.
          </Empty>
        )}
      </section>

      <section aria-labelledby="findings-h">
        <div className="spread">
          <h2 id="findings-h">
            Findings <span className="count">{findings.length}</span>
          </h2>
          {findings.length > 0 ? (
            <a href={href({ view: 'findings', scanId: scan.id })}>
              Full sortable table →
            </a>
          ) : null}
        </div>
        <p className="lede">
          The raw checks, most severe first. Useful for completeness; the two
          sections above are where the exploitable risk is.
        </p>
        {topFindings.length > 0 ? (
          <>
            <div className="tablewrap">
              <table className="findings">
                <caption>
                  Showing the {topFindings.length} most severe of{' '}
                  {findings.length}.
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Severity</th>
                    <th scope="col">Rule</th>
                    <th scope="col">Resource</th>
                    <th scope="col">Region</th>
                    <th scope="col">Source</th>
                    <th scope="col">Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {topFindings.map((f) => (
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
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p style={{ marginTop: '0.7rem' }}>
              <a href={href({ view: 'findings', scanId: scan.id })}>
                Open all {findings.length} findings with sorting and filters →
              </a>
            </p>
          </>
        ) : (
          <Empty headline="This scan produced no findings.">
            {report.partial
              ? 'Parts of the scan did not run, so this is not a clean bill of health — see the warning above.'
              : 'Every check that ran passed.'}
          </Empty>
        )}
      </section>

      {/* Last, deliberately: the deterministic results are the authority, and a
          model's reading of them belongs after the thing it is reading. */}
      <AIReview scanId={scan.id} />
    </>
  );
}
