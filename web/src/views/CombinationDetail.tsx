import { severityClass, severityRank, type Report } from '../api';
import { href } from '../route';
import { Arn, Empty, PartialBanner, SeverityPill } from '../ui';

/**
 * One toxic combination in full. Evidence is the reason this screen exists — it
 * is the engine's answer to "why did this fire", and it is the difference
 * between a verdict an operator can act on and one they have to re-derive by
 * hand. So evidence gets the top slot and the roomiest treatment; resources and
 * remediation follow it.
 */
export function CombinationDetail({
  report,
  scanId,
  index,
}: {
  report: Report;
  scanId: number;
  index: number;
}) {
  const combinations = report.combinations ?? [];

  // The dashboard sorts by severity but keeps each card's original index, so
  // the same order is reproduced here for the previous/next links.
  const order = combinations
    .map((_, i) => i)
    .sort(
      (a, b) =>
        severityRank(combinations[a]!.severity) -
        severityRank(combinations[b]!.severity),
    );

  const combo = combinations[index];
  if (!combo) {
    return (
      <section>
        <p>
          <a href={href({ view: 'dashboard', scanId })}>← Scan #{scanId}</a>
        </p>
        <h1>Combination not found</h1>
        <p className="lede">
          Scan #{scanId} has {combinations.length} toxic combination
          {combinations.length === 1 ? '' : 's'}, so there is nothing at position{' '}
          {index + 1}.
        </p>
        <Empty headline="The link may point at a different scan.">
          Combination links are scoped to one scan; re-open the{' '}
          <a href={href({ view: 'dashboard', scanId })}>scan dashboard</a> and
          pick from the list.
        </Empty>
      </section>
    );
  }

  const evidence = combo.evidence ?? [];
  const resources = combo.resources ?? [];
  const position = order.indexOf(index);
  const prev = position > 0 ? order[position - 1] : undefined;
  const next = position >= 0 && position < order.length - 1 ? order[position + 1] : undefined;

  return (
    <>
      {report.partial ? <PartialBanner errors={report.errors ?? []} /> : null}

      <section>
        <p>
          <a href={href({ view: 'dashboard', scanId })}>← Scan #{scanId}</a>
        </p>

        <div className="row" style={{ marginBottom: '0.35rem' }}>
          <SeverityPill severity={combo.severity} />
          <span className="sub">
            <code>{combo.rule_id}</code>
          </span>
        </div>
        <h1>{combo.title || combo.rule_id}</h1>
        {combo.description ? <p className="lede">{combo.description}</p> : null}

        <div className={`card ${severityClass(combo.severity)}`}>
          <h2>Evidence</h2>
          <p className="sub">
            Each line is a fact the engine read off your account. Together they
            are the whole argument for this verdict — if one of them is wrong,
            the combination does not hold.
          </p>
          {evidence.length > 0 ? (
            <ol className="evidence evidence--roomy" style={{ marginTop: '0.7rem' }}>
              {evidence.map((e, i) => (
                <li key={`${i}-${e}`}>
                  <span className="n" aria-hidden="true">
                    {i + 1}
                  </span>
                  <span>{e}</span>
                </li>
              ))}
            </ol>
          ) : (
            <p className="empty">
              This rule matched without recording evidence lines. Treat the
              resource list below as the only substantiation and verify by hand
              before acting.
            </p>
          )}
        </div>
      </section>

      <section aria-labelledby="res-h">
        <h2 id="res-h">
          Affected resources <span className="count">{resources.length}</span>
        </h2>
        {resources.length > 0 ? (
          <div className="panel">
            <ul style={{ margin: 0, paddingLeft: '1.2rem' }}>
              {resources.map((r) => (
                <li key={r} style={{ margin: '0.25rem 0' }}>
                  <Arn value={r} />
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <Empty headline="No resources were attributed to this combination.">
            The rule fired on account-level configuration rather than on a
            specific ARN.
          </Empty>
        )}
      </section>

      <section aria-labelledby="fix-h">
        <h2 id="fix-h">Remediation</h2>
        {combo.remediation ? (
          <div className="panel">
            <p style={{ margin: 0 }}>{combo.remediation}</p>
          </div>
        ) : (
          <Empty headline="This rule ships no remediation text.">
            Break the chain at whichever link is least load-bearing: the evidence
            above lists every condition, and removing any one of them retires the
            combination.
          </Empty>
        )}
      </section>

      <nav className="row" aria-label="Other combinations" style={{ marginTop: '1.5rem' }}>
        {prev !== undefined ? (
          <a href={href({ view: 'combination', scanId, index: prev })}>
            ← {combinations[prev]!.title || combinations[prev]!.rule_id}
          </a>
        ) : null}
        <span style={{ marginLeft: 'auto' }}>
          {next !== undefined ? (
            <a href={href({ view: 'combination', scanId, index: next })}>
              {combinations[next]!.title || combinations[next]!.rule_id} →
            </a>
          ) : null}
        </span>
      </nav>
    </>
  );
}
