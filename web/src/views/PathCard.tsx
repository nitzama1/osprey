import type { AttackPath } from '../api';
import { severityClass } from '../api';
import { arnTail, parseStep } from '../hops';
import { Arn, SeverityPill } from '../ui';

/**
 * One privilege-escalation route, rendered as numbered hops rather than the raw
 * backend strings. Each hop names the edge that makes it possible and the IAM
 * actions that authorise it, because "which permission do I remove" is the only
 * question an operator actually has here.
 */
export function PathCard({ path }: { path: AttackPath }) {
  const steps = path.steps ?? [];

  return (
    <article className={`card ${severityClass(path.severity)}`}>
      <h3>
        <SeverityPill severity={path.severity} />
        <span>{path.technique || path.technique_id || 'Privilege escalation'}</span>
      </h3>
      <p className="rule">
        <code>{path.technique_id}</code>
      </p>

      <p className="endpoints">
        <span>from</span>
        <strong>{arnTail(path.principal)}</strong>
        <span aria-hidden="true">→</span>
        <span>to</span>
        <strong>{arnTail(path.target)}</strong>
        <span>
          in {steps.length} hop{steps.length === 1 ? '' : 's'}
        </span>
      </p>

      {steps.length > 0 ? (
        <>
          <h4>Route</h4>
          <ol className="hops">
            {steps.map((raw, i) => {
              const hop = parseStep(raw);
              return (
                <li className="hop" key={`${i}-${raw}`}>
                  <span className="n" aria-hidden="true">
                    {i + 1}
                  </span>
                  {hop ? (
                    <div>
                      <div className="edge">
                        <strong>{arnTail(hop.from)}</strong>
                        <span className="verb">{hop.kind}</span>
                        <span className="arrow" aria-hidden="true">
                          →
                        </span>
                        <strong>{arnTail(hop.to)}</strong>
                      </div>
                      {hop.actions.length > 0 ? (
                        <div className="actions">
                          {hop.actions.map((a) => (
                            <code key={a}>{a}</code>
                          ))}
                        </div>
                      ) : null}
                      {hop.note ? <p className="hop-note">{hop.note}</p> : null}
                      <div className="ids">
                        <Arn value={hop.from} label="hop source" />
                        <Arn value={hop.to} label="hop destination" />
                      </div>
                    </div>
                  ) : (
                    // Unparsed lines are shown verbatim: guessing at a shape the
                    // backend did not emit would hide a real hop.
                    <div className="raw">{raw}</div>
                  )}
                </li>
              );
            })}
          </ol>
        </>
      ) : (
        <p className="empty">
          The engine reported this technique without an expanded route. The
          principal and target above are still the reachable pair.
        </p>
      )}
    </article>
  );
}
