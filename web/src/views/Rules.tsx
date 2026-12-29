import { useMemo, useState } from 'react';
import { api, SEVERITIES, severityClass, severityLabel, severityRank } from '../api';
import { useAsync } from '../hooks';
import { Empty, ErrorBox, Loading, SeverityPill } from '../ui';

/**
 * The rule catalogue. A correlation engine is only trustworthy if you can read
 * what it looks for, so this lists every built-in toxic-combination rule
 * whether or not it matched anything — "no combinations found" means far more
 * when you can see the 15 questions that were asked.
 */
export function Rules() {
  const { state, reload } = useAsync('rules', api.rules);
  const [query, setQuery] = useState('');

  const rules = state.status === 'ok' ? state.data.rules : [];

  const shown = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const filtered = needle
      ? rules.filter(
          (r) =>
            r.id.toLowerCase().includes(needle) ||
            r.title.toLowerCase().includes(needle) ||
            r.description.toLowerCase().includes(needle),
        )
      : rules;
    return [...filtered].sort((a, b) => {
      const bySeverity = severityRank(a.severity) - severityRank(b.severity);
      return bySeverity !== 0 ? bySeverity : a.id.localeCompare(b.id);
    });
  }, [rules, query]);

  const perSeverity = SEVERITIES.map((s) => ({
    severity: s,
    count: rules.filter((r) => r.severity === s).length,
  })).filter((r) => r.count > 0);

  return (
    <section>
      <h1>
        Toxic-combination rules{' '}
        {state.status === 'ok' ? <span className="count">{rules.length}</span> : null}
      </h1>
      <p className="lede">
        Deterministic rules compiled into this binary. Each one joins signals
        that are tolerable alone — an exposure, an identity edge, a
        misconfiguration — into a combination that is not. They run on every
        scan, with no model and no network call involved.
      </p>

      {state.status === 'loading' ? <Loading what="the rule catalogue" /> : null}

      {state.status === 'error' ? (
        <ErrorBox
          what="the rule catalogue"
          message={state.message}
          detail={state.detail}
          onRetry={reload}
        />
      ) : null}

      {state.status === 'ok' ? (
        rules.length === 0 ? (
          <Empty headline="This build ships no toxic-combination rules.">
            That is unexpected: the rule set is compiled into the binary. Re-check
            the build, because scans will report no combinations regardless of
            what the account looks like.
          </Empty>
        ) : (
          <>
            <div className="toolbar">
              <label className="field grow">
                Filter
                <input
                  type="search"
                  value={query}
                  placeholder="rule id, title or description"
                  onChange={(e) => setQuery(e.currentTarget.value)}
                />
              </label>
              <p className="sub" style={{ marginLeft: 'auto' }}>
                {perSeverity
                  .map((r) => `${r.count} ${severityLabel(r.severity)}`)
                  .join(' · ')}
              </p>
            </div>

            {shown.length > 0 ? (
              shown.map((r) => (
                <article className={`card ${severityClass(r.severity)}`} key={r.id}>
                  <h3>
                    <SeverityPill severity={r.severity} />
                    <span>{r.title || r.id}</span>
                  </h3>
                  <p className="rule">
                    <code>{r.id}</code>
                  </p>
                  {r.description ? <p>{r.description}</p> : null}
                  {r.remediation ? (
                    <>
                      <h4>Remediation</h4>
                      <p>{r.remediation}</p>
                    </>
                  ) : null}
                </article>
              ))
            ) : (
              <Empty headline="No rules match that filter.">
                <button type="button" onClick={() => setQuery('')}>
                  Show all {rules.length} rules
                </button>
              </Empty>
            )}
          </>
        )
      ) : null}
    </section>
  );
}
