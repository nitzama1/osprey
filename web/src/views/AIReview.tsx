import { useCallback, useEffect, useRef, useState } from 'react';
import { api, ApiError, type AIReview as Review, type AIRisk } from '../api';
import { Empty, ErrorBox, Loading } from '../ui';

/** How often the panel re-checks for a review that is still being written. */
const POLL_MS = 2000;

/**
 * The AI review of one scan.
 *
 * It sits beside the deterministic results rather than above them, and says so:
 * the rule engine is the authority on what is true, and this is a reading of it.
 * Severity shown here is always the deterministic severity — a model is not
 * allowed to promote its own finding — and confidence is the model's own claim,
 * capped by the tier it runs on.
 */
export function AIReview({ scanId }: { scanId: number }) {
  const [reviews, setReviews] = useState<Review[] | null>(null);
  const [error, setError] = useState('');
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState('');
  // Set while a requested review is in flight, so the panel keeps polling until
  // a newer review lands rather than looking finished the moment it is asked.
  const [awaiting, setAwaiting] = useState(0);

  const live = useRef(true);
  useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
    };
  }, []);

  const load = useCallback(async () => {
    try {
      const res = await api.reviews(scanId);
      if (!live.current) return;
      setReviews(res.reviews);
      setError('');
    } catch (err) {
      if (!live.current) return;
      setError(err instanceof ApiError ? err.message : 'Could not read the AI reviews.');
    }
  }, [scanId]);

  useEffect(() => {
    setReviews(null);
    setAwaiting(0);
    void load();
  }, [load]);

  // Poll only while waiting for a review that was asked for. A review takes as
  // long as the provider takes, and a panel that polled forever would keep a
  // request in flight for every open tab.
  //
  // `awaiting` is the number of reviews this scan should have once the one in
  // flight lands, so zero means "not waiting" and cannot be confused with "no
  // reviews yet". Holding the count from before the request meant the first
  // review of any scan never polled at all: it stored 0, the guard below read
  // that as idle, and the panel sat on "This scan has not been reviewed" until
  // the user reloaded the page — for the whole minutes the model took, and
  // through a recorded failure too.
  useEffect(() => {
    if (awaiting === 0) return;
    if (reviews && reviews.length >= awaiting) {
      setAwaiting(0);
      return;
    }
    const timer = window.setTimeout(() => void load(), POLL_MS);
    return () => window.clearTimeout(timer);
  }, [awaiting, reviews, load]);

  const start = async () => {
    setStarting(true);
    setStartError('');
    setAwaiting((reviews?.length ?? 0) + 1);
    try {
      await api.startReview(scanId);
      void load();
    } catch (err) {
      if (!live.current) return;
      setAwaiting(0);
      setStartError(
        err instanceof ApiError ? err.message : 'The review could not be started.',
      );
    } finally {
      if (live.current) setStarting(false);
    }
  };

  if (reviews === null && !error) return <Loading what="AI review" />;

  const latest = reviews?.[0];
  const running = awaiting > 0;

  return (
    <section className="panel ai-review">
      <div className="ai-review-head">
        <h2>AI review</h2>
        <button type="button" disabled={starting || running} onClick={() => void start()}>
          {running ? 'Reviewing…' : latest ? 'Review again' : 'Review this scan'}
        </button>
      </div>

      {error ? <ErrorBox what="the AI reviews" message={error} onRetry={() => void load()} /> : null}
      {startError ? <p className="ai-note error">{startError}</p> : null}

      {!latest && !running ? (
        <Empty headline="This scan has not been reviewed.">
          A configured AI account reads a pseudonymized digest of this scan — no
          ARNs, no account ids, no addresses — and returns a ranked reading of
          it. Add an account in <a href="#/settings">Settings</a> first.
        </Empty>
      ) : null}

      {running && !latest ? <Loading what="the model's answer" /> : null}
      {latest ? <Verdict review={latest} stale={running} /> : null}
    </section>
  );
}

function Verdict({ review, stale }: { review: Review; stale: boolean }) {
  const risks = review.verdict?.risks ?? [];
  const notes = review.verdict?.notes ?? [];
  const hypotheses = review.verdict?.hypotheses ?? [];

  return (
    <>
      <p className="sub">
        {review.account_name} · {review.model} ·{' '}
        {new Date(review.created_at).toLocaleString()} · {review.unit_count} unit(s) ·{' '}
        {review.input_tokens + review.output_tokens} tokens
        {stale ? ' · a newer review is running' : ''}
      </p>

      {review.error ? (
        <p className="ai-note error">The review did not complete: {review.error}</p>
      ) : null}
      {review.verdict?.summary ? <p className="lede">{review.verdict.summary}</p> : null}
      {review.verdict?.truncated ? (
        <p className="ai-note">
          The scan had more attack-surface units than the review budget allows, so
          this covers the highest-severity ones only.
        </p>
      ) : null}

      {risks.length > 0 ? (
        <ul className="ai-risks">
          {risks.map((risk, i) => (
            <RiskRow key={`${risk.unit}-${i}`} risk={risk} />
          ))}
        </ul>
      ) : null}

      {hypotheses.length > 0 ? (
        <div className="ai-hypotheses">
          <h3>Unproven hypotheses</h3>
          <p className="sub">
            Combinations the deterministic rules do not cover. Nothing here has
            been verified against your account — treat each as a question to
            check, not a finding.
          </p>
          <ul>
            {hypotheses.map((h, i) => (
              <li key={i}>
                <strong>{h.title}</strong> <span className="pill">{h.confidence}</span>
                <p>{h.why}</p>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {notes.length > 0 ? (
        <ul className="ai-notes">
          {notes.map((note, i) => (
            <li key={i}>{note}</li>
          ))}
        </ul>
      ) : null}
    </>
  );
}

function RiskRow({ risk }: { risk: AIRisk }) {
  return (
    <li>
      <div className="ai-risk-head">
        <span className={`pill sev-${risk.severity}`}>{risk.severity}</span>
        <strong>{risk.title}</strong>
        <span className="sub">
          {risk.confidence} confidence · {risk.unit}
        </span>
      </div>
      {risk.why ? <p>{risk.why}</p> : null}
      {risk.next_step ? (
        <p className="ai-next">
          <strong>Next:</strong> {risk.next_step}
        </p>
      ) : null}
    </li>
  );
}
