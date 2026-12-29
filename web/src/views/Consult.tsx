import { useCallback, useEffect, useRef, useState } from 'react';
import {
  api,
  ApiError,
  type ChatAction,
  type ChatScanRequest,
  type ChatStep,
  type ScanOptions,
} from '../api';
import { useAIConfig } from '../aiconfig';
import { useRoute } from '../hooks';
import { href, parseHash } from '../route';
import type { ScanJob } from '../scanjob';

/**
 * The side assistant.
 *
 * It reads the scans already stored on this machine and it does so without
 * asking, because reading is all a read is. It is not allowed to change
 * anything: a reply that wants a scan, a review or a tool install arrives as a
 * proposal, this panel renders it as a confirmation, and the mutation goes
 * through the same endpoints the buttons elsewhere in the console use — only
 * after a real click. That boundary is the reason the panel has this shape.
 * Finding titles and resource names are written by whoever named the bucket or
 * authored the CVE text, so a model reading them must never be able to drive
 * the machine.
 */

const STORAGE_KEY = 'osprey.consult';

/**
 * How much of the transcript travels back. The server refuses a history longer
 * than forty turns, and an old turn is worth less than a short round trip, so
 * the tail is what gets sent while the whole conversation stays on screen.
 */
const SENT_TURNS = 30;

/** The server rejects a message larger than 8 KB; this stays well inside it. */
const MAX_CHARS = 4000;

type Decision = 'ran' | 'dismissed';

/**
 * One line of the transcript. `role` and `content` are what go back to the
 * model; the rest is local — the audit trail for an answer, the proposal that
 * came with it, and what the user decided about it.
 */
interface Entry {
  id: number;
  role: 'user' | 'assistant';
  content: string;
  steps?: ChatStep[];
  action?: ChatAction;
  /** Set once the user has run or refused a proposal. A decided row is inert. */
  decided?: Decision;
  /** Why running it did not work. The row stays offerable so it can be retried. */
  failure?: string;
  /** True for lines the console wrote itself, such as "the scan is running". */
  note?: boolean;
}

function extend(prev: Entry[], entry: Omit<Entry, 'id'>): Entry[] {
  // Ids come from the transcript itself, so a restored conversation cannot
  // collide with the turns added after it.
  const id = (prev[prev.length - 1]?.id ?? 0) + 1;
  return [...prev, { ...entry, id }];
}

function remember(entries: Entry[]) {
  try {
    if (entries.length > 0) {
      sessionStorage.setItem(STORAGE_KEY, JSON.stringify(entries));
    } else {
      sessionStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // Private-mode storage refusals are not worth interrupting a conversation
    // over: component state still holds it for as long as the page lives.
  }
}

function recall(): Entry[] {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as Entry[]) : [];
  } catch {
    // Storage refused, or the shape was written by an older build. Either way
    // an empty transcript is the honest fallback.
    return [];
  }
}

/**
 * The proposal's scan request, mapped into what `api.startScan` sends. Field by
 * field on purpose: the user confirmed a sentence describing these options, and
 * a flag dropped in translation would make that sentence a lie.
 */
function optionsOf(req: ChatScanRequest | undefined): ScanOptions {
  return {
    profile: req?.profile ?? '',
    region: req?.region ?? '',
    withProwler: req?.with_prowler ?? false,
    withTrivy: req?.with_trivy ?? false,
    terraformDirs: req?.terraform_dirs ?? [],
  };
}

export function Consult({ scanId, scan }: { scanId: number | null; scan: ScanJob }) {
  const ai = useAIConfig();
  const route = useRoute();

  const [open, setOpen] = useState(false);
  const [entries, setEntries] = useState<Entry[]>(recall);
  const [draft, setDraft] = useState('');
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  /**
   * Why sending is over rather than merely failed: the account is gone, or the
   * entitlement is. Both are unrecoverable from inside this panel, so it stops
   * asking instead of offering a retry that will fail identically — and each
   * needs its own sentence about where the fix is.
   */
  const [stopped, setStopped] = useState<{
    message: string;
    reason: 'account' | 'entitlement';
  } | null>(null);
  /** The model that answered last, so the panel can name its own source. */
  const [model, setModel] = useState('');
  /** The entry whose proposal is being carried out, or 0 when none is. */
  const [acting, setActing] = useState(0);
  /** The entry that asked for the scan the header is about to pick up. */
  const [starting, setStarting] = useState(0);

  const live = useRef(true);
  useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
    };
  }, []);

  const bubble = useRef<HTMLButtonElement>(null);
  const input = useRef<HTMLTextAreaElement>(null);
  const log = useRef<HTMLDivElement>(null);

  useEffect(() => remember(entries), [entries]);

  // Accounts are added in Settings, so the panel re-checks when the user leaves
  // it. Without this, configuring the first account looks like it did nothing:
  // the bubble would stay hidden until a reload.
  const onSettings = route.view === 'settings';
  const wasOnSettings = useRef(onSettings);
  const reloadAI = ai.reload;
  useEffect(() => {
    if (wasOnSettings.current && !onSettings) reloadAI();
    wasOnSettings.current = onSettings;
  }, [onSettings]);

  // A reply is appended at the bottom, which is off-screen in any conversation
  // worth having.
  useEffect(() => {
    const el = log.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [entries, pending, open]);

  useEffect(() => {
    if (open) input.current?.focus();
  }, [open]);

  const close = useCallback(() => {
    setOpen(false);
    bubble.current?.focus();
  }, []);

  const record = useCallback((content: string) => {
    // Notes are sent back with the rest of the transcript: the model asked for
    // the scan, so it should know the scan is running when the next question
    // refers to it.
    setEntries((prev) => extend(prev, { role: 'assistant', content, note: true }));
  }, []);

  const settle = useCallback((id: number, decided: Decision) => {
    setEntries((prev) =>
      prev.map((e) => (e.id === id ? { ...e, decided, failure: '' } : e)),
    );
  }, []);

  const fail = useCallback((id: number, failure: string) => {
    setEntries((prev) => prev.map((e) => (e.id === id ? { ...e, failure } : e)));
  }, []);

  // A scan started here has to land where every other scan lands: the header
  // chip is the console's one owner of "a scan is in flight". `useScanJob.start`
  // reports through that handle instead of throwing, so the outcome is read back
  // from it. Waiting for the job rather than for `running` keeps the transcript
  // from claiming a scan started before the server accepted it.
  const job = scan.job;
  const startError = scan.startError;
  useEffect(() => {
    if (starting === 0) return;
    if (startError) {
      setStarting(0);
      setActing(0);
      fail(starting, startError);
      return;
    }
    if (job) {
      setStarting(0);
      setActing(0);
      settle(starting, 'ran');
      record(
        'The scan is running. The header follows it and offers the results when it finishes.',
      );
    }
  }, [starting, job, startError, fail, settle, record]);

  const ask = useCallback(
    async (history: Entry[]) => {
      setPending(true);
      setError('');
      try {
        const reply = await api.chat({
          messages: history
            .slice(-SENT_TURNS)
            .map((e) => ({ role: e.role, content: e.content })),
          // Absent rather than zero when the user is not reading a scan: 0 would
          // read as a scan id.
          ...(scanId ? { scan_id: scanId } : {}),
        });
        if (!live.current) return;
        setModel(reply.model);
        setEntries((prev) =>
          extend(prev, {
            role: 'assistant',
            content: reply.reply,
            steps: reply.steps ?? [],
            action: reply.action ?? undefined,
          }),
        );
      } catch (err) {
        if (!live.current) return;
        if (err instanceof ApiError && err.status === 409) {
          // The account was removed or disabled while this panel was open.
          setStopped({ message: err.message, reason: 'account' });
          return;
        }
        if (err instanceof ApiError && err.status === 402) {
          // No licence and no trial time left: the model is gated, the scans
          // already recorded are not.
          setStopped({ message: err.message, reason: 'entitlement' });
          return;
        }
        setError(
          err instanceof ApiError ? err.message : 'The question could not be answered.',
        );
      } finally {
        if (live.current) setPending(false);
      }
    },
    [scanId],
  );

  const submit = useCallback(() => {
    const text = draft.trim();
    if (!text || pending || stopped) return;
    const next = extend(entries, { role: 'user', content: text });
    setEntries(next);
    setDraft('');
    void ask(next);
  }, [draft, pending, stopped, entries, ask]);

  const decide = useCallback(
    async (entry: Entry, action: ChatAction, run: boolean) => {
      if (!run) {
        settle(entry.id, 'dismissed');
        return;
      }
      setActing(entry.id);
      fail(entry.id, '');
      try {
        if (action.kind === 'start_scan') {
          setStarting(entry.id);
          void scan.start(optionsOf(action.scan));
          return;
        }
        if (action.kind === 'run_review') {
          const target = action.scan_id ?? 0;
          if (target <= 0) {
            fail(entry.id, 'That proposal named no scan, so nothing was run.');
            return;
          }
          await api.startReview(target);
          if (!live.current) return;
          settle(entry.id, 'ran');
          record(
            `A review of scan #${target} was started. It appears on that scan's dashboard when the provider answers.`,
          );
          return;
        }
        // install_tool. Which tools osprey manages is the server's vocabulary,
        // not this panel's, so a name it does not know comes back as an error
        // the user reads rather than a list kept in two places.
        const tool = await api.installTool(action.tool ?? '');
        if (!live.current) return;
        settle(entry.id, 'ran');
        record(
          `${tool.name} is ${tool.state}${tool.version ? ` at ${tool.version}` : ''}.`,
        );
      } catch (err) {
        if (!live.current) return;
        fail(
          entry.id,
          err instanceof ApiError ? err.message : 'That could not be carried out.',
        );
      } finally {
        // A scan is closed out by the effect above, once the header has it.
        if (live.current && action.kind !== 'start_scan') setActing(0);
      }
    },
    [scan, settle, fail, record],
  );

  // No account, no bubble. An affordance whose every use ends in "configure an
  // account first" is worse than no affordance; Settings is where accounts are
  // added, and it says so there.
  const account = ai.config?.accounts.find((a) => a.enabled);
  if (!account) return null;

  const source = model || account.model;
  const last = entries[entries.length - 1];
  const retryable = !pending && !stopped && !!error && last?.role === 'user';

  return (
    <>
      {open ? (
        <section
          id="consult-panel"
          className="consult"
          role="dialog"
          aria-labelledby="consult-title"
          onKeyDown={(e) => {
            if (e.key !== 'Escape') return;
            e.stopPropagation();
            close();
          }}
        >
          <header className="consult-head">
            <div>
              <h2 id="consult-title">Ask osprey</h2>
              <p className="sub">
                {account.local
                  ? `${source}, on this machine. No prompt crosses the network.`
                  : `${source}. Pseudonymized first: no ARNs, account ids or addresses leave this machine.`}
              </p>
            </div>
            <button type="button" onClick={close}>
              Close
            </button>
          </header>

          {/* Focusable because it scrolls: a region a mouse can scroll and a
              keyboard cannot is unreachable for anyone not using a pointer. */}
          <div
            className="consult-log"
            ref={log}
            role="log"
            aria-label="Conversation"
            tabIndex={0}
          >
            {entries.length === 0 ? (
              <p className="consult-hint">
                Ask about the scans stored on this machine — what the worst
                finding is, which findings involve public access, what a
                combination actually means. Answers are read from the local
                database. Anything that would change something is proposed here
                for you to confirm, never done on its own.
              </p>
            ) : null}

            {entries.map((e) => (
              <Line
                key={e.id}
                entry={e}
                acting={acting === e.id}
                onRun={() => {
                  if (e.action) void decide(e, e.action, true);
                }}
                onDismiss={() => {
                  if (e.action) void decide(e, e.action, false);
                }}
              />
            ))}

            {pending ? (
              <p className="loading" role="status">
                <span className="sweep" aria-hidden="true">
                  <i />
                </span>
                <span>Reading your scans…</span>
              </p>
            ) : null}
          </div>

          {stopped ? (
            <p className="consult-stopped ai-note error" role="alert">
              {stopped.message}{' '}
              {stopped.reason === 'account' ? (
                <>
                  Add or enable an account in{' '}
                  <a href={href({ view: 'settings' })}>Settings</a>, then reopen
                  this panel.
                </>
              ) : (
                <>
                  Your recorded scans are still readable. Add a license token in{' '}
                  <a href={href({ view: 'settings' })}>Settings</a> to ask
                  questions again.
                </>
              )}
            </p>
          ) : (
            <form
              className="consult-compose"
              onSubmit={(e) => {
                e.preventDefault();
                submit();
              }}
            >
              {error ? (
                <p className="ai-note error" role="alert">
                  {error}
                  {retryable ? (
                    <button
                      type="button"
                      className="consult-retry"
                      onClick={() => void ask(entries)}
                    >
                      Retry
                    </button>
                  ) : null}
                </p>
              ) : null}
              <textarea
                ref={input}
                rows={2}
                value={draft}
                maxLength={MAX_CHARS}
                disabled={pending}
                aria-label="Your question"
                placeholder={
                  scanId ? `Ask about scan #${scanId}` : 'Ask about your scans'
                }
                onChange={(e) => setDraft(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key !== 'Enter' || e.shiftKey) return;
                  e.preventDefault();
                  submit();
                }}
              />
              <div className="consult-compose-acts">
                <span className="sub">Enter sends · Shift+Enter for a new line</span>
                <button
                  type="submit"
                  className="primary"
                  disabled={pending || draft.trim() === ''}
                >
                  {pending ? 'Asking…' : 'Ask'}
                </button>
              </div>
            </form>
          )}
        </section>
      ) : null}

      <button
        ref={bubble}
        type="button"
        className="consult-bubble primary"
        aria-label="Ask osprey about your scans"
        aria-expanded={open}
        aria-controls={open ? 'consult-panel' : undefined}
        onClick={() => (open ? close() : setOpen(true))}
      >
        {/* Inline SVG: the console ships no image files and fetches nothing. */}
        <svg width="20" height="20" viewBox="0 0 24 24" aria-hidden="true">
          <path
            d="M4 5.5h16v11H9.5L4.5 20v-3.5H4v-11Z"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinejoin="round"
          />
          <path
            d="M8.5 10.2h7M8.5 13h4.5"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
          />
        </svg>
      </button>
    </>
  );
}

function Line({
  entry,
  acting,
  onRun,
  onDismiss,
}: {
  entry: Entry;
  acting: boolean;
  onRun: () => void;
  onDismiss: () => void;
}) {
  if (entry.note) return <p className="consult-note">{entry.content}</p>;

  return (
    <div className={`consult-turn ${entry.role}`}>
      <p className="consult-who">{entry.role === 'user' ? 'You' : 'osprey'}</p>
      {/*
        Plain text, whitespace preserved. No Markdown renderer and no
        dangerouslySetInnerHTML: a reply quotes resource names and CVE
        descriptions from the scanned account, which is text an attacker can
        write, and the console will not run it.
      */}
      {entry.content ? <p className="consult-text">{entry.content}</p> : null}
      {entry.steps && entry.steps.length > 0 ? <Steps steps={entry.steps} /> : null}
      {entry.action ? (
        <Proposal
          action={entry.action}
          decided={entry.decided}
          failure={entry.failure}
          acting={acting}
          onRun={onRun}
          onDismiss={onDismiss}
        />
      ) : null}
    </div>
  );
}

/**
 * What the model read to answer. Collapsed, because it is not the answer — but
 * present, because it is what makes the answer checkable instead of trusted.
 */
function Steps({ steps }: { steps: ChatStep[] }) {
  return (
    <details className="consult-steps">
      <summary>
        What it looked at ({steps.length} {steps.length === 1 ? 'step' : 'steps'})
      </summary>
      <ul>
        {steps.map((s, i) => (
          <li key={`${s.tool}-${i}`}>
            <span className="mono">{s.tool}</span> {s.summary}
          </li>
        ))}
      </ul>
    </details>
  );
}

function Proposal({
  action,
  decided,
  failure,
  acting,
  onRun,
  onDismiss,
}: {
  action: ChatAction;
  decided?: Decision;
  failure?: string;
  acting: boolean;
  onRun: () => void;
  onDismiss: () => void;
}) {
  if (action.kind === 'navigate') {
    // A hash change is reversible, so it needs no confirmation. The route is
    // still a model-authored string and never becomes an href as it stands: the
    // router knows only the views this console has, and canonicalises anything
    // else to the newest scan.
    const target = href(parseHash(`#${action.route ?? '/'}`));
    return (
      <p className="consult-goto">
        <a className="chip" href={target}>
          {action.label || 'Open that view'}
        </a>
      </p>
    );
  }

  return (
    <div className="consult-propose">
      <p className="consult-propose-label">{action.label}</p>
      {decided === 'ran' ? (
        <p className="sub">Run from this panel.</p>
      ) : decided === 'dismissed' ? (
        <p className="sub">Dismissed. Nothing ran.</p>
      ) : (
        <>
          <p className="sub">
            Nothing has happened yet. osprey does this only when you press Run.
          </p>
          <div className="consult-propose-acts">
            <button type="button" className="primary" disabled={acting} onClick={onRun}>
              {acting ? 'Running…' : 'Run'}
            </button>
            <button type="button" disabled={acting} onClick={onDismiss}>
              Dismiss
            </button>
          </div>
        </>
      )}
      {failure ? <p className="ai-note error">{failure}</p> : null}
    </div>
  );
}
