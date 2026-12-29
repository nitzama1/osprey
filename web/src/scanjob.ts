import { useCallback, useEffect, useRef, useState } from 'react';
import { api, ApiError, type Job, type ScanOptions } from './api';

/**
 * A scan outlives the view that started it.
 *
 * The server detaches a scan from the request that asked for it, so it keeps
 * running whatever the console does. This hook is the client half of that
 * promise: it lives at the top of the app rather than inside the New scan view,
 * so switching to Findings — or reloading, or reopening the desktop window —
 * does not throw away the only handle on a scan in flight.
 *
 * Recovery has two layers. The job id is remembered in sessionStorage, which
 * covers a reload of this window; if that is empty, the job list is asked for a
 * running scan, which covers a second window and a desktop app that was closed
 * and reopened.
 */

const POLL_MS = 900;
/** Backoff after a failed poll: a hiccup should not orphan a running scan. */
const POLL_RETRY_MS = POLL_MS * 3;
const STORAGE_KEY = 'osprey.activeJob';

export interface ScanJob {
  /** The job being tracked, or null when no scan is in flight or remembered. */
  job: Job | null;
  /** True from the moment Start is pressed until the job reaches a terminal state. */
  running: boolean;
  /** Why the scan could not be started. Empty when it started. */
  startError: string;
  /**
   * True when the server refused the scan for want of a licence or trial time
   * (402). Retrying that fails identically, so the view offers the fix instead.
   */
  startBlocked: boolean;
  /** Why the job's progress cannot be read right now. Empty when polling is healthy. */
  pollError: string;
  start: (options: ScanOptions) => Promise<void>;
  /** Forget a finished job, clearing the header indicator. */
  dismiss: () => void;
}

function remember(id: string) {
  try {
    if (id) sessionStorage.setItem(STORAGE_KEY, id);
    else sessionStorage.removeItem(STORAGE_KEY);
  } catch {
    // Private-mode storage refusals are not worth failing a scan over; the
    // job list below is the fallback.
  }
}

export function useScanJob(): ScanJob {
  const [jobId, setJobId] = useState('');
  const [job, setJob] = useState<Job | null>(null);
  const [startError, setStartError] = useState('');
  const [startBlocked, setStartBlocked] = useState(false);
  const [pollError, setPollError] = useState('');
  // Set the instant Start is pressed, before the first poll has answered, so
  // the UI never shows an idle form over a scan that is already running.
  const [starting, setStarting] = useState(false);

  // Reattach on load: this window's own memory first, then any scan the server
  // still has running.
  const adopted = useRef(false);
  useEffect(() => {
    if (adopted.current) return;
    adopted.current = true;

    let stored = '';
    try {
      stored = sessionStorage.getItem(STORAGE_KEY) ?? '';
    } catch {
      // Storage refused (private mode); fall through to asking the server.
    }
    if (stored) {
      setJobId(stored);
      return;
    }
    let live = true;
    api
      .jobs()
      .then((list) => {
        if (!live) return;
        const active = list.jobs.find((j) => j.state === 'running');
        if (active) {
          remember(active.id);
          setJobId(active.id);
        }
      })
      .catch(() => {
        // No job list is not an error worth showing: it means there is nothing
        // to reattach to, which is the normal case.
      });
    return () => {
      live = false;
    };
  }, []);

  // Poll while the tracked job runs. The timer is cleared when the job settles
  // and on unmount, so the app never leaves a timer hitting the server.
  useEffect(() => {
    if (!jobId) return;
    let live = true;
    let timer = 0;

    const tick = async () => {
      try {
        const next = await api.job(jobId);
        if (!live) return;
        setJob(next);
        setPollError('');
        setStarting(false);
        if (next.state === 'running') {
          timer = window.setTimeout(tick, POLL_MS);
        } else {
          remember('');
        }
      } catch (err) {
        if (!live) return;
        // A job the server has pruned is gone for good; anything else is worth
        // retrying.
        if (err instanceof ApiError && err.status === 404) {
          remember('');
          setStarting(false);
          setPollError('');
          setJobId('');
          setJob(null);
          return;
        }
        setPollError(
          err instanceof ApiError ? err.message : 'Lost contact with the scan job.',
        );
        timer = window.setTimeout(tick, POLL_RETRY_MS);
      }
    };

    void tick();
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [jobId]);

  const start = useCallback(async (options: ScanOptions) => {
    setStartError('');
    setStartBlocked(false);
    setPollError('');
    setJob(null);
    setJobId('');
    setStarting(true);
    try {
      const res = await api.startScan(options);
      if (!res.job_id) {
        setStarting(false);
        setStartError('The server accepted the scan but returned no job id.');
        return;
      }
      remember(res.job_id);
      setJobId(res.job_id);
    } catch (err) {
      setStarting(false);
      setStartBlocked(err instanceof ApiError && err.status === 402);
      setStartError(
        err instanceof ApiError ? err.message : 'Could not start the scan.',
      );
    }
  }, []);

  const dismiss = useCallback(() => {
    remember('');
    setJobId('');
    setJob(null);
    setStartError('');
    setStartBlocked(false);
    setPollError('');
    setStarting(false);
  }, []);

  return {
    job,
    running: starting || job?.state === 'running',
    startError,
    startBlocked,
    pollError,
    start,
    dismiss,
  };
}
