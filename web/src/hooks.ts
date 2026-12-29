import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from 'react';
import { ApiError } from './api';
import { parseHash, type Route } from './route';

/**
 * Every fetch in this app has three honest outcomes and the UI renders all
 * three. `key` identifies the request: when it changes the previous result is
 * dropped, so a stale scan's data can never be shown under a new scan's
 * heading.
 */
export type Async<T> =
  | { status: 'loading' }
  | { status: 'ok'; data: T }
  | { status: 'error'; message: string; detail: string };

export function useAsync<T>(
  key: string,
  load: () => Promise<T>,
): { state: Async<T>; reload: () => void } {
  const [state, setState] = useState<Async<T>>({ status: 'loading' });
  const [attempt, setAttempt] = useState(0);

  // The loader closes over values that change every render; keeping it in a ref
  // means only `key` and an explicit retry re-trigger the request.
  const loadRef = useRef(load);
  loadRef.current = load;

  useEffect(() => {
    let live = true;
    setState({ status: 'loading' });
    loadRef.current().then(
      (data) => {
        if (live) setState({ status: 'ok', data });
      },
      (err: unknown) => {
        if (!live) return;
        const message =
          err instanceof Error
            ? err.message
            : 'Unexpected failure while loading data.';
        const detail =
          err instanceof ApiError
            ? `${err.path} → ${err.status === 0 ? 'no response' : err.status}`
            : '';
        setState({ status: 'error', message, detail });
      },
    );
    return () => {
      live = false;
    };
  }, [key, attempt]);

  const reload = useCallback(() => setAttempt((n) => n + 1), []);
  return { state, reload };
}

function subscribeToHash(onChange: () => void): () => void {
  window.addEventListener('hashchange', onChange);
  return () => window.removeEventListener('hashchange', onChange);
}

export function useRoute(): Route {
  const hash = useSyncExternalStore(
    subscribeToHash,
    () => window.location.hash,
    () => '#/',
  );
  return useMemo(() => parseHash(hash), [hash]);
}
