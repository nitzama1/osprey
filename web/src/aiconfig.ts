import { useCallback, useEffect, useRef, useState } from 'react';
import {
  api,
  ApiError,
  type AIAccountPatch,
  type AIConfig,
  type AutopilotPatch,
} from './api';
import type { AIAccountDraft, Autopilot, WriteScope } from './views/AIAccounts';

/**
 * The AI account list and the autopilot schedule, as one piece of state.
 *
 * Every write returns the whole configuration, so this never has to guess what
 * the server decided: an account it created has a server-assigned id, and a
 * deleted account may have switched autopilot off with it. Re-fetching after
 * each write would show the user a stale list for one render and hide those
 * consequences.
 */
export interface AIConfigState {
  config: AIConfig | null;
  loading: boolean;
  busy: boolean;
  error: string;
  /** Where `error` came from. Empty when a read failed, or when nothing did. */
  errorScope: WriteScope | '';
  testResults: Record<string, { ok: boolean; detail: string }>;
  add: (draft: AIAccountDraft) => void;
  update: (id: string, draft: AIAccountDraft) => void;
  remove: (id: string) => void;
  test: (id: string) => void;
  setAutopilot: (next: Autopilot) => void;
  reload: () => void;
}

function patchOf(draft: AIAccountDraft): AIAccountPatch {
  const patch: AIAccountPatch = {
    name: draft.name,
    provider: draft.provider,
    base_url: draft.base_url,
    model: draft.model,
    tier: draft.tier,
    enabled: draft.enabled,
  };
  // An untouched key field must not clear the stored key, so the field is only
  // sent when the user actually typed one.
  if (draft.api_key) patch.api_key = draft.api_key;
  return patch;
}

export function useAIConfig(): AIConfigState {
  const [config, setConfig] = useState<AIConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [errorScope, setErrorScope] = useState<WriteScope | ''>('');
  const [testResults, setTestResults] = useState<
    Record<string, { ok: boolean; detail: string }>
  >({});
  const [attempt, setAttempt] = useState(0);

  const live = useRef(true);
  useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
    };
  }, []);

  useEffect(() => {
    setLoading(true);
    api.ai().then(
      (next) => {
        if (!live.current) return;
        setConfig(next);
        setError('');
        setLoading(false);
      },
      (err: unknown) => {
        if (!live.current) return;
        setError(err instanceof ApiError ? err.message : 'Could not load the AI accounts.');
        setLoading(false);
      },
    );
  }, [attempt]);

  const write = useCallback(async (run: () => Promise<AIConfig>, scope: WriteScope) => {
    setBusy(true);
    setError('');
    setErrorScope('');
    try {
      const next = await run();
      if (live.current) setConfig(next);
    } catch (err) {
      if (live.current) {
        setError(err instanceof ApiError ? err.message : 'The change could not be saved.');
        setErrorScope(scope);
      }
    } finally {
      if (live.current) setBusy(false);
    }
  }, []);

  const test = useCallback(async (id: string) => {
    setBusy(true);
    try {
      const result = await api.testAIAccount(id);
      if (live.current) setTestResults((prev) => ({ ...prev, [id]: result }));
    } catch (err) {
      if (!live.current) return;
      setTestResults((prev) => ({
        ...prev,
        [id]: {
          ok: false,
          detail: err instanceof ApiError ? err.message : 'The test could not be run.',
        },
      }));
    } finally {
      if (live.current) setBusy(false);
    }
  }, []);

  return {
    config,
    loading,
    busy,
    error,
    errorScope,
    testResults,
    add: (draft) => void write(() => api.addAIAccount(patchOf(draft)), 'account'),
    update: (id, draft) =>
      void write(() => api.updateAIAccount(id, patchOf(draft)), 'account'),
    remove: (id) => void write(() => api.deleteAIAccount(id), 'account'),
    test: (id) => void test(id),
    setAutopilot: (next) => {
      const patch: AutopilotPatch = {
        enabled: next.enabled,
        account_id: next.account_id,
        interval: next.interval,
        scan_first: next.scan_first,
        alert: next.alert,
        monthly_token_budget: next.monthly_token_budget,
      };
      void write(() => api.saveAutopilot(patch), 'autopilot');
    },
    reload: () => setAttempt((n) => n + 1),
  };
}
