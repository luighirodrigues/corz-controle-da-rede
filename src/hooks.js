import { useEffect, useState } from 'react';
import { api } from './api';

export function useResource(path, revision = 0, interval = 0) {
  const [state, setState] = useState({ path, data: null, loading: path !== null, error: null });
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    if (path === null) return undefined;
    const controller = new AbortController();
    let inFlight = false;
    async function load(background = false) {
      if (inFlight) return;
      inFlight = true;
      if (!background) setState((previous) => ({ path, data: previous.path === path ? previous.data : null, loading: true, error: null }));
      try {
        const data = await api(path, { signal: controller.signal });
        if (!controller.signal.aborted) setState({ path, data, loading: false, error: null });
      } catch (error) {
        if (error.name !== 'AbortError' && !controller.signal.aborted) setState((previous) => ({ path, data: previous.path === path ? previous.data : null, loading: false, error }));
      } finally { inFlight = false; }
    }
    load();
    const timer = interval ? setInterval(() => load(true), interval) : null;
    return () => { controller.abort(); if (timer) clearInterval(timer); };
  }, [path, revision, retry, interval]);
  if (path === null) return { data: null, loading: false, error: null, retry: () => {} };
  return { ...(state.path === path ? state : { data: null, loading: true, error: null }), retry: () => setRetry((value) => value + 1) };
}

export function useDebounced(value, delay = 300) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(timer);
  }, [value, delay]);
  return debounced;
}
