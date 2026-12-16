import {useCallback, useEffect, useRef, useState} from 'react';
import {api, ApiError} from './api';

export interface Loaded<T> {
  data: T | null;
  error: ApiError | null;
  isLoading: boolean;
  reload: () => void;
}

/** GET `path` and keep the result; re-fetches when `path` changes or on reload(). */
export function useApi<T>(path: string): Loaded<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [isLoading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  const latest = useRef(0);
  const shownPath = useRef(path);

  useEffect(() => {
    const id = ++latest.current;
    if (shownPath.current !== path) {
      // A new record: drop the old one now, so it is never shown (or acted
      // on) under the new URL. reload() of the same path keeps it meanwhile.
      shownPath.current = path;
      setData(null);
      setError(null);
    }
    setLoading(true);
    api
      .get<T>(path)
      .then(d => {
        if (id !== latest.current) return;
        setData(d);
        setError(null);
      })
      .catch(e => {
        if (id !== latest.current) return;
        setData(null);
        setError(e instanceof ApiError ? e : new ApiError(0, String(e)));
      })
      .finally(() => {
        if (id === latest.current) setLoading(false);
      });
  }, [path, tick]);

  const reload = useCallback(() => setTick(t => t + 1), []);
  return {data, error, isLoading, reload};
}
