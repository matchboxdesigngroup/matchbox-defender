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

  useEffect(() => {
    const id = ++latest.current;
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
        setError(e instanceof ApiError ? e : new ApiError(0, String(e)));
      })
      .finally(() => {
        if (id === latest.current) setLoading(false);
      });
  }, [path, tick]);

  const reload = useCallback(() => setTick(t => t + 1), []);
  return {data, error, isLoading, reload};
}
