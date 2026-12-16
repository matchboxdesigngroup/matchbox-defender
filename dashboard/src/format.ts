// Times come from the server as Unix seconds and are shown in UTC, as the
// agents and their logs report them.

const pad = (n: number) => String(n).padStart(2, '0');

export function utc(epoch: number | null | undefined): string {
  if (!epoch) return '–';
  const d = new Date(epoch * 1000);
  return (
    `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
    `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`
  );
}

export function ago(epoch: number | null | undefined, now: number): string {
  if (!epoch) return 'never';
  const s = Math.max(0, Math.floor(now - epoch));
  for (const [unit, size] of [['d', 86400], ['h', 3600], ['m', 60]] as const) {
    if (s >= size) return `${Math.floor(s / size)}${unit} ago`;
  }
  return `${s}s ago`;
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/** A chart bucket label: "Dec 15" for day buckets, "17:00" for shorter ones. */
export function bucketLabel(epoch: number, size: number): string {
  const d = new Date(epoch * 1000);
  return size >= 86400
    ? `${MONTHS[d.getUTCMonth()]} ${pad(d.getUTCDate())}`
    : `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
}

/** A query string from the set values of `params` ("" and null are left out). */
export function query(params: Record<string, string | number | null | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== '' && v !== null && v !== undefined) q.set(k, String(v));
  }
  const s = q.toString();
  return s ? '?' + s : '';
}

export function eventsHref(params: Record<string, string | number | null | undefined>): string {
  return '/events' + query(params);
}

export function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}
