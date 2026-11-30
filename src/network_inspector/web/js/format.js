// Turning numbers and timestamps into text. Pure functions, no page access,
// so they can be unit-tested with `node --test`.

/** Bytes as text, in decimal units (1 kB = 1000 bytes, the network convention). */
export function fmtBytes(n) {
  n = Number(n) || 0;
  if (n < 1000) return `${Math.round(n)} B`;
  const units = ['kB', 'MB', 'GB', 'TB'];
  let i = -1;
  do { n /= 1000; i++; } while (n >= 999.5 && i < units.length - 1);
  const digits = n >= 100 ? 0 : n >= 10 ? 1 : 2;
  return `${n.toFixed(digits)} ${units[i]}`;
}

export const fmtRate = (n) => `${fmtBytes(n)}/s`;

/** Counts: 1,284 then 12.9K, 4.20M, 1.25B. */
export function fmtNum(n) {
  n = Number(n) || 0;
  if (n < 10000) return n.toLocaleString('en-US');
  if (n < 1e6) return `${(n / 1e3).toFixed(n < 1e5 ? 1 : 0)}K`;
  if (n < 1e9) return `${(n / 1e6).toFixed(n < 1e7 ? 2 : 1)}M`;
  return `${(n / 1e9).toFixed(2)}B`;
}

const pad = (n, width = 2) => String(n).padStart(width, '0');
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/** 14:03:59.123 (or 14:03:59 without milliseconds). `ts` is Unix seconds. */
export function fmtClock(ts, withMs = true) {
  const d = new Date(ts * 1000);
  const base = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return withMs ? `${base}.${pad(d.getMilliseconds(), 3)}` : base;
}

/** "Nov 30, 14:03" (or just "Nov 30"). */
export function fmtDate(ts, withTime = true) {
  const d = new Date(ts * 1000);
  const day = `${MONTHS[d.getMonth()]} ${d.getDate()}`;
  return withTime ? `${day}, ${pad(d.getHours())}:${pad(d.getMinutes())}` : day;
}

/** "just now", "4 min ago", "3 h ago", then a date. */
export function fmtAgo(ts, now = Date.now() / 1000) {
  const s = Math.max(0, now - ts);
  if (s < 10) return 'just now';
  if (s < 60) return `${Math.floor(s)} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return fmtDate(ts);
}

export function fmtDuration(seconds) {
  if (seconds < 1) return '<1 s';
  if (seconds < 60) return `${Math.round(seconds)} s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ${Math.round(seconds % 60)} s`;
  return `${Math.floor(seconds / 3600)} h ${Math.floor((seconds % 3600) / 60)} min`;
}

/** Offset + hex + printable text, 16 bytes per line, from a hex string. */
export function hexDump(hex) {
  const lines = [];
  for (let off = 0; off < hex.length; off += 32) {
    const bytes = hex.slice(off, off + 32).match(/../g) || [];
    const text = bytes.map((b) => {
      const code = parseInt(b, 16);
      return code >= 32 && code < 127 ? String.fromCharCode(code) : '.';
    }).join('');
    lines.push(`${pad((off / 2).toString(16), 4)}  ${bytes.join(' ').padEnd(47)}  ${text}`);
  }
  return lines.join('\n');
}
