// Wording for the speed-over-time chart. Pure functions, no page access, so
// they can be unit-tested with `node --test`.

export const RANGE_WORDS = {
  '1h': 'the last hour', '24h': 'the last 24 hours', '7d': 'the last 7 days',
  '30d': 'the last 30 days', '90d': 'the last 90 days', '1y': 'the last year',
};

/** 60 -> "minute", 900 -> "15 minutes", 21600 -> "6 hours", 86400 -> "day". */
export function stepWord(step) {
  if (step >= 86400) return 'day';
  if (step >= 3600) return step === 3600 ? 'hour' : `${step / 3600} hours`;
  return step > 60 ? `${step / 60} minutes` : 'minute';
}

/** How long something was measured: "14 h 37 min", then "142 days" for long stretches. */
export function measuredFor(seconds, fmtDuration) {
  return seconds >= 2 * 86400 ? `${Math.round(seconds / 86400)} days` : fmtDuration(seconds);
}

/**
 * The sentence under the chart: averages, highest speeds, totals, and how
 * much of the period was actually measured.
 * @param summary  the "summary" object of /api/speeds
 * @param fmt      { fmtRate, fmtBytes, fmtDuration } from format.js
 */
export function summaryText(summary, rangeWords, fmt) {
  if (!summary.secs) {
    return `Nothing was measured on this interface in ${rangeWords}. `
      + 'Speeds are measured while Netra is running and the interface is connected.';
  }
  const share = Math.round(summary.measured * 100);
  return `Average in ${rangeWords}: ${fmt.fmtRate(summary.avg_rx)} received, ${fmt.fmtRate(summary.avg_tx)} sent. `
    + `Highest: ${fmt.fmtRate(summary.peak_rx)} received, ${fmt.fmtRate(summary.peak_tx)} sent. `
    + `Total: ${fmt.fmtBytes(summary.rx)} received, ${fmt.fmtBytes(summary.tx)} sent. `
    + `Measured for ${measuredFor(summary.secs, fmt.fmtDuration)} (${share < 1 ? 'under 1' : share}% of the period). `
    + 'The rest of the time Netra was closed or the interface was not connected: '
    + 'that time is left blank, not counted as zero.';
}
