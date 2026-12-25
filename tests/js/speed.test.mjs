import test from 'node:test';
import assert from 'node:assert/strict';
import { fmtBytes, fmtRate, fmtDuration } from '../../src/netra/web/js/format.js';
import { RANGE_WORDS, stepWord, measuredFor, summaryText } from '../../src/netra/web/js/speedtext.js';

const fmt = { fmtBytes, fmtRate, fmtDuration };

test('stepWord names the length of one chart point', () => {
  assert.equal(stepWord(60), 'minute');
  assert.equal(stepWord(900), '15 minutes');
  assert.equal(stepWord(3600), 'hour');
  assert.equal(stepWord(21600), '6 hours');
  assert.equal(stepWord(86400), 'day');
});

test('every range the server offers has wording, up to a year', () => {
  assert.deepEqual(Object.keys(RANGE_WORDS), ['1h', '24h', '7d', '30d', '90d', '1y']);
});

test('measuredFor switches to days for long stretches', () => {
  assert.equal(measuredFor(3700, fmtDuration), '1 h 1 min');
  assert.equal(measuredFor(142 * 86400, fmtDuration), '142 days');
});

test('summaryText gives averages, highest speeds and the measured share', () => {
  const text = summaryText({
    secs: 43200, rx: 21_600_000_000, tx: 2_160_000_000, avg_rx: 500_000, avg_tx: 50_000,
    peak_rx: 9_000_000, peak_tx: 800_000, measured: 0.5,
  }, 'the last 24 hours', fmt);
  assert.match(text, /^Average in the last 24 hours: 500 kB\/s received, 50\.0 kB\/s sent\./);
  assert.match(text, /Highest: 9\.00 MB\/s received, 800 kB\/s sent\./);
  assert.match(text, /Total: 21\.6 GB received, 2\.16 GB sent\./);
  assert.match(text, /Measured for 12 h 0 min \(50% of the period\)/);
  assert.match(text, /left blank, not counted as zero/);
});

test('summaryText says so when nothing was measured, instead of showing zero', () => {
  const text = summaryText({ secs: 0, measured: 0 }, 'the last hour', fmt);
  assert.match(text, /^Nothing was measured/);
  assert.doesNotMatch(text, /0 B/);
  const tiny = summaryText({ secs: 60, rx: 1, tx: 1, avg_rx: 1, avg_tx: 1, peak_rx: 1, peak_tx: 1, measured: 0.001 },
    'the last year', fmt);
  assert.match(tiny, /under 1% of the period/);
});
