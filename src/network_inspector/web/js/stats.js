// The Statistics screen: totals for a time range plus the charts.

import { $, $$, esc, flag, flagCode } from './dom.js';
import { fmtBytes, fmtRate, fmtNum, fmtClock, fmtDate } from './format.js';
import { lineChart, barList, initCharts } from './charts.js';
import { app, on, emit, countryName } from './state.js';
import { api } from './api.js';

const state = { range: '24h' };

const RANGE_WORDS = {
  '1h': 'in the last hour', '24h': 'in the last 24 hours', '7d': 'in the last 7 days',
  '30d': 'in the last 30 days', all: 'since recording began',
};

/** The live speed chart, redrawn every second from app.rates. */
export function drawLive() {
  if (app.view !== 'stats' || $('#c-live').matches(':hover')) return;
  lineChart('c-live', app.rates.map((r) => ({ t: r[0], a: r[1], b: r[2] })), {
    label: 'Speed right now', fmtY: fmtRate, fmtX: (t) => fmtClock(t, false),
  });
}

const tile = (label, value, note, hue) =>
  `<div class="tile h-${hue}"><div class="label">${esc(label)}</div><div class="value">${esc(value)}</div><div class="note">${esc(note)}</div></div>`;

function drawTiles(data) {
  const t = data.totals;
  const when = RANGE_WORDS[data.range];
  // Without full capture, sizes are unknown: say so instead of showing zero.
  const sized = t.bytes_in + t.bytes_out > 0 || app.capture.full;
  const size = (n) => (sized ? fmtBytes(n) : '–');
  const sizeNote = sized ? `total ${when}` : 'needs full capture';
  $('#s-tiles').innerHTML = [
    tile('Received', size(t.bytes_in), sizeNote, 'in'),
    tile('Sent', size(t.bytes_out), sizeNote, 'yellow'),
    tile('Packets', fmtNum(t.pkts_in + t.pkts_out), `${fmtNum(t.pkts_in)} in · ${fmtNum(t.pkts_out)} out`, 'violet'),
    tile('Addresses contacted', fmtNum(t.addresses), `${fmtNum(t.new_addresses)} never seen before`, 'teal'),
    tile('Countries', fmtNum(t.countries), 'by where addresses are registered', 'clay'),
    tile('Calls', fmtNum(t.calls), 'separate connections', 'rose'),
  ].join('');
}

function drawSeries(data) {
  const step = data.step;
  const stepWord = step >= 86400 ? 'day' : step >= 3600 ? `${step / 3600} hours`
    : step > 60 ? `${step / 60} minutes` : 'minute';
  $('#c-series-sub').textContent = `amount of data in each ${stepWord}, ${RANGE_WORDS[data.range]}`;
  const longRange = data.until - data.since > 86400 * 1.5;
  lineChart('c-series', data.series.map((r) => ({ t: r[0], a: r[1], b: r[2] })), {
    label: 'Data over time', fmtY: fmtBytes,
    fmtX: (ts, full) => (full ? fmtDate(ts) : longRange ? fmtDate(ts, false) : fmtClock(ts, false).slice(0, 5)),
  });
}

function drawBars(data) {
  // Server rows are [name, bytes in, bytes out, packets].
  const items = (rows, describe) => rows.map((r) => ({
    in: r[1] || 0, out: r[2] || 0, count: r[3] || 0, ...describe(r[0]),
  }));
  barList('c-countries', items(data.countries, (cc) => ({
    title: cc === '' ? 'Local network' : cc === 'ZZ' ? 'Unknown country' : countryName(cc),
    icon: flag(cc),
    click: cc && cc !== 'ZZ' ? `country=${cc}` : '',
  })), 'packets');
  barList('c-services', items(data.services, (name) => ({ title: name || 'Other' })), 'packets');
  barList('c-procs', items(data.procs, (name) => ({ title: name || 'Unknown program' })), 'packets');
  barList('c-ifaces', items(data.ifaces, (name) => ({ title: name })), 'packets');
  barList('c-transports', items(data.transports, (name) => ({ title: name || 'Other' })), 'packets');
  barList('c-addresses', data.addresses.map((a) => ({
    in: a.bytes_in || 0, out: a.bytes_out || 0, count: a.calls,
    title: a.label || (a.hostnames && a.hostnames[a.hostnames.length - 1]) || a.ip,
    icon: flag(flagCode(a), a.ip),
    click: `address=${a.ip}`,
  })), 'calls');
}

export async function loadStats() {
  let data;
  try {
    data = await api(`/api/stats?range=${state.range}&iface=${encodeURIComponent($('#s-if').value)}`);
  } catch { return; }
  if (app.view !== 'stats') return;
  drawTiles(data);
  drawSeries(data);
  drawBars(data);
}

export function initStats() {
  initCharts($('#view-stats'));
  $('#s-range').addEventListener('click', (event) => {
    const button = event.target.closest('button');
    if (!button) return;
    state.range = button.dataset.range;
    for (const b of $$('#s-range button')) b.setAttribute('aria-pressed', String(b === button));
    loadStats();
  });
  $('#s-if').addEventListener('change', loadStats);
  $('#view-stats').addEventListener('click', (event) => {
    const row = event.target.closest('[data-click]');
    if (!row) return;
    const [kind, value] = row.dataset.click.split('=');
    if (kind === 'address') emit('open-address', value);
    if (kind === 'country') emit('show-country', value);
  });
  on('view-shown', (view) => { if (view === 'stats') { loadStats(); drawLive(); } });
  on('tick', drawLive);
  on('data-cleared', loadStats);
}
