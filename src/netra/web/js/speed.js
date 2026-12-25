// The "Average speed over time" chart on the Interfaces screen: how fast one
// interface was, on average, in each stretch of the last hour up to a year.
//
// The numbers come from the system's own byte counters, sampled while Netra
// runs. Stretches when Netra was not running are gaps, not zeros.

import { $, $$, addOption } from './dom.js';
import { fmtBytes, fmtRate, fmtClock, fmtDate, fmtDuration } from './format.js';
import { lineChart, initCharts } from './charts.js';
import { app, on } from './state.js';
import { api } from './api.js';
import { RANGE_WORDS, stepWord, summaryText } from './speedtext.js';

const REFRESH_SECONDS = 30;
const state = { range: '24h', iface: '', ticks: 0 };

function syncInterfaces(names, chosen) {
  const select = $('#sp-if');
  const have = [...select.options].map((o) => o.value);
  if (have.join('\n') !== names.join('\n')) {
    select.replaceChildren();
    for (const name of names) addOption(select, name, name);
  }
  select.value = chosen;
  select.hidden = names.length === 0;
}

export async function loadSpeeds() {
  let data;
  try {
    data = await api(`/api/speeds?range=${state.range}&iface=${encodeURIComponent(state.iface)}`);
  } catch { return; }
  if (app.view !== 'ifaces') return;
  state.iface = data.iface;
  syncInterfaces(data.ifaces, data.iface);
  const words = RANGE_WORDS[data.range];
  $('#sp-sub').textContent = `average in each ${stepWord(data.step)}, ${words}`;
  $('#sp-note').textContent = data.ifaces.length
    ? summaryText(data.summary, words, { fmtRate, fmtBytes, fmtDuration })
    : 'No speeds saved yet. The first point appears about a minute after Netra starts.';
  const long = data.until - data.since > 86400 * 1.5;
  const points = data.series.map((r) => ({ t: r[0], a: r[1], b: r[2], peakIn: r[3], peakOut: r[4] }));
  lineChart('c-speed', points, {
    label: `Average speed of ${data.iface || 'the interface'} over ${words}`,
    fmtY: fmtRate,
    fmtX: (t, full) => (full ? fmtDate(t, data.step < 86400)
      : long ? fmtDate(t, false) : fmtClock(t, false).slice(0, 5)),
    gapText: 'Not measured (Netra closed, or not connected)',
    note: (p) => `Highest ${fmtRate(p.peakIn)} in · ${fmtRate(p.peakOut)} out`,
  });
}

export function initSpeeds() {
  initCharts($('#if-speed'));
  $('#sp-range').addEventListener('click', (event) => {
    const button = event.target.closest('button');
    if (!button) return;
    state.range = button.dataset.range;
    for (const b of $$('#sp-range button')) b.setAttribute('aria-pressed', String(b === button));
    loadSpeeds();
  });
  $('#sp-if').addEventListener('change', (event) => { state.iface = event.target.value; loadSpeeds(); });
  on('view-shown', (view) => { if (view === 'ifaces') loadSpeeds(); });
  on('data-cleared', () => { if (app.view === 'ifaces') loadSpeeds(); });
  // New points arrive once a minute; do not redraw under the pointer.
  on('tick', () => {
    if (app.view !== 'ifaces' || ++state.ticks % REFRESH_SECONDS) return;
    if (!$('#c-speed').matches(':hover') && !$('#if-speed').matches(':focus-within')) loadSpeeds();
  });
}
