// The Interfaces screen: one card per network interface, refreshed every second.

import { $, esc, kv, toast } from './dom.js';
import { fmtBytes, fmtRate, fmtNum } from './format.js';
import { sparkline } from './charts.js';
import { app, on, emit } from './state.js';
import { api } from './api.js';

/** 866 -> "866 Mbit/s", 10000 -> "10 Gbit/s". The system reports Mbit/s. */
function linkSpeed(mbit) {
  if (!mbit) return '';
  return mbit >= 1000 ? `${+(mbit / 1000).toFixed(1)} Gbit/s` : `${mbit} Mbit/s`;
}

function cardHtml(i, recorded) {
  const facts = kv([
    ['IPv4', esc(i.ipv4.join(', '))],
    ['IPv6', esc(i.ipv6.join(', '))],
    ['Hardware ID', i.mac ? `<span class="mono">${esc(i.mac)}</span>` : ''],
    ['Link speed', linkSpeed(i.speed)],
    ['Max packet', i.mtu ? `${i.mtu.toLocaleString('en-US')} bytes` : ''],
    ['Since boot', `${fmtBytes(i.rx_bytes)} received · ${fmtBytes(i.tx_bytes)} sent`],
    ['Problems', i.errors + i.drops ? `${fmtNum(i.errors)} errors · ${fmtNum(i.drops)} dropped` : ''],
  ]);
  return `<article class="if-card${i.up ? '' : ' down'}">
    <header class="if-head"><h2>${esc(i.name)}</h2><span class="tag">${esc(i.kind)}</span>
      <span class="tag ${i.up ? 'up' : ''}"><i></i>${i.up ? 'Connected' : 'Not connected'}</span>
      ${i.default ? '<span class="tag accent" title="Internet traffic leaves through this interface">Internet route</span>' : ''}</header>
    <div class="if-rates" title="Speed right now, measured by the system">
      <span><svg class="ic-in" aria-hidden="true"><use href="#i-down"/></svg>${fmtRate(i.rx_rate)}</span>
      <span><svg class="ic-out" aria-hidden="true"><use href="#i-up"/></svg>${fmtRate(i.tx_rate)}</span></div>
    <div class="spark" title="Last minute">${sparkline(i.history)}</div>
    ${facts}
    <footer class="if-foot">
      <label class="check"><input type="checkbox" data-record="${esc(i.name)}" ${recorded ? 'checked' : ''}> Record this interface</label>
      <div class="fill"></div>
      <button type="button" class="btn small" data-show="${esc(i.name)}">Show traffic</button>
    </footer></article>`;
}

export async function loadInterfaces() {
  let data;
  try { data = await api('/api/interfaces'); } catch { return; }
  const grid = $('#if-grid');
  // Do not redraw under the user's cursor while they use a control.
  if (app.view !== 'ifaces' || grid.matches(':focus-within')) return;
  const ignored = new Set(data.ignored);
  // Internet route first, then connected ones, then by name.
  data.interfaces.sort((a, b) => (b.default - a.default) || (b.up - a.up) || a.name.localeCompare(b.name));
  grid.innerHTML = data.interfaces.map((i) => cardHtml(i, !ignored.has(i.name))).join('');
  for (const i of data.interfaces) emit('interface-seen', i.name);
}

async function setRecorded(name, record) {
  const ignored = new Set(app.settings.ignored_ifaces || []);
  if (record) ignored.delete(name); else ignored.add(name);
  const result = await api('/api/settings', { ignored_ifaces: [...ignored] });
  app.settings = result.settings;
  toast(record ? `Recording ${name}` : `No longer recording ${name}`);
}

export function initInterfaces() {
  const grid = $('#if-grid');
  grid.addEventListener('change', async (event) => {
    const box = event.target.closest('[data-record]');
    if (!box) return;
    await setRecorded(box.dataset.record, box.checked);
    box.blur();
  });
  grid.addEventListener('click', (event) => {
    const button = event.target.closest('[data-show]');
    if (button) emit('set-filter', { text: '', iface: button.dataset.show });
  });
  on('view-shown', (view) => { if (view === 'ifaces') loadInterfaces(); });
}
