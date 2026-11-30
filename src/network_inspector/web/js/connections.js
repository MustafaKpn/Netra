// The Connections view on the Traffic screen: one row per connection instead
// of one row per packet. Refreshes once a second while it is showing.

import { $, esc, icon, flag, syncRows, sortableHeaders } from './dom.js';
import { fmtBytes, fmtRate, fmtClock, fmtAgo, fmtNum } from './format.js';
import { app, emit, countryName } from './state.js';
import { api } from './api.js';

const REFRESH_MS = 1000;
const state = {
  flows: [],
  sortBy: 'last',
  descending: true,
  previous: new Map(),   // flow id -> { bytes, at }, to work out speed
  timer: 0,
  matcher: () => true,   // the Traffic screen's current filter
};
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

/** Give a flow the field names the filter expects from a packet row. */
function asFilterRow(flow) {
  return {
    ...flow, src: '', dst: flow.ip, sp: flow.lport, dp: flow.rport,
    dir: flow.initiator, info: '',
  };
}

async function refresh() {
  let data;
  try { data = await api('/api/flows'); } catch { return; }
  const next = new Map();
  for (const flow of data.flows) {
    const bytes = flow.bytes_in + flow.bytes_out;
    const before = state.previous.get(flow.id);
    const seconds = before ? data.now - before.at : 0;
    flow.speed = before && seconds > 0 ? Math.max(0, (bytes - before.bytes) / seconds) : 0;
    flow.name = flow.label || flow.host || flow.ip;
    next.set(flow.id, { bytes, at: data.now });
  }
  state.previous = next;
  state.flows = data.flows;
  renderConnections();
}

function rowHtml(flow) {
  const marks = (flow.watched ? icon('star', 'star') : '') + (flow.new ? '<span class="badge">New</span>' : '');
  const where = flow.cc && flow.cc !== 'ZZ' ? countryName(flow.cc) : '';
  const sub = [flow.name !== flow.ip ? flow.ip : '', where].filter(Boolean).join(' · ');
  const dash = '<span class="dim">–</span>';
  return `<td><span class="state${flow.active ? ' active' : ''}"><i></i>${flow.active ? 'Active' : 'Idle'}</span></td>
    <td><div class="cc">${flag(flow.cc, flow.ip)}<span>${esc(flow.name)}${sub ? `<span class="sub">${esc(sub)}</span>` : ''}</span>${marks}</div></td>
    <td><span class="chip">${esc(flow.svc)}</span>${flow.rport ? ` <span class="dim">:${flow.rport}</span>` : ''}</td>
    <td>${esc(flow.proc) || dash}</td>
    <td class="dim">${esc(flow.if)}</td>
    <td class="num">${flow.bytes_in ? fmtBytes(flow.bytes_in) : dash}</td>
    <td class="num">${flow.bytes_out ? fmtBytes(flow.bytes_out) : dash}</td>
    <td class="num">${flow.speed >= 1 ? fmtRate(flow.speed) : dash}</td>
    <td>${fmtClock(flow.started, false)}</td>
    <td>${esc(fmtAgo(flow.last))}</td>`;
}

/** Use this filter (the same one the packet list uses) from now on. */
export function setConnectionFilter(matcher) {
  state.matcher = matcher;
  renderConnections();
}

export function renderConnections() {
  if (app.view !== 'traffic' || $('#mode-connections').hidden) return;
  const matcher = state.matcher;
  const key = state.sortBy;
  const direction = state.descending ? -1 : 1;
  const shown = state.flows.filter((f) => matcher(asFilterRow(f))).sort((a, b) => {
    const x = a[key], y = b[key];
    const order = typeof x === 'number' ? x - y : collator.compare(x || '', y || '');
    return direction * order || b.last - a.last;
  });
  syncRows($('#c-table tbody'), shown, (f) => f.id, rowHtml);
  $('#c-empty').hidden = shown.length > 0;
  $('#c-empty').textContent = state.flows.length ? 'No connection matches these filters.' : 'No connections right now.';
  const active = shown.filter((f) => f.active).length;
  $('#st-count').textContent = `${fmtNum(shown.length)} connections · ${fmtNum(active)} active`
    + (shown.length !== state.flows.length ? ` · ${fmtNum(state.flows.length - shown.length)} hidden by filters` : '');
}

export function startConnections() {
  if (state.timer) return;
  refresh();
  state.timer = setInterval(() => { if (!document.hidden) refresh(); }, REFRESH_MS);
}

export function stopConnections() {
  clearInterval(state.timer);
  state.timer = 0;
}

export function initConnections() {
  const table = $('#c-table');
  sortableHeaders(table, (column, direction) => {
    state.sortBy = column;
    state.descending = direction === 'descending';
    renderConnections();
  }, ['bytes_in', 'bytes_out', 'speed', 'started', 'last']);
  table.tBodies[0].addEventListener('click', (event) => {
    const tr = event.target.closest('tr');
    const flow = tr && state.flows.find((f) => String(f.id) === tr.dataset.key);
    if (flow) emit('open-address', flow.ip);
  });
}
