// The Traffic screen: the filter bar, the live packet list, and the switch to
// the Connections view (connections.js).
//
// The packet list is "virtual": only the rows on screen exist in the page, so
// ten thousand rows stay smooth. Rows are appended at the bottom and the list
// follows the newest row until the user scrolls up.

import { $, $$, esc, icon, flag, deviceIcon, debounce, addOption } from './dom.js';
import { fmtBytes, fmtClock, fmtNum } from './format.js';
import { buildMatcher } from './filter.js';
import { app, on, emit, countryName } from './state.js';
import { api } from './api.js';
import { setConnectionFilter, startConnections, stopConnections } from './connections.js';

const ROW_UNITS = 32;        // must match --row-h in style.css
let ROW_HEIGHT = ROW_UNITS;   // in pixels; grows with the text size
const MAX_ROWS = 10000;      // rows kept in the browser
const OVERSCAN = 6;          // extra rows drawn above and below the window

const state = {
  rows: [],            // every row we hold, oldest first
  visible: [],         // the rows that pass the filter
  matcher: () => true,
  mode: 'packets',     // 'packets' or 'connections'
  follow: true,        // stick to the newest row
  selected: 0,         // id of the highlighted row
  skipped: 0,          // rows the server left out on a very busy network
  cursor: 0,           // id of the newest row received
  drawQueued: false,
};
const seen = { iface: new Set(), service: new Set(), country: new Set() };

const list = $('#vlist'), spacer = $('#vspace'), rowsEl = $('#vwin');

/** The id of the newest row we have, used when reconnecting the stream. */
export const lastRowId = () => state.cursor;

// ---------------------------------------------------------------- filter bar
function readFilter() {
  state.matcher = buildMatcher({
    text: $('#f-q').value,
    iface: $('#f-if').value,
    service: $('#f-svc').value,
    direction: $('#f-dir').value,
    country: $('#f-cc').value,
    publicOnly: $('#f-public').checked,
  }, countryName);
  $('#f-reset').hidden = !state.matcher.active;
  state.visible = state.rows.filter(state.matcher);
  state.follow = true;
  draw();
  setConnectionFilter(state.matcher);
}

/** Replace the whole filter with `text` and show the Traffic screen. */
function setFilter(text, iface = '') {
  $('#f-q').value = text;
  for (const id of ['#f-svc', '#f-dir', '#f-cc']) $(id).value = '';
  if (iface && !$$('option', $('#f-if')).some((o) => o.value === iface)) addOption($('#f-if'), iface, iface);
  $('#f-if').value = iface;
  $('#f-public').checked = false;
  readFilter();
  emit('show-view', 'traffic');
}

/** Add newly seen interfaces, protocols and countries to the dropdowns. */
function rememberValues(row) {
  if (row.if && !row.lab && !seen.iface.has(row.if)) { seen.iface.add(row.if); emit('interface-seen', row.if); }
  if (row.svc && !seen.service.has(row.svc)) { seen.service.add(row.svc); addOption($('#f-svc'), row.svc, row.svc); }
  if (row.cc && row.cc !== 'ZZ' && !seen.country.has(row.cc)) {
    seen.country.add(row.cc);
    addOption($('#f-cc'), row.cc, countryName(row.cc));
  }
}

// ---------------------------------------------------------------- new rows
/** Called for every batch of rows from the server. */
export function addRows(batch) {
  if (batch.skipped) state.skipped += batch.skipped;
  for (const row of batch.rows) {
    state.rows.push(row);
    state.cursor = row.id;
    rememberValues(row);
    if (state.matcher(row)) state.visible.push(row);
  }
  if (state.rows.length > MAX_ROWS) trimOldRows();
  queueDraw();
}

function trimOldRows() {
  // Remember what the user is looking at so the list does not jump.
  const anchor = !state.follow && state.visible[Math.floor(list.scrollTop / ROW_HEIGHT)];
  state.rows.splice(0, state.rows.length - MAX_ROWS + 1000);
  state.visible = state.rows.filter(state.matcher);
  if (anchor) state.scrollTo = Math.max(0, state.visible.indexOf(anchor)) * ROW_HEIGHT;
}

function clearRows() {
  state.rows = [];
  state.visible = [];
  state.skipped = 0;
  state.follow = true;
  draw();
}

// ---------------------------------------------------------------- drawing
function endpoint(row, side) {
  const ip = side === 'src' ? row.src : row.dst;
  const port = side === 'src' ? row.sp : row.dp;
  // The remote end is the destination of a request and the source of a response.
  const isRemote = row.dir !== 'local' && (row.dir === 'out') === (side === 'dst');
  const portHtml = port ? `<span class="port">:${port}</span>` : '';
  if (!isRemote) {
    return `<div role="cell" class="ep" title="${esc(ip)} (this computer)">${deviceIcon}<span class="who">${esc(ip)}</span>${portHtml}</div>`;
  }
  const title = [ip, countryName(row.cc === 'ZZ' ? '' : row.cc), row.host, row.label].filter(Boolean).join(' · ');
  const marks = (row.watched ? icon('star', 'star') : '') + (row.new ? '<span class="badge">New</span>' : '');
  return `<div role="cell" class="ep" title="${esc(title)}">${flag(row.cc, ip)}<span class="who">${esc(row.label || row.host || ip)}</span>${portHtml}${marks}</div>`;
}

const DIRECTION_HTML = {
  out: `<span class="dir out">${icon('up')}Request</span>`,
  in: `<span class="dir in">${icon('down')}Response</span>`,
  local: `<span class="dir local">${icon('loop')}Local</span>`,
};
const dash = '<span class="dim">–</span>';

function rowHtml(row) {
  return `<div role="row" class="trow${row.id === state.selected ? ' sel' : ''}" data-id="${row.id}">
<div role="cell" class="time">${fmtClock(row.ts)}</div><div role="cell">${DIRECTION_HTML[row.dir] || ''}</div>
${endpoint(row, 'src')}${endpoint(row, 'dst')}
<div role="cell"><span class="chip">${esc(row.svc)}</span></div><div role="cell" class="num">${row.len ? fmtBytes(row.len) : dash}</div>
<div role="cell" title="${esc(row.proc)}">${esc(row.proc) || dash}</div><div role="cell" class="dim">${esc(row.if)}</div>
<div role="cell" class="dim" title="${esc(row.info)}">${esc(row.info)}</div></div>`;
}

function queueDraw() {
  if (state.drawQueued || app.view !== 'traffic' || state.mode !== 'packets') return;
  state.drawQueued = true;
  requestAnimationFrame(draw);
}

function draw() {
  state.drawQueued = false;
  if (app.view !== 'traffic') return;
  updateStatusBar();
  if (state.mode !== 'packets') return;

  const count = state.visible.length;
  spacer.style.height = `${count * ROW_HEIGHT}px`;
  if (state.scrollTo !== undefined) { list.scrollTop = state.scrollTo; delete state.scrollTo; }
  if (state.follow) list.scrollTop = count * ROW_HEIGHT;

  const top = list.scrollTop, height = list.clientHeight || 600;
  const first = Math.max(0, Math.floor(top / ROW_HEIGHT) - OVERSCAN);
  const last = Math.min(count, Math.ceil((top + height) / ROW_HEIGHT) + OVERSCAN);
  let html = '';
  for (let i = first; i < last; i++) html += rowHtml(state.visible[i]);
  rowsEl.style.transform = `translateY(${first * ROW_HEIGHT}px)`;
  rowsEl.innerHTML = html;

  const empty = $('#traffic-empty');
  empty.hidden = count > 0;
  if (!count) {
    empty.textContent = state.rows.length ? 'Nothing matches these filters.'
      : app.paused ? 'Recording is paused.' : 'Waiting for traffic…';
  }
}

function updateStatusBar() {
  const skip = $('#st-skip');
  skip.hidden = !state.skipped || state.mode !== 'packets';
  if (state.skipped) {
    skip.textContent = `Busy network: ${fmtNum(state.skipped)} packets were not listed (they are still counted in Statistics)`;
  }
  $('#btn-follow').hidden = state.follow || state.mode !== 'packets';
  if (state.mode !== 'packets') return;          // connections.js writes its own count
  const shown = state.visible.length, total = state.rows.length;
  $('#st-count').textContent = shown === total
    ? `${fmtNum(shown)} packets in the list`
    : `${fmtNum(shown)} of ${fmtNum(total)} packets match`;
}

// ---------------------------------------------------------------- selection
function select(row, open = false) {
  if (!row) return;
  state.selected = row.id;
  if (open) emit('open-packet', row.id);
  queueDraw();
}

function moveSelection(delta) {
  const index = state.visible.findIndex((r) => r.id === state.selected);
  const next = index < 0 ? state.visible.length - 1
    : Math.max(0, Math.min(state.visible.length - 1, index + delta));
  const row = state.visible[next];
  if (!row) return;
  state.follow = false;
  const rowTop = next * ROW_HEIGHT;
  if (rowTop < list.scrollTop) list.scrollTop = rowTop;
  else if (rowTop + ROW_HEIGHT > list.scrollTop + list.clientHeight) list.scrollTop = rowTop + ROW_HEIGHT - list.clientHeight;
  select(row);
}

// ---------------------------------------------------------------- packets / connections
export function setMode(mode) {
  state.mode = mode;
  for (const button of $$('#view-traffic .seg button')) button.setAttribute('aria-pressed', String(button.dataset.mode === mode));
  $('#mode-packets').hidden = mode !== 'packets';
  $('#mode-connections').hidden = mode !== 'connections';
  // direction applies to single packets, not to whole connections
  $('#f-dir').hidden = mode !== 'packets';
  $('#btn-clear').hidden = mode !== 'packets';
  if (mode === 'connections') startConnections(); else stopConnections();
  draw();
}
export const toggleMode = () => setMode(state.mode === 'packets' ? 'connections' : 'packets');

// ---------------------------------------------------------------- set-up
export function initTraffic() {
  $('#f-q').addEventListener('input', debounce(readFilter, 120));
  for (const id of ['#f-if', '#f-svc', '#f-dir', '#f-cc', '#f-public']) $(id).addEventListener('change', readFilter);
  $('#f-reset').addEventListener('click', () => setFilter(''));
  for (const button of $$('#view-traffic .seg button')) button.addEventListener('click', () => setMode(button.dataset.mode));

  list.addEventListener('scroll', () => {
    state.follow = list.scrollTop + list.clientHeight >= list.scrollHeight - ROW_HEIGHT * 1.5;
    if (!state.drawQueued) { state.drawQueued = true; requestAnimationFrame(draw); }
  }, { passive: true });
  new ResizeObserver(queueDraw).observe(list);
  $('#btn-follow').addEventListener('click', () => { state.follow = true; draw(); });

  rowsEl.addEventListener('click', (event) => {
    const el = event.target.closest('.trow');
    if (el) select(state.visible.find((r) => r.id === Number(el.dataset.id)), true);
  });
  list.addEventListener('keydown', (event) => {
    if (event.key === 'ArrowDown') { moveSelection(1); event.preventDefault(); }
    if (event.key === 'ArrowUp') { moveSelection(-1); event.preventDefault(); }
    if (event.key === 'Enter' && state.selected) emit('open-packet', state.selected);
  });

  $('#btn-clear').addEventListener('click', async () => {
    await api('/api/clear', { what: 'live' });
    clearRows();
  });

  on('set-filter', (request) => (typeof request === 'string' ? setFilter(request) : setFilter(request.text || '', request.iface)));
  on('view-shown', (view) => {
    if (view !== 'traffic') { stopConnections(); return; }
    if (state.mode === 'connections') startConnections();
    draw();
  });
  on('details-closed', () => { state.selected = 0; queueDraw(); });
  on('data-cleared', clearRows);
  on('text-size-changed', () => {
    // keep the same row at the top while every row changes height
    const topRow = list.scrollTop / ROW_HEIGHT;
    ROW_HEIGHT = ROW_UNITS * app.unit;
    if (!state.follow) state.scrollTo = topRow * ROW_HEIGHT;
    draw();
  });
  on('interface-seen', (name) => {
    for (const id of ['#f-if', '#s-if']) {
      if (!$$('option', $(id)).some((o) => o.value === name)) addOption($(id), name, name);
    }
  });
  on('focus-filter', () => { emit('show-view', 'traffic'); $('#f-q').focus(); $('#f-q').select(); });
}
