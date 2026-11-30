'use strict';
/* Network Inspector UI. Plain JavaScript, no build step, no dependencies.
   Everything that comes from the network (host names, paths, program names)
   is untrusted text and always goes through esc() before it reaches HTML. */

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => (
  { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const icon = (name) => `<svg><use href="#i-${name}"/></svg>`;

const ROW_H = 34;
const MAX_ROWS = 10000;
const app = { countries: {}, capture: {}, settings: {}, tab: 'traffic', rates: [] };

// ---------------------------------------------------------------- helpers
async function api(path, body) {
  const opts = body === undefined ? {} : {
    method: 'POST', body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'network-inspector' },
  };
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

function fmtBytes(n) {
  // decimal units (1 kB = 1000 bytes), the convention for network speeds
  n = Number(n) || 0;
  if (n < 1000) return `${Math.round(n)} B`;
  const units = ['kB', 'MB', 'GB', 'TB'];
  let i = -1;
  do { n /= 1000; i++; } while (n >= 999.5 && i < units.length - 1);
  return `${n >= 100 ? n.toFixed(0) : n >= 10 ? n.toFixed(1) : n.toFixed(2)} ${units[i]}`;
}
const fmtRate = (n) => `${fmtBytes(n)}/s`;
function fmtNum(n) {
  n = Number(n) || 0;
  if (n < 10000) return n.toLocaleString('en-US');
  if (n < 1e6) return `${(n / 1e3).toFixed(n < 1e5 ? 1 : 0)}K`;
  if (n < 1e9) return `${(n / 1e6).toFixed(n < 1e7 ? 2 : 1)}M`;
  return `${(n / 1e9).toFixed(2)}B`;
}
const pad = (n, w = 2) => String(n).padStart(w, '0');
function fmtClock(ts, ms = true) {
  const d = new Date(ts * 1000);
  const base = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return ms ? `${base}.${pad(d.getMilliseconds(), 3)}` : base;
}
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
function fmtDate(ts, withTime = true) {
  const d = new Date(ts * 1000);
  const day = `${MONTHS[d.getMonth()]} ${d.getDate()}`;
  return withTime ? `${day}, ${pad(d.getHours())}:${pad(d.getMinutes())}` : day;
}
function fmtAgo(ts) {
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 10) return 'just now';
  if (s < 60) return `${Math.floor(s)} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return fmtDate(ts);
}
function fmtDuration(s) {
  if (s < 1) return '<1 s';
  if (s < 60) return `${Math.round(s)} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}
const countryName = (cc) => app.countries[cc] || cc || '';
const isMulticast = (ip) => /^(22[4-9]|23\d)\.|^255\.255\.255\.255$|^ff/i.test(ip);

const SCOPES = {
  public: 'Internet', private: 'Local network', loopback: 'This computer',
  multicast: 'Group broadcast (multicast)', broadcast: 'Broadcast',
  'link-local': 'Local link', shared: 'Carrier / VPN shared range',
  unspecified: 'Unspecified', unknown: 'Unknown',
};

/** Flag (or a stand-in icon) for a remote address. */
function flag(cc, ip = '') {
  if (/^[A-Z]{2}$/.test(cc || '') && cc !== 'ZZ') {
    return `<img class="flag" src="flags/${cc.toLowerCase()}.svg" alt="${cc}" title="${esc(countryName(cc))}">`;
  }
  if (cc === 'ZZ') return `<span class="flag-ic" title="Internet address, country unknown">${icon('globe')}</span>`;
  if (isMulticast(ip)) return `<span class="flag-ic" title="Broadcast to a group of devices">${icon('cast')}</span>`;
  return `<span class="flag-ic" title="Local network">${icon('lan')}</span>`;
}
const deviceIcon = `<span class="flag-ic" title="This computer">${icon('device')}</span>`;

let toastTimer;
function toast(msg, ms = 4000) {
  const el = $('#toast');
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, ms);
}

const tip = $('#tip');
function showTip(html, x, y) {
  tip.innerHTML = html;
  tip.hidden = false;
  const r = tip.getBoundingClientRect();
  tip.style.left = `${Math.max(6, Math.min(x + 14, innerWidth - r.width - 8))}px`;
  tip.style.top = `${Math.max(6, Math.min(y + 14, innerHeight - r.height - 8))}px`;
}
const hideTip = () => { tip.hidden = true; };
document.addEventListener('mousemove', (e) => {
  const el = e.target.closest?.('[data-tip]');
  if (el) showTip(el.dataset.tip, e.clientX, e.clientY);
  else if (!e.target.closest?.('.chart')) hideTip();
});

function debounce(fn, ms) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

// ---------------------------------------------------------------- tabs
const TITLES = { traffic: 'Traffic', addresses: 'Addresses', stats: 'Statistics', ifaces: 'Interfaces' };
function showTab(name) {
  app.tab = name;
  $$('.nav[data-tab]').forEach((b) => b.classList.toggle('on', b.dataset.tab === name));
  $$('.tab').forEach((t) => t.classList.toggle('on', t.id === `tab-${name}`));
  $('#title').textContent = TITLES[name];
  if (name === 'traffic') renderTraffic();
  if (name === 'addresses') loadAddresses(true);
  if (name === 'stats') { loadStats(); drawLive(); }
  if (name === 'ifaces') loadIfaces();
}
$$('.nav[data-tab]').forEach((b) => b.addEventListener('click', () => showTab(b.dataset.tab)));

// ---------------------------------------------------------------- traffic
const T = { rows: [], view: [], follow: true, sel: 0, skipped: 0, cursor: 0, dirty: false, test: () => true };
const seen = { if: new Set(), svc: new Set(), cc: new Set() };
const vlist = $('#vlist'), vspace = $('#vspace'), vwin = $('#vwin');

function addOption(select, value, label) {
  const o = document.createElement('option');
  o.value = value;
  o.textContent = label;
  select.append(o);
}
function noteValues(r) {
  if (r.if && !seen.if.has(r.if)) { seen.if.add(r.if); syncIfaceOptions(); }
  if (r.svc && !seen.svc.has(r.svc)) { seen.svc.add(r.svc); addOption($('#f-svc'), r.svc, r.svc); }
  if (r.cc && r.cc !== 'ZZ' && !seen.cc.has(r.cc)) { seen.cc.add(r.cc); addOption($('#f-cc'), r.cc, countryName(r.cc)); }
}
function syncIfaceOptions() {
  for (const id of ['#f-if', '#s-if']) {
    const sel = $(id);
    const have = new Set($$('option', sel).map((o) => o.value));
    for (const name of seen.if) if (!have.has(name)) addOption(sel, name, name);
  }
}

const KEYS = {
  ip: 'ip', addr: 'ip', host: 'host', name: 'host', port: 'port', proto: 'proto',
  protocol: 'proto', country: 'cc', cc: 'cc', iface: 'if', if: 'if', interface: 'if',
  proc: 'proc', program: 'proc', app: 'proc', dir: 'dir', info: 'info',
};
const DIRS = { out: 'out', sent: 'out', request: 'out', requests: 'out', in: 'in', received: 'in', response: 'in', responses: 'in', local: 'local' };

function haystack(r) {
  if (!r._h) {
    r._h = [r.src, r.dst, r.host, r.svc, r.tr, r.proc, r.info, r.if, r.sp, r.dp, countryName(r.cc)]
      .join(' ').toLowerCase();
  }
  return r._h;
}
function termMatches(t, r) {
  const v = t.val;
  switch (t.key) {
    case 'ip': return r.src.includes(v) || r.dst.includes(v);
    case 'host': return (r.host || '').toLowerCase().includes(v);
    case 'port': return String(r.sp) === v || String(r.dp) === v;
    case 'proto': return r.svc.toLowerCase().includes(v) || r.tr.toLowerCase() === v;
    case 'cc': return r.cc.toLowerCase() === v || countryName(r.cc).toLowerCase().includes(v);
    case 'if': return r.if.toLowerCase().startsWith(v);
    case 'proc': return (r.proc || '').toLowerCase().includes(v);
    case 'dir': return r.dir === (DIRS[v] || v);
    case 'info': return (r.info || '').toLowerCase().includes(v);
    default: return haystack(r).includes(v);
  }
}
function compileFilter() {
  const terms = $('#f-q').value.trim().toLowerCase().split(/\s+/).filter(Boolean).map((raw) => {
    let neg = false, t = raw;
    if (t.length > 1 && t[0] === '-') { neg = true; t = t.slice(1); }
    const i = t.indexOf(':');
    if (i > 0 && KEYS[t.slice(0, i)] && i < t.length - 1) return { neg, key: KEYS[t.slice(0, i)], val: t.slice(i + 1) };
    return { neg, key: '', val: t };
  });
  const fIf = $('#f-if').value, fSvc = $('#f-svc').value, fDir = $('#f-dir').value;
  const fCc = $('#f-cc').value, pub = $('#f-public').checked;
  const active = terms.length || fIf || fSvc || fDir || fCc || pub;
  $('#f-reset').hidden = !active;
  T.test = (r) => {
    if (fIf && r.if !== fIf) return false;
    if (fSvc && r.svc !== fSvc) return false;
    if (fDir && r.dir !== fDir) return false;
    if (fCc && r.cc !== fCc) return false;
    if (pub && !r.cc) return false;
    for (const t of terms) if (termMatches(t, r) === t.neg) return false;
    return true;
  };
  T.view = T.rows.filter(T.test);
  T.follow = true;
  renderTraffic();
}
function setFilter(text) {
  $('#f-q').value = text;
  for (const id of ['#f-if', '#f-svc', '#f-dir', '#f-cc']) $(id).value = '';
  $('#f-public').checked = false;
  compileFilter();
  showTab('traffic');
}
$('#f-q').addEventListener('input', debounce(compileFilter, 120));
for (const id of ['#f-if', '#f-svc', '#f-dir', '#f-cc', '#f-public']) $(id).addEventListener('change', compileFilter);
$('#f-reset').addEventListener('click', () => setFilter(''));

function onPackets(batch) {
  if (batch.skipped) T.skipped += batch.skipped;
  for (const r of batch.rows) {
    T.rows.push(r);
    T.cursor = r.id;
    noteValues(r);
    if (T.test(r)) T.view.push(r);
  }
  if (T.rows.length > MAX_ROWS) {
    const anchor = !T.follow && T.view[Math.floor(vlist.scrollTop / ROW_H)];
    T.rows.splice(0, T.rows.length - MAX_ROWS + 1000);
    T.view = T.rows.filter(T.test);
    if (anchor) {
      const i = T.view.indexOf(anchor);
      T.pendingScroll = Math.max(0, i) * ROW_H;
    }
  }
  scheduleTraffic();
}
function scheduleTraffic() {
  if (T.dirty || app.tab !== 'traffic') return;
  T.dirty = true;
  requestAnimationFrame(renderTraffic);
}

function endpoint(r, side) {
  const ip = side === 'src' ? r.src : r.dst;
  const port = side === 'src' ? r.sp : r.dp;
  const remote = r.dir === 'local' ? false : (r.dir === 'out') === (side === 'dst');
  const portHtml = port ? `<span class="port">:${port}</span>` : '';
  if (!remote) {
    return `<div class="ep" title="${esc(ip)} (this computer)">${deviceIcon}<span class="who">${esc(ip)}</span>${portHtml}</div>`;
  }
  const title = [ip, countryName(r.cc === 'ZZ' ? '' : r.cc), r.host].filter(Boolean).join(' · ');
  return `<div class="ep" title="${esc(title)}">${flag(r.cc, ip)}<span class="who">${esc(r.host || ip)}</span>${portHtml}</div>`;
}
const DIR_HTML = {
  out: `<span class="dir out">${icon('up')}Request</span>`,
  in: `<span class="dir in">${icon('down')}Response</span>`,
  local: `<span class="dir local">${icon('loop')}Local</span>`,
};
function rowHtml(r) {
  return `<div class="trow${r.id === T.sel ? ' sel' : ''}" data-id="${r.id}">
<div class="time">${fmtClock(r.ts)}</div><div>${DIR_HTML[r.dir] || ''}</div>
${endpoint(r, 'src')}${endpoint(r, 'dst')}
<div><span class="chip">${esc(r.svc)}</span></div><div class="num">${r.len ? fmtBytes(r.len) : '<span class="dim">–</span>'}</div>
<div title="${esc(r.proc)}">${esc(r.proc) || '<span class="dim">–</span>'}</div><div class="dim">${esc(r.if)}</div>
<div class="dim" title="${esc(r.info)}">${esc(r.info)}</div></div>`;
}
function renderTraffic() {
  T.dirty = false;
  if (app.tab !== 'traffic') return;
  const n = T.view.length;
  vspace.style.height = `${n * ROW_H}px`;
  if (T.pendingScroll !== undefined) { vlist.scrollTop = T.pendingScroll; delete T.pendingScroll; }
  if (T.follow) vlist.scrollTop = n * ROW_H;
  const top = vlist.scrollTop, h = vlist.clientHeight || 600;
  const first = Math.max(0, Math.floor(top / ROW_H) - 6);
  const last = Math.min(n, Math.ceil((top + h) / ROW_H) + 6);
  let html = '';
  for (let i = first; i < last; i++) html += rowHtml(T.view[i]);
  vwin.style.transform = `translateY(${first * ROW_H}px)`;
  vwin.innerHTML = html;
  const empty = $('#traffic-empty');
  empty.hidden = n > 0;
  if (!n) empty.textContent = T.rows.length ? 'Nothing matches these filters.' : (app.paused ? 'Capture is paused.' : 'Waiting for traffic…');
  $('#st-count').textContent = T.view.length === T.rows.length
    ? `${fmtNum(n)} rows in the list`
    : `${fmtNum(n)} of ${fmtNum(T.rows.length)} rows match`;
  const skip = $('#st-skip');
  skip.hidden = !T.skipped;
  if (T.skipped) skip.textContent = `Busy network: ${fmtNum(T.skipped)} packets were not listed (they are still counted in Statistics)`;
  $('#btn-follow').hidden = T.follow;
}
vlist.addEventListener('scroll', () => {
  const atEnd = vlist.scrollTop + vlist.clientHeight >= vlist.scrollHeight - ROW_H * 1.5;
  if (atEnd !== T.follow) T.follow = atEnd;
  if (!T.dirty) { T.dirty = true; requestAnimationFrame(renderTraffic); }
}, { passive: true });
new ResizeObserver(() => scheduleTraffic()).observe(vlist);
$('#btn-follow').addEventListener('click', () => { T.follow = true; renderTraffic(); });
vwin.addEventListener('click', (e) => {
  const row = e.target.closest('.trow');
  if (row) openPacket(Number(row.dataset.id));
});
$('#btn-clear').addEventListener('click', async () => {
  await api('/api/clear', { what: 'live' });
  T.rows = []; T.view = []; T.skipped = 0; T.follow = true;
  renderTraffic();
});

// ---------------------------------------------------------------- drawer
const drawer = $('#drawer');
function openDrawer(title, html) {
  $('#d-title').textContent = title;
  $('#d-body').innerHTML = html;
  drawer.hidden = false;
  scheduleTraffic();
}
function closeDrawer() {
  drawer.hidden = true;
  T.sel = 0;
  scheduleTraffic();
}
$('#d-close').addEventListener('click', closeDrawer);
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !drawer.hidden) closeDrawer(); });

const kv = (pairs) => `<dl class="kv">${pairs.filter((p) => p && p[1] !== '' && p[1] != null)
  .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;
const chips = (list) => (list && list.length
  ? `<div class="chips">${list.map((x) => `<span class="chip">${esc(x)}</span>`).join('')}</div>` : '');

function hero(ip, cc, name, sub) {
  return `<div class="d-hero">${flag(cc, ip)}<div><b>${esc(name || ip)}</b><span class="muted">${esc(sub)}</span></div></div>`;
}
function hexDump(hex) {
  const lines = [];
  for (let off = 0; off < hex.length; off += 32) {
    const chunk = hex.slice(off, off + 32);
    const bytes = chunk.match(/../g) || [];
    const text = bytes.map((b) => { const c = parseInt(b, 16); return c >= 32 && c < 127 ? String.fromCharCode(c) : '.'; }).join('');
    lines.push(`${pad((off / 2).toString(16), 4)}  ${bytes.join(' ').padEnd(47)}  ${text}`);
  }
  return lines.join('\n');
}
function addressFacts(a) {
  return kv([
    ['Address', `<span class="mono">${esc(a.ip)}</span>`],
    ['Type', esc(SCOPES[a.scope] || a.scope)],
    ['Country', a.country ? esc(countryName(a.country)) : ''],
    ['Owner', a.org ? `${esc(a.org)}${a.asn ? ` <span class="dim">AS${a.asn}</span>` : ''}` : ''],
    ['Names', chips(a.hostnames)],
    ['Programs', chips(a.procs)],
    ['Protocols', chips(a.services)],
    ['Ports', chips(a.ports)],
    ['Interfaces', chips(a.ifaces)],
    ['First seen', esc(fmtDate(a.first_seen))],
    ['Last seen', `${esc(fmtDate(a.last_seen))} <span class="dim">(${esc(fmtAgo(a.last_seen))})</span>`],
    ['Calls', fmtNum(a.calls)],
    ['Received', fmtBytes(a.bytes_in)],
    ['Sent', fmtBytes(a.bytes_out)],
  ]);
}

async function openPacket(id) {
  T.sel = id;
  let p;
  try { p = await api(`/api/packet?id=${id}`); } catch (err) { toast(err.message); return; }
  const a = p.address;
  const g = p.dir === 'in' ? p.src_geo : p.dst_geo;
  const sub = p.dir === 'local' ? 'Traffic inside this computer'
    : [g.country_name || SCOPES[g.scope] || '', g.org].filter(Boolean).join(' · ');
  const dirText = { out: 'Request (sent by this computer)', in: 'Response (received by this computer)', local: 'Local (inside this computer)' }[p.dir];
  openDrawer('Packet details', `
    ${hero(p.rip, p.dir === 'local' ? '' : p.cc, p.host, sub)}
    <div class="d-actions">
      <button class="btn small" data-act="filter" data-ip="${esc(p.rip)}">Show only this address</button>
      ${a ? `<button class="btn small" data-act="address" data-ip="${esc(p.rip)}">Address history</button>` : ''}
    </div>
    <div class="d-sec"><h4>This packet</h4>${kv([
      ['Time', esc(`${fmtDate(p.ts, false)}, ${fmtClock(p.ts)}`)],
      ['Direction', esc(dirText)],
      ['From', `<span class="mono">${esc(p.src)}${p.sp ? `:${p.sp}` : ''}</span>`],
      ['To', `<span class="mono">${esc(p.dst)}${p.dp ? `:${p.dp}` : ''}</span>`],
      ['Protocol', esc(p.svc === p.tr ? p.tr : `${p.svc} over ${p.tr}`)],
      ['Size', p.len ? `${fmtBytes(p.len)} <span class="dim">(${p.len} bytes)</span>` : 'not measured in limited mode'],
      ['Program', esc(p.proc)],
      ['Interface', esc(p.if)],
      ['Details', esc(p.info)],
    ])}</div>
    ${a ? `<div class="d-sec"><h4>The other end</h4>${addressFacts(a)}</div>` : ''}
    ${p.hex ? `<div class="d-sec"><h4>First bytes (kept in memory only, never saved)</h4><div class="hex">${esc(hexDump(p.hex))}</div></div>` : ''}`);
}

async function openAddress(ip) {
  let a;
  try { a = await api(`/api/address?ip=${encodeURIComponent(ip)}`); } catch (err) { toast(err.message); return; }
  const name = a.hostnames[a.hostnames.length - 1];
  const maxCalls = Math.max(1, ...a.activity.map((x) => x[1]));
  const act = a.activity.map((x) => `<i style="height:${Math.max(4, (x[1] / maxCalls) * 100)}%" data-tip="${esc(
    `<b>${esc(fmtDate(x[0]))}</b><div>${x[1]} call${x[1] === 1 ? '' : 's'} · ${fmtBytes(x[2] + x[3])}</div>`)}"></i>`).join('');
  const calls = a.call_log.map((c) => `<div class="call">
    <span class="when">${esc(fmtDate(c.started, false))}, ${esc(fmtClock(c.started, false))}</span>
    <span>${c.bytes_in + c.bytes_out ? fmtBytes(c.bytes_in + c.bytes_out) : ''}</span>
    <span class="sub">${esc([c.service + (c.rport ? ` :${c.rport}` : ''),
      c.initiator === 'in' ? 'they called us' : 'we called them',
      `lasted ${fmtDuration(c.ended - c.started)}`, c.proc, c.host, c.iface].filter(Boolean).join(' · '))}</span>
  </div>`).join('');
  openDrawer('Address', `
    ${hero(a.ip, a.country || (a.scope === 'public' ? 'ZZ' : ''), name, [a.country_name || SCOPES[a.scope], a.org].filter(Boolean).join(' · '))}
    <div class="d-actions">
      <button class="btn small" data-act="filter" data-ip="${esc(a.ip)}">Show live traffic</button>
      ${a.scope === 'public' ? `<button class="btn small" data-act="resolve" data-ip="${esc(a.ip)}" title="Asks your DNS server for this address's name">Look up name</button>` : ''}
    </div>
    <div class="d-sec"><h4>What we know</h4>${addressFacts(a)}</div>
    <div class="d-sec"><h4>Calls per hour (${a.activity.length} active hour${a.activity.length === 1 ? '' : 's'})</h4><div class="act">${act}</div></div>
    <div class="d-sec"><h4>When it was called (latest ${a.call_log.length})</h4><div class="calls">${calls || '<span class="muted">No calls recorded.</span>'}</div></div>`);
}
$('#d-body').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-act]');
  if (!b) return;
  const ip = b.dataset.ip;
  if (b.dataset.act === 'filter') setFilter(`ip:${ip}`);
  if (b.dataset.act === 'address') openAddress(ip);
  if (b.dataset.act === 'resolve') {
    b.disabled = true;
    b.textContent = 'Looking up…';
    const r = await api('/api/resolve', { ip }).catch(() => ({}));
    toast(r.name ? `Name: ${r.name}` : 'No name is registered for this address.');
    openAddress(ip);
  }
});

// ---------------------------------------------------------------- addresses
const A = { sort: 'last_seen', order: 'desc', limit: 200 };
async function loadAddresses(reset) {
  if (reset) A.limit = 200;
  const p = new URLSearchParams({
    q: $('#a-q').value.trim(), scope: $('#a-scope').value, country: $('#a-cc').value,
    sort: A.sort, order: A.order, limit: A.limit,
  });
  let d;
  try { d = await api(`/api/addresses?${p}`); } catch { return; }
  $('#nav-addr').textContent = d.all ? fmtNum(d.all) : '';
  const sel = $('#a-cc'), cur = sel.value;
  if (sel.options.length - 1 !== d.countries.length) {
    sel.length = 1;
    d.countries.map((c) => [countryName(c), c]).sort().forEach(([n, c]) => addOption(sel, c, n));
    sel.value = cur;
  }
  $$('#a-table th').forEach((th) => {
    th.classList.toggle('sorted', th.dataset.sort === A.sort);
    th.classList.toggle('asc', th.dataset.sort === A.sort && A.order === 'asc');
  });
  $('#a-table tbody').innerHTML = d.rows.map((a) => `<tr data-ip="${esc(a.ip)}">
    <td><div class="cc">${flag(a.country || (a.scope === 'public' ? 'ZZ' : ''), a.ip)}<span>${esc(a.country ? countryName(a.country) : SCOPES[a.scope] || '')}</span></div></td>
    <td class="mono">${esc(a.ip)}</td>
    <td title="${esc(a.hostnames.join(', '))}">${esc(a.hostnames[a.hostnames.length - 1] || '')}${a.hostnames.length > 1 ? ` <span class="dim">+${a.hostnames.length - 1}</span>` : ''}</td>
    <td title="${esc(a.org)}">${esc(a.org)}</td>
    <td>${a.services.slice(-3).map((s) => `<span class="chip">${esc(s)}</span>`).join(' ')}</td>
    <td title="${esc(a.procs.join(', '))}">${esc(a.procs.slice(-2).join(', '))}</td>
    <td class="num">${fmtNum(a.calls)}</td>
    <td class="num">${a.bytes_in + a.bytes_out ? fmtBytes(a.bytes_in + a.bytes_out) : '<span class="dim">–</span>'}</td>
    <td title="${esc(fmtDate(a.last_seen))}">${esc(fmtAgo(a.last_seen))}</td>
    <td>${esc(fmtDate(a.first_seen))}</td></tr>`).join('');
  $('#a-empty').hidden = d.rows.length > 0;
  $('#a-empty').textContent = d.all ? 'No saved address matches this search.' : 'No addresses saved yet. They appear here as soon as traffic is seen.';
  $('#a-more').hidden = d.rows.length >= d.total;
  $('#a-count').textContent = `${fmtNum(d.total)} of ${fmtNum(d.all)} saved addresses · click a row to see when it was called`;
}
$('#a-q').addEventListener('input', debounce(() => loadAddresses(true), 200));
$('#a-scope').addEventListener('change', () => loadAddresses(true));
$('#a-cc').addEventListener('change', () => loadAddresses(true));
$('#a-more').addEventListener('click', () => { A.limit += 300; loadAddresses(); });
$('#a-table thead').addEventListener('click', (e) => {
  const th = e.target.closest('th[data-sort]');
  if (!th) return;
  if (A.sort === th.dataset.sort) A.order = A.order === 'asc' ? 'desc' : 'asc';
  else { A.sort = th.dataset.sort; A.order = ['ip', 'country', 'org'].includes(A.sort) ? 'asc' : 'desc'; }
  loadAddresses(true);
});
$('#a-table tbody').addEventListener('click', (e) => {
  const tr = e.target.closest('tr');
  if (tr) openAddress(tr.dataset.ip);
});
$$('[data-export]').forEach((b) => b.addEventListener('click', async () => {
  const [what, format] = b.dataset.export.split(':');
  try {
    const r = await api('/api/export', { what, format });
    toast(`Saved ${fmtNum(r.rows)} rows to ${r.path}`, 8000);
  } catch (err) { toast(`Export failed: ${err.message}`); }
}));

// ---------------------------------------------------------------- charts
const charts = {};   // element id -> { pts, opts }
function niceStep(max, bytes) {
  const raw = (max || 1) / 4;
  const base = 1000;
  const unit = raw < 1 ? 1 : base ** Math.floor(Math.log(raw) / Math.log(base));
  const m = raw / unit;
  const pick = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000].find((x) => x >= m) || 1000;
  return Math.max(1, pick * unit);
}
function lineChart(id, pts, opts) {
  charts[id] = { pts, opts };
  const el = $(`#${id}`);
  if (el.classList.contains('as-table')) {
    const rows = pts.slice().reverse().map((p) => `<tr><td>${esc(opts.fmtX(p.t, true))}</td><td>${opts.fmtY(p.a)}</td><td>${opts.fmtY(p.b)}</td></tr>`).join('');
    el.innerHTML = `<table class="mini-table"><thead><tr><th>Time</th><th>Received</th><th>Sent</th></tr></thead><tbody>${rows}</tbody></table>`;
    return;
  }
  const W = el.clientWidth, H = el.clientHeight;
  if (!W || !H) return;
  if (!pts.length) { el.innerHTML = '<div class="none">No data in this period yet.</div>'; return; }
  const m = { l: 62, r: 14, t: 10, b: 22 };
  const iw = W - m.l - m.r, ih = H - m.t - m.b;
  const max = Math.max(1, ...pts.map((p) => Math.max(p.a, p.b)));
  const step = niceStep(max, true);
  const top = Math.ceil(max / step) * step;
  const x = (i) => m.l + (pts.length > 1 ? (i / (pts.length - 1)) * iw : iw / 2);
  const y = (v) => m.t + ih - (v / top) * ih;
  let g = '';
  for (let v = 0; v <= top + 0.5; v += step) {
    g += `<line class="${v ? 'grid' : 'base'}" x1="${m.l}" x2="${W - m.r}" y1="${y(v)}" y2="${y(v)}"/>`
      + `<text x="${m.l - 8}" y="${y(v) + 4}" text-anchor="end">${esc(opts.fmtY(v))}</text>`;
  }
  const nx = Math.max(2, Math.min(7, Math.floor(iw / 110)));
  for (let k = 0; k <= nx; k++) {
    const i = Math.round((k / nx) * (pts.length - 1));
    const anchor = k === 0 ? 'start' : k === nx ? 'end' : 'middle';
    g += `<text x="${x(i)}" y="${H - 5}" text-anchor="${anchor}">${esc(opts.fmtX(pts[i].t))}</text>`;
  }
  const path = (key) => pts.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(p[key]).toFixed(1)}`).join('');
  const area = (key) => `${path(key)}L${x(pts.length - 1).toFixed(1)},${y(0)}L${x(0).toFixed(1)},${y(0)}Z`;
  el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(opts.label)}">${g}
    <path class="area a-in" d="${area('a')}"/><path class="area a-out" d="${area('b')}"/>
    <path class="line l-in" d="${path('a')}"/><path class="line l-out" d="${path('b')}"/>
    <g class="hover" visibility="hidden"><line class="cross" y1="${m.t}" y2="${m.t + ih}"/>
    <circle class="dot d-in" r="5"/><circle class="dot d-out" r="5"/></g>
    <rect x="${m.l}" y="${m.t}" width="${iw}" height="${ih}" fill="transparent"/></svg>`;
  const hover = $('.hover', el), [dotA, dotB] = $$('circle', hover), cross = $('line', hover);
  const rect = $('rect', el);
  rect.addEventListener('mousemove', (e) => {
    const box = rect.getBoundingClientRect();
    const i = Math.max(0, Math.min(pts.length - 1, Math.round(((e.clientX - box.left) / box.width) * (pts.length - 1))));
    const p = pts[i];
    hover.setAttribute('visibility', 'visible');
    cross.setAttribute('x1', x(i)); cross.setAttribute('x2', x(i));
    dotA.setAttribute('cx', x(i)); dotA.setAttribute('cy', y(p.a));
    dotB.setAttribute('cx', x(i)); dotB.setAttribute('cy', y(p.b));
    showTip(`<b>${esc(opts.fmtX(p.t, true))}</b><div><i class="sw in"></i>Received ${esc(opts.fmtY(p.a))}</div><div><i class="sw out"></i>Sent ${esc(opts.fmtY(p.b))}</div>`, e.clientX, e.clientY);
  });
  rect.addEventListener('mouseleave', () => { hover.setAttribute('visibility', 'hidden'); hideTip(); });
}
$$('[data-table]').forEach((b) => b.addEventListener('click', () => {
  const id = b.dataset.table, el = $(`#${id}`);
  b.textContent = el.classList.toggle('as-table') ? 'Chart' : 'Table';
  if (charts[id]) lineChart(id, charts[id].pts, charts[id].opts);
}));
new ResizeObserver(debounce(() => {
  if (app.tab !== 'stats') return;
  for (const [id, c] of Object.entries(charts)) lineChart(id, c.pts, c.opts);
}, 80)).observe($('#tab-stats'));

/** Horizontal bars, one row per item, split into received (blue) and sent (orange). */
function barList(id, items, unitWord) {
  const el = $(`#${id}`);
  if (!items.length) { el.innerHTML = '<div class="none">Nothing in this period yet.</div>'; return; }
  const useBytes = items.some((it) => it.in + it.out > 0);
  const val = (it) => (useBytes ? it.in + it.out : it.count);
  const max = Math.max(1, ...items.map(val));
  el.innerHTML = `<div class="bars">${items.map((it) => {
    const tipHtml = `<b>${esc(it.title)}</b>` + (useBytes
      ? `<div><i class="sw in"></i>Received ${fmtBytes(it.in)}</div><div><i class="sw out"></i>Sent ${fmtBytes(it.out)}</div>`
      : '') + `<div>${fmtNum(it.count)} ${esc(unitWord)}</div>`;
    const segs = useBytes
      ? (it.in ? `<i class="seg-in" style="width:${(it.in / max) * 100}%"></i>` : '')
        + (it.out ? `<i class="seg-out" style="width:${(it.out / max) * 100}%"></i>` : '')
      : `<i class="seg-in" style="width:${(it.count / max) * 100}%"></i>`;
    return `<div class="bar-row${it.click ? ' click' : ''}" ${it.click ? `data-click="${esc(it.click)}"` : ''} data-tip="${esc(tipHtml)}">
      <div class="name">${it.icon || ''}<span>${esc(it.title)}</span></div>
      <div class="track">${segs}</div>
      <div class="val">${useBytes ? fmtBytes(val(it)) : fmtNum(val(it))}</div></div>`;
  }).join('')}</div>`;
}
$('#tab-stats').addEventListener('click', (e) => {
  const row = e.target.closest('[data-click]');
  if (!row) return;
  const [kind, value] = row.dataset.click.split('=');
  if (kind === 'ip') openAddress(value);
  if (kind === 'cc') { showTab('addresses'); $('#a-cc').value = value; loadAddresses(true); }
});

// ---------------------------------------------------------------- statistics
const S = { range: '24h' };
function drawLive() {
  if (app.tab !== 'stats') return;
  const pts = app.rates.map((r) => ({ t: r[0], a: r[1], b: r[2] }));
  lineChart('c-live', pts, {
    label: 'Speed right now', fmtY: fmtRate,
    fmtX: (t) => fmtClock(t, false),
  });
}
async function loadStats() {
  let d;
  try { d = await api(`/api/stats?range=${S.range}&iface=${encodeURIComponent($('#s-if').value)}`); } catch { return; }
  if (app.tab !== 'stats') return;
  const t = d.totals;
  const full = t.bytes_in + t.bytes_out > 0 || app.capture.full;
  const tile = (label, value, note) => `<div class="tile"><div class="label">${esc(label)}</div><div class="value">${esc(value)}</div><div class="note">${esc(note)}</div></div>`;
  const rangeWord = { '1h': 'in the last hour', '24h': 'in the last 24 hours', '7d': 'in the last 7 days', '30d': 'in the last 30 days', all: 'since recording began' }[d.range];
  $('#s-tiles').innerHTML = [
    tile('Received', full ? fmtBytes(t.bytes_in) : '–', full ? `total ${rangeWord}` : 'needs full capture'),
    tile('Sent', full ? fmtBytes(t.bytes_out) : '–', full ? `total ${rangeWord}` : 'needs full capture'),
    tile('Packets', fmtNum(t.pkts_in + t.pkts_out), `${fmtNum(t.pkts_in)} in · ${fmtNum(t.pkts_out)} out`),
    tile('Addresses contacted', fmtNum(t.addresses), `${fmtNum(t.new_addresses)} never seen before`),
    tile('Countries', fmtNum(t.countries), 'by where addresses are registered'),
    tile('Calls', fmtNum(t.calls), 'separate connections'),
  ].join('');
  const stepWord = d.step >= 86400 ? 'day' : d.step >= 3600 ? `${d.step / 3600} hours` : d.step > 60 ? `${d.step / 60} minutes` : 'minute';
  $('#c-series-sub').textContent = `amount of data in each ${stepWord}, ${rangeWord}`;
  const long = d.until - d.since > 86400 * 1.5;
  lineChart('c-series', d.series.map((r) => ({ t: r[0], a: r[1], b: r[2] })), {
    label: 'Data over time', fmtY: fmtBytes,
    fmtX: (ts, full2) => (full2 ? fmtDate(ts) : long ? fmtDate(ts, false) : fmtClock(ts, false).slice(0, 5)),
  });
  const g = (rows, fn) => rows.map((r) => ({ in: r[1] || 0, out: r[2] || 0, count: r[3] || 0, ...fn(r[0]) }));
  barList('c-countries', g(d.countries, (cc) => ({
    title: cc === '' ? 'Local network' : cc === 'ZZ' ? 'Unknown country' : countryName(cc),
    icon: flag(cc), click: cc && cc !== 'ZZ' ? `cc=${cc}` : '',
  })), 'packets');
  barList('c-services', g(d.services, (s) => ({ title: s || 'Other' })), 'packets');
  barList('c-procs', g(d.procs, (s) => ({ title: s || 'Unknown program' })), 'packets');
  barList('c-ifaces', g(d.ifaces, (s) => ({ title: s })), 'packets');
  barList('c-transports', g(d.transports, (s) => ({ title: s || 'Other' })), 'packets');
  barList('c-addresses', d.addresses.map((a) => ({
    in: a.bytes_in || 0, out: a.bytes_out || 0, count: a.calls,
    title: (a.hostnames && a.hostnames[a.hostnames.length - 1]) || a.ip,
    icon: flag(a.country || (a.scope === 'public' ? 'ZZ' : ''), a.ip), click: `ip=${a.ip}`,
  })), 'calls');
}
$('#s-range').addEventListener('click', (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  S.range = b.dataset.range;
  $$('#s-range button').forEach((x) => x.classList.toggle('on', x === b));
  loadStats();
});
$('#s-if').addEventListener('change', loadStats);

// ---------------------------------------------------------------- interfaces
function sparkline(history) {
  if (history.length < 2) return '';
  const W = 300, H = 44, max = Math.max(1000, ...history.flat());
  const line = (k) => history.map((h, i) => `${i ? 'L' : 'M'}${((i / (history.length - 1)) * W).toFixed(1)},${(H - 2 - (h[k] / max) * (H - 6)).toFixed(1)}`).join('');
  return `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none"><path d="${line(0)}" fill="none" stroke="var(--series-in)" stroke-width="2" vector-effect="non-scaling-stroke"/><path d="${line(1)}" fill="none" stroke="var(--series-out)" stroke-width="2" vector-effect="non-scaling-stroke"/></svg>`;
}
async function loadIfaces() {
  let d;
  try { d = await api('/api/interfaces'); } catch { return; }
  if (app.tab !== 'ifaces' || $('#if-grid').matches(':focus-within')) return;
  const ignored = new Set(d.ignored);
  d.interfaces.sort((a, b) => (b.default - a.default) || (b.up - a.up) || a.name.localeCompare(b.name));
  $('#if-grid').innerHTML = d.interfaces.map((i) => `<div class="if-card${i.up ? '' : ' down'}">
    <div class="if-head"><h3>${esc(i.name)}</h3><span class="tag">${esc(i.kind)}</span>
      <span class="tag ${i.up ? 'up' : ''}"><i></i>${i.up ? 'Connected' : 'Not connected'}</span>
      ${i.default ? '<span class="tag accent" title="Internet traffic leaves through this interface">Internet route</span>' : ''}</div>
    <div class="if-rates" title="Speed right now, measured by the system">
      <span><svg class="ic-in"><use href="#i-down"/></svg>${fmtRate(i.rx_rate)}</span>
      <span><svg class="ic-out"><use href="#i-up"/></svg>${fmtRate(i.tx_rate)}</span></div>
    <div class="spark" title="Last minute">${sparkline(i.history)}</div>
    ${kv([
      ['IPv4', esc(i.ipv4.join(', '))],
      ['IPv6', esc(i.ipv6.join(', '))],
      ['Hardware ID', i.mac ? `<span class="mono">${esc(i.mac)}</span>` : ''],
      ['Link speed', i.speed ? `${fmtNum(i.speed)} Mbit/s` : ''],
      ['Max packet', i.mtu ? `${i.mtu.toLocaleString('en-US')} bytes` : ''],
      ['Total since boot', `${fmtBytes(i.rx_bytes)} received · ${fmtBytes(i.tx_bytes)} sent`],
      ['Problems', i.errors + i.drops ? `${fmtNum(i.errors)} errors · ${fmtNum(i.drops)} dropped` : ''],
    ])}
    <div class="if-foot">
      <label class="check"><input type="checkbox" data-monitor="${esc(i.name)}" ${ignored.has(i.name) ? '' : 'checked'}> Record traffic on this interface</label>
      <div class="top-fill"></div>
      <button class="btn small" data-show="${esc(i.name)}">Show traffic</button>
    </div></div>`).join('');
  for (const i of d.interfaces) seen.if.add(i.name);
  syncIfaceOptions();
}
$('#if-grid').addEventListener('change', async (e) => {
  const box = e.target.closest('[data-monitor]');
  if (!box) return;
  const ignored = new Set(app.settings.ignored_ifaces || []);
  if (box.checked) ignored.delete(box.dataset.monitor); else ignored.add(box.dataset.monitor);
  const r = await api('/api/settings', { ignored_ifaces: [...ignored] });
  app.settings = r.settings;
  box.blur();
  toast(box.checked ? `Recording ${box.dataset.monitor}` : `No longer recording ${box.dataset.monitor}`);
});
$('#if-grid').addEventListener('click', (e) => {
  const b = e.target.closest('[data-show]');
  if (!b) return;
  setFilter('');
  if (!$$('option', $('#f-if')).some((o) => o.value === b.dataset.show)) addOption($('#f-if'), b.dataset.show, b.dataset.show);
  $('#f-if').value = b.dataset.show;
  compileFilter();
});

// ---------------------------------------------------------------- capture state
function applyCapture(c, paused) {
  app.capture = c;
  app.paused = paused;
  const pill = $('#cap-pill');
  pill.className = `pill ${paused ? 'paused' : c.full ? 'live' : 'limited'}`;
  $('span', pill).textContent = paused ? 'Paused' : c.full ? 'Recording · full capture' : c.label;
  $('#btn-pause').textContent = paused ? 'Resume' : 'Pause';
  const limited = c.mode === 'connections';
  $('#banner').hidden = !limited;
  if (limited) {
    $('#banner-text').textContent = 'Connections are listed, but sizes and packet details need permission to capture packets. '
      + (c.can_elevate ? 'You will be asked for your password.' : 'Install Wireshark’s dumpcap and join the "wireshark" group, or start the app with sudo.')
      + (c.message ? ` (${c.message})` : '');
    $('#btn-elevate').hidden = !c.can_elevate;
  }
}
$('#btn-pause').addEventListener('click', async () => {
  const r = await api('/api/capture', { action: app.paused ? 'resume' : 'pause' });
  applyCapture(r.capture, r.paused);
});
$('#btn-elevate').addEventListener('click', async (e) => {
  e.target.disabled = true;
  e.target.textContent = 'Waiting for permission…';
  try {
    const r = await api('/api/capture', { action: 'elevate' });
    applyCapture(r.capture, app.paused);
    toast(r.ok ? 'Full capture is on.' : (r.capture.message || 'Permission was not granted.'));
  } catch (err) { toast(err.message); }
  e.target.disabled = false;
  e.target.textContent = 'Enable full capture';
});

function onTick(t) {
  applyCapture(t.capture, t.paused);
  $('#rate-in').textContent = fmtRate(t.rate[1]);
  $('#rate-out').textContent = fmtRate(t.rate[2]);
  const last = app.rates[app.rates.length - 1];
  if (!last || t.rate[0] > last[0]) {
    app.rates.push(t.rate);
    if (app.rates.length > 300) app.rates.shift();
    if (!$('#c-live').matches(':hover')) drawLive();
  }
}

let stream;
function connect() {
  stream = new EventSource(`/api/stream?cursor=${T.cursor}`);
  stream.addEventListener('packets', (e) => onPackets(JSON.parse(e.data)));
  stream.addEventListener('tick', (e) => onTick(JSON.parse(e.data)));
  stream.onerror = () => {
    stream.close();
    const pill = $('#cap-pill');
    pill.className = 'pill';
    $('span', pill).textContent = 'Reconnecting…';
    setTimeout(connect, 1500);
  };
}

// ---------------------------------------------------------------- settings, theme
function applyTheme(t) {
  if (t) document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
}
let theme = null;
try { theme = localStorage.getItem('ni-theme'); } catch { /* storage unavailable */ }
applyTheme(theme);
$('#btn-theme').addEventListener('click', () => {
  const dark = theme ? theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  theme = dark ? 'light' : 'dark';
  applyTheme(theme);
  try { localStorage.setItem('ni-theme', theme); } catch { /* ignore */ }
});

const dlg = $('#settings');
$('#open-settings').addEventListener('click', () => {
  $('#set-retention').value = String(app.settings.retention_days ?? 30);
  const clear = $('#set-clear');
  clear.textContent = 'Delete all saved data…';
  delete clear.dataset.armed;
  dlg.showModal();
});
$('#set-retention').addEventListener('change', async (e) => {
  const r = await api('/api/settings', { retention_days: Number(e.target.value) });
  app.settings = r.settings;
  toast('Saved.');
});
$('#set-clear').addEventListener('click', async (e) => {
  const b = e.target;
  if (!b.dataset.armed) {
    b.dataset.armed = '1';
    b.textContent = 'Click again to delete every saved address and statistic';
    return;
  }
  await api('/api/clear', { what: 'saved' });
  T.rows = []; T.view = []; T.skipped = 0;
  dlg.close();
  toast('All saved data was deleted.');
  showTab(app.tab);
});
$('#set-quit').addEventListener('click', async () => {
  await api('/api/quit', {}).catch(() => {});
  document.body.innerHTML = '<div class="empty">Network Inspector has stopped. You can close this tab.</div>';
});

// ---------------------------------------------------------------- start
async function start() {
  const s = await api('/api/state');
  app.countries = s.countries;
  app.settings = s.settings;
  app.rates = s.live.rates;
  $('#set-path').textContent = s.data_path;
  $('#set-version').textContent = s.version;
  $('#set-quit-row').hidden = !s.can_quit;
  for (const i of s.interfaces) seen.if.add(i.name);
  syncIfaceOptions();
  applyCapture(s.capture, s.live.paused);
  connect();
  loadAddresses(true);
  setInterval(() => {
    if (document.hidden) return;
    if (app.tab === 'ifaces') loadIfaces();
  }, 1000);
  setInterval(() => {
    if (document.hidden) return;
    if (app.tab === 'stats') loadStats();
    if (app.tab === 'addresses' && drawer.hidden) loadAddresses();
  }, 5000);
}
start().catch((err) => {
  document.body.innerHTML = `<div class="empty">Could not start: ${esc(err.message)}</div>`;
});
