// The details panel on the right. It shows either one packet or one saved
// address. It is a non-modal <dialog>: the rest of the page stays usable.

import { $, $$, esc, flag, flagCode, kv, chips, toast } from './dom.js';
import { fmtBytes, fmtNum, fmtClock, fmtDate, fmtAgo, fmtDuration, hexDump, hexSpans } from './format.js';
import { on, emit, countryName, SCOPES } from './state.js';
import { api } from './api.js';

const panel = $('#drawer');
const usePopover = typeof panel.showPopover === 'function';
const isOpen = () => (usePopover ? panel.matches(':popover-open') : panel.open);

function show(title, html) {
  $('#d-title').textContent = title;
  $('#d-body').innerHTML = html;
  $('#d-body').scrollTop = 0;
  if (isOpen()) return;
  if (usePopover) panel.showPopover(); else panel.show();
}

export function closeDetails() {
  if (!isOpen()) return;
  if (usePopover) panel.hidePopover(); else panel.close();
  emit('details-closed');
}

// ---------------------------------------------------------------- shared pieces
function hero(ip, cc, name, subtitle) {
  return `<div class="d-hero">${flag(cc, ip)}<div><b>${esc(name || ip)}</b><span class="muted">${esc(subtitle)}</span></div></div>`;
}

function addressFacts(a) {
  return kv([
    ['Address', `<span class="mono">${esc(a.ip)}</span>`],
    ['Label', esc(a.label)],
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

const filterButton = (label, filter) =>
  `<button type="button" class="btn small" data-filter="${esc(filter)}">${esc(label)}</button>`;

// ---------------------------------------------------------------- a packet
const DIRECTION_TEXT = {
  out: 'Request (sent by this computer)',
  in: 'Response (received by this computer)',
  local: 'Local (inside this computer)',
};

// ---------------------------------------------------------------- inside a packet
/** One layer of the packet as a list of its fields. */
function layerHtml(layer) {
  const fields = layer.fields.map((f) => {
    const body = `<span class="f-name">${esc(f.name)}</span><span class="f-val">${esc(f.value)}</span>${
      f.note ? `<span class="f-note">${esc(f.note)}</span>` : ''}`;
    // Fields with bytes are buttons: pressing one lights up its bytes below.
    return f.end > f.start
      ? `<button type="button" class="field" data-bytes="${f.start}-${f.end}" aria-pressed="false">${body}</button>`
      : `<div class="field">${body}</div>`;
  }).join('');
  return `<details class="layer" open><summary><b>${esc(layer.name)}</b><span>${esc(layer.title)}</span></summary>
    <p class="muted">${esc(layer.about)}</p><div class="fields">${fields}</div></details>`;
}

function anatomyHtml(p) {
  if (!p.layers?.length) return '';
  return `<div class="d-sec"><h3>Inside this packet</h3>
    <p class="muted">Outermost layer first. Press a field to light up its bytes in the box below.</p>
    ${p.layers.map(layerHtml).join('')}</div>`;
}

/**
 * Light up bytes [start, end) in the hex box. Uses the CSS Custom Highlight
 * API (no extra elements); where that is missing, wraps the text in <mark>.
 */
function highlightBytes(start, end) {
  const box = $('#d-hex');
  if (!box) return;
  const text = box.dataset.text, total = Number(box.dataset.bytes);
  const spans = start < end ? hexSpans(start, end, total) : [];
  if (globalThis.CSS?.highlights && globalThis.Highlight) {
    CSS.highlights.delete('packet-field');
    const node = box.firstChild;
    if (!spans.length || !node) return;
    const ranges = spans.map(([from, to]) => {
      const range = new Range();
      range.setStart(node, Math.min(from, text.length));
      range.setEnd(node, Math.min(to, text.length));
      return range;
    });
    CSS.highlights.set('packet-field', new Highlight(...ranges));
  } else {
    let html = '', at = 0;
    for (const [from, to] of spans) {
      html += `${esc(text.slice(at, from))}<mark>${esc(text.slice(from, to))}</mark>`;
      at = to;
    }
    box.innerHTML = html + esc(text.slice(at));
  }
  if (spans.length) {
    const lineHeight = box.scrollHeight / Math.max(1, Math.ceil(total / 16));
    const top = Math.floor(start / 16) * lineHeight;
    if (top < box.scrollTop || top > box.scrollTop + box.clientHeight - lineHeight) box.scrollTop = top;
  }
}

function pressField(button) {
  const wasPressed = button.getAttribute('aria-pressed') === 'true';
  for (const other of $$('.field[aria-pressed="true"]', panel)) other.setAttribute('aria-pressed', 'false');
  if (wasPressed) { highlightBytes(0, 0); return; }
  button.setAttribute('aria-pressed', 'true');
  const [start, end] = button.dataset.bytes.split('-').map(Number);
  highlightBytes(start, end);
}

async function openPacket(id) {
  let p;
  try { p = await api(`/api/packet?id=${id}`); } catch (err) { toast(err.message); return; }
  const saved = p.address;                       // null until the address is saved
  globalThis.CSS?.highlights?.delete('packet-field');
  const where = p.dir === 'in' ? p.src_geo : p.dst_geo;
  const subtitle = p.dir === 'local' ? 'Traffic inside this computer'
    : p.lab ? 'Practice traffic from a lesson (made up, never saved)'
      : [where.country_name || SCOPES[where.scope] || '', where.org].filter(Boolean).join(' · ');

  const filters = [filterButton('Only this address', `ip:${p.rip}`)];
  if (p.proc) filters.push(filterButton(`Only ${p.proc}`, `proc:${p.proc}`));
  if (p.svc) filters.push(filterButton(`Only ${p.svc}`, `proto:${p.svc.toLowerCase()}`));
  if (p.cc && p.cc !== 'ZZ') filters.push(filterButton(`Only ${countryName(p.cc)}`, `country:${p.cc}`));

  show('Packet details', `
    ${hero(p.rip, p.dir === 'local' ? '' : p.cc, p.label || p.host, subtitle)}
    <div class="d-sec"><h3>Filter the list</h3><div class="d-actions">${filters.join('')}</div></div>
    <div class="d-sec"><h3>This packet</h3>${kv([
      ['Time', esc(`${fmtDate(p.ts, false)}, ${fmtClock(p.ts)}`)],
      ['Direction', esc(DIRECTION_TEXT[p.dir])],
      ['From', `<span class="mono">${esc(p.src)}${p.sp ? `:${p.sp}` : ''}</span>`],
      ['To', `<span class="mono">${esc(p.dst)}${p.dp ? `:${p.dp}` : ''}</span>`],
      ['Protocol', esc(p.svc === p.tr ? p.tr : `${p.svc} over ${p.tr}`)],
      ['Size', p.len ? `${fmtBytes(p.len)} <span class="dim">(${p.len} bytes)</span>` : 'not measured in limited mode'],
      ['Program', esc(p.proc)],
      ['Interface', esc(p.if)],
      ['Details', esc(p.info)],
    ])}</div>
    ${saved ? `<div class="d-sec"><h3>The other end</h3>${addressFacts(saved)}
      <p><button type="button" class="link" data-address="${esc(p.rip)}">Label it, watch it, or see when it was called</button></p></div>` : ''}
    ${anatomyHtml(p)}
    ${p.hex ? `<div class="d-sec"><h3>${p.cut ? 'First bytes' : 'The bytes'} (kept in memory only, never saved)</h3>
      <div class="hex" id="d-hex" tabindex="0" data-bytes="${p.hex.length / 2}" data-text="${esc(hexDump(p.hex))}">${esc(hexDump(p.hex))}</div>
      <p class="muted">Left: position. Middle: each byte as two hex digits. Right: the same bytes as text.${
    p.layers?.length ? ' Positions count from the start of the network layer.' : ''}</p></div>` : ''}`);
  emit('packet-opened', p);
}

// ---------------------------------------------------------------- an address
function activityBars(activity) {
  const most = Math.max(1, ...activity.map((hour) => hour[1]));
  return activity.map(([start, calls, bytesIn, bytesOut]) => {
    const tip = `<b>${esc(fmtDate(start))}</b><div>${calls} call${calls === 1 ? '' : 's'} · ${fmtBytes(bytesIn + bytesOut)}</div>`;
    return `<i style="height:${Math.max(4, (calls / most) * 100)}%" data-tip="${esc(tip)}"></i>`;
  }).join('');
}

function callLog(calls) {
  if (!calls.length) return '<span class="muted">No calls recorded.</span>';
  return calls.map((c) => {
    const size = c.bytes_in + c.bytes_out;
    const facts = [
      c.service + (c.rport ? ` :${c.rport}` : ''),
      c.initiator === 'in' ? 'they called us' : 'we called them',
      `lasted ${fmtDuration(c.ended - c.started)}`,
      c.proc, c.host, c.iface,
    ].filter(Boolean).join(' · ');
    return `<div class="call">
      <span class="when">${esc(fmtDate(c.started, false))}, ${esc(fmtClock(c.started, false))}</span>
      <span>${size ? fmtBytes(size) : ''}</span>
      <span class="sub">${esc(facts)}</span></div>`;
  }).join('');
}

async function openAddress(ip) {
  let a;
  try { a = await api(`/api/address?ip=${encodeURIComponent(ip)}`); } catch (err) { toast(err.message); return; }
  const name = a.label || a.hostnames[a.hostnames.length - 1];
  const subtitle = [a.country_name || SCOPES[a.scope], a.org].filter(Boolean).join(' · ');
  const hours = a.activity.length;
  show('Address', `
    ${hero(a.ip, flagCode(a), name, subtitle)}
    <div class="d-actions">
      <button type="button" class="btn small" data-filter="ip:${esc(a.ip)}">Show live traffic</button>
      ${a.scope === 'public' ? `<button type="button" class="btn small" data-resolve="${esc(a.ip)}" title="Asks your DNS server for this address's name">Look up name</button>` : ''}
    </div>
    <form class="d-sec mark-form" data-ip="${esc(a.ip)}">
      <h3>Your notes</h3>
      <div class="row"><input type="text" name="label" maxlength="80" value="${esc(a.label)}" placeholder="Label, e.g. Home NAS" aria-label="Label for this address">
        <button class="btn small">Save</button></div>
      <label class="check"><input type="checkbox" name="watched" ${a.watched ? 'checked' : ''}> Watch this address (marks it with a star everywhere)</label>
    </form>
    <div class="d-sec"><h3>What we know</h3>${addressFacts(a)}</div>
    <div class="d-sec"><h3>Calls per hour (${hours} active hour${hours === 1 ? '' : 's'})</h3><div class="act">${activityBars(a.activity)}</div></div>
    <div class="d-sec"><h3>When it was called (latest ${a.call_log.length})</h3><div>${callLog(a.call_log)}</div></div>`);
}

async function saveMark(form) {
  const ip = form.dataset.ip;
  try {
    await api('/api/mark', { ip, label: form.elements.label.value, watched: form.elements.watched.checked });
  } catch (err) { toast(err.message); return; }
  toast('Saved. New traffic will show it.');
  emit('marks-changed');
  openAddress(ip);
}

async function lookUpName(button) {
  const ip = button.dataset.resolve;
  button.disabled = true;
  button.textContent = 'Looking up…';
  const result = await api('/api/resolve', { ip }).catch(() => ({}));
  toast(result.name ? `Name: ${result.name}` : 'No name is registered for this address.');
  openAddress(ip);
}

// ---------------------------------------------------------------- set-up
export function initDrawer() {
  $('#d-close').addEventListener('click', closeDetails);
  const body = $('#d-body');
  body.addEventListener('click', (event) => {
    const target = event.target.closest('[data-filter], [data-address], [data-resolve], .field[data-bytes]');
    if (!target) return;
    if (target.dataset.bytes) { pressField(target); return; }
    if (target.dataset.filter) emit('set-filter', target.dataset.filter);
    if (target.dataset.address) openAddress(target.dataset.address);
    if (target.dataset.resolve) lookUpName(target);
  });
  body.addEventListener('submit', (event) => {
    event.preventDefault();
    if (event.target.matches('.mark-form')) saveMark(event.target);
  });
  body.addEventListener('change', (event) => {
    if (event.target.name === 'watched') saveMark(event.target.form);
  });
  on('open-packet', openPacket);
  on('open-address', openAddress);
  on('data-cleared', closeDetails);
}
