// Small page helpers shared by every screen.
//
// SAFETY: host names, paths, program names and labels come from the network
// or from the user. They must pass through esc() before being placed in HTML.

import { app, countryName } from './state.js';

export const $ = (selector, root = document) => root.querySelector(selector);
export const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
/** Make any value safe to put inside HTML text or an attribute. */
export const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ESCAPES[c]);

export const icon = (name, cls = '') =>
  `<svg aria-hidden="true"${cls ? ` class="${cls}"` : ''}><use href="#i-${name}"/></svg>`;

export function debounce(fn, ms) {
  let timer;
  return (...args) => { clearTimeout(timer); timer = setTimeout(() => fn(...args), ms); };
}

export function addOption(select, value, label) {
  const option = document.createElement('option');
  option.value = value;
  option.textContent = label;
  select.append(option);
}

// ---------------------------------------------------------------- flags
const isMulticast = (ip) => /^(22[4-9]|23\d)\.|^255\.255\.255\.255$|^ff/i.test(ip);

/**
 * The picture shown next to a remote address: its country flag, or a stand-in
 * icon. `cc` is a country code, "ZZ" (internet, country unknown) or ""
 * (not on the internet).
 */
export function flag(cc, ip = '') {
  if (/^[A-Z]{2}$/.test(cc || '') && cc !== 'ZZ') {
    const name = esc(countryName(cc));
    return `<img class="flag" src="flags/${cc.toLowerCase()}.svg" alt="${name}" title="${name}">`;
  }
  if (cc === 'ZZ') return `<span class="flag-ic" title="Internet address, country unknown">${icon('globe')}</span>`;
  if (isMulticast(ip)) return `<span class="flag-ic" title="Broadcast to a group of devices">${icon('cast')}</span>`;
  return `<span class="flag-ic" title="Local network">${icon('lan')}</span>`;
}

/**
 * The logo of the company that owns a network, or an empty box of the same
 * size so the names beside it stay in line. Decoration only: the owner's name
 * is always written next to it. `asn` is the network's number.
 */
export function logo(asn) {
  const slug = app.logos[asn];
  if (!/^[a-z0-9-]+$/.test(slug || '')) return '<span class="logo"></span>';
  return `<svg class="logo" aria-hidden="true"><use href="logos.svg#lg-${slug}"/></svg>`;
}

export const deviceIcon = `<span class="flag-ic" title="This computer">${icon('device')}</span>`;

/** Country code to use for flag() given a saved address record. */
export const flagCode = (address) =>
  address.country || (address.scope === 'public' ? 'ZZ' : '');

// ---------------------------------------------------------------- small widgets
/** A definition list from [label, html] pairs; empty values are left out. */
export const kv = (pairs) => `<dl class="kv">${pairs
  .filter((pair) => pair && pair[1] !== '' && pair[1] != null)
  .map(([label, html]) => `<dt>${esc(label)}</dt><dd>${html}</dd>`).join('')}</dl>`;

/** A protocol name as a chip. The same name always gets the same colour. */
export function svcChip(name) {
  let sum = 0;
  for (const ch of String(name)) sum = (sum * 31 + ch.codePointAt(0)) % 9973;
  return `<span class="chip" data-k="${sum % 6}">${esc(name)}</span>`;
}

export const chips = (list) => (list && list.length
  ? `<div class="chips">${list.map((x) => `<span class="chip">${esc(x)}</span>`).join('')}</div>`
  : '');

let toastTimer;
/** A short message at the bottom of the window. */
export function toast(message, ms = 4000) {
  const el = $('#toast');
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, ms);
}

/** Tell screen-reader users something changed, without showing it. */
export function announce(message) {
  $('#announce').textContent = message;
}

// ---------------------------------------------------------------- tooltip
const tip = $('#tip');

export function showTip(html, x, y) {
  tip.innerHTML = html;
  tip.hidden = false;
  const box = tip.getBoundingClientRect();
  tip.style.left = `${Math.max(6, Math.min(x + 14, innerWidth - box.width - 8))}px`;
  tip.style.top = `${Math.max(6, Math.min(y + 14, innerHeight - box.height - 8))}px`;
}

export const hideTip = () => { tip.hidden = true; };

// Any element with data-tip="<html>" gets a tooltip. The attribute value is
// built from esc()-ed pieces by our own code.
document.addEventListener('mousemove', (event) => {
  const el = event.target.closest?.('[data-tip]');
  if (el) showTip(el.dataset.tip, event.clientX, event.clientY);
  else if (!event.target.closest?.('.chart')) hideTip();
});

// ---------------------------------------------------------------- tables
/**
 * Update a <tbody> to show `items`, reusing the existing <tr> elements.
 *
 * Rows are matched by key, changed only when their HTML differs, and moved
 * (not rebuilt) into the new order. That keeps hover, focus and scrolling
 * steady in tables that refresh every second.
 */
export function syncRows(tbody, items, keyOf, htmlOf) {
  const existing = tbody._rows || (tbody._rows = new Map());
  const wanted = new Set();
  let position = tbody.firstElementChild;
  for (const item of items) {
    const key = String(keyOf(item));
    wanted.add(key);
    let tr = existing.get(key);
    if (!tr) {
      tr = document.createElement('tr');
      tr.dataset.key = key;
      tr.tabIndex = 0;                      // rows open details, so make them reachable
      existing.set(key, tr);
    }
    const html = htmlOf(item);
    if (tr._html !== html) { tr.innerHTML = html; tr._html = html; }
    if (tr === position) position = position.nextElementSibling;
    else tbody.insertBefore(tr, position);
  }
  for (const [key, tr] of existing) {
    if (!wanted.has(key)) { tr.remove(); existing.delete(key); }
  }
}

/**
 * Wire up sortable column headers (a <button data-sort> inside each <th>).
 * The first click sorts ascending, a repeat flips it. aria-sort lives on the
 * <th> of the sorted column only.
 */
export function sortableHeaders(table, onSort, descendingFirst = []) {
  table.tHead.addEventListener('click', (event) => {
    const button = event.target.closest('button[data-sort]');
    if (!button) return;
    const th = button.closest('th');
    const current = th.getAttribute('aria-sort');
    let direction = descendingFirst.includes(button.dataset.sort) ? 'descending' : 'ascending';
    if (current) direction = current === 'ascending' ? 'descending' : 'ascending';
    for (const header of table.tHead.rows[0].cells) header.removeAttribute('aria-sort');
    th.setAttribute('aria-sort', direction);
    onSort(button.dataset.sort, direction);
    announce(`Sorted by ${button.textContent.trim()}, ${direction}`);
  });
  // Enter on a focused row behaves like a click.
  table.tBodies[0].addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && event.target.tagName === 'TR') event.target.click();
  });
}
