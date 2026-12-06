// The Addresses screen: every unique address ever seen, searchable and
// sortable. Sorting and searching happen on the server (the list can be long).

import { $, $$, esc, icon, flag, flagCode, logo, toast, debounce, addOption, syncRows, sortableHeaders, svcChip } from './dom.js';
import { fmtBytes, fmtDate, fmtAgo, fmtNum } from './format.js';
import { app, on, emit, countryName, SCOPES } from './state.js';
import { api } from './api.js';

const PAGE = 200;
const state = { sortBy: 'last_seen', order: 'desc', limit: PAGE };

function rowHtml(a) {
  const names = a.hostnames;
  const name = a.label || names[names.length - 1] || '';
  const extra = a.label ? names[names.length - 1] || '' : names.length > 1 ? `+${names.length - 1} more` : '';
  const isNew = a.first_seen >= app.started;
  const marks = (a.watched ? icon('star', 'star') : '') + (isNew ? '<span class="badge">New</span>' : '');
  const dash = '<span class="dim">–</span>';
  return `<td><div class="cc">${flag(flagCode(a), a.ip)}<span>${esc(a.country ? countryName(a.country) : SCOPES[a.scope] || '')}</span></div></td>
    <td class="mono">${esc(a.ip)}</td>
    <td title="${esc(names.join(', '))}"><div class="cc"><span>${esc(name)}${extra ? ` <span class="dim">${esc(extra)}</span>` : ''}</span>${marks}</div></td>
    <td title="${esc(a.org)}"><div class="cc">${logo(a.asn)}<span>${esc(a.org)}</span></div></td>
    <td>${a.services.slice(-3).map(svcChip).join(' ')}</td>
    <td title="${esc(a.procs.join(', '))}">${esc(a.procs.slice(-2).join(', '))}</td>
    <td class="num">${fmtNum(a.calls)}</td>
    <td class="num">${a.bytes_in + a.bytes_out ? fmtBytes(a.bytes_in + a.bytes_out) : dash}</td>
    <td title="${esc(fmtDate(a.last_seen))}">${esc(fmtAgo(a.last_seen))}</td>
    <td>${esc(fmtDate(a.first_seen))}</td>`;
}

/** Fetch and show the list. `fromStart` goes back to the first page. */
export async function loadAddresses(fromStart = false) {
  if (fromStart) state.limit = PAGE;
  const query = new URLSearchParams({
    q: $('#a-q').value.trim(), scope: $('#a-scope').value, country: $('#a-cc').value,
    sort: state.sortBy, order: state.order, limit: state.limit,
  });
  let data;
  try { data = await api(`/api/addresses?${query}`); } catch { return; }

  $('#nav-addr').textContent = data.all ? fmtNum(data.all) : '';
  syncCountryOptions(data.countries);
  syncRows($('#a-table tbody'), data.rows, (a) => a.ip, rowHtml);
  $('#a-empty').hidden = data.rows.length > 0;
  $('#a-empty').textContent = data.all
    ? 'No saved address matches this search.'
    : 'No addresses saved yet. They appear here as soon as traffic is seen.';
  $('#a-more').hidden = data.rows.length >= data.total;
  $('#a-count').textContent = `${fmtNum(data.total)} of ${fmtNum(data.all)} saved addresses`
    + (data.watched ? ` · ${fmtNum(data.watched)} on the watchlist` : '')
    + ' · click a row to see when it was called';
}

function syncCountryOptions(codes) {
  const select = $('#a-cc');
  if (select.options.length - 1 === codes.length) return;
  const chosen = select.value;
  select.length = 1;
  codes.map((cc) => [countryName(cc), cc]).sort().forEach(([name, cc]) => addOption(select, cc, name));
  select.value = chosen;
}

async function exportData(what, format) {
  try {
    const result = await api('/api/export', { what, format });
    toast(`Saved ${fmtNum(result.rows)} rows to ${result.path}`, 8000);
  } catch (err) {
    toast(`Export failed: ${err.message}`);
  }
}

export function initAddresses() {
  $('#a-q').addEventListener('input', debounce(() => loadAddresses(true), 200));
  $('#a-scope').addEventListener('change', () => loadAddresses(true));
  $('#a-cc').addEventListener('change', () => loadAddresses(true));
  $('#a-more').addEventListener('click', () => { state.limit += 300; loadAddresses(); });

  const table = $('#a-table');
  sortableHeaders(table, (column, direction) => {
    state.sortBy = column;
    state.order = direction === 'ascending' ? 'asc' : 'desc';
    loadAddresses(true);
  }, ['calls', 'bytes', 'last_seen', 'first_seen']);
  table.tBodies[0].addEventListener('click', (event) => {
    const tr = event.target.closest('tr');
    if (tr) emit('open-address', tr.dataset.key);
  });

  for (const button of $$('[data-export]')) {
    button.addEventListener('click', () => exportData(...button.dataset.export.split(':')));
  }

  on('view-shown', (view) => { if (view === 'addresses') loadAddresses(true); });
  on('show-country', (cc) => { emit('show-view', 'addresses'); $('#a-cc').value = cc; loadAddresses(true); });
  on('marks-changed', () => loadAddresses());
  on('logos-ready', () => { if (app.view === 'addresses') loadAddresses(); });
  on('data-cleared', () => loadAddresses(true));
}
