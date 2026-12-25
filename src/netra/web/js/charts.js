// Charts, drawn as plain SVG/HTML with no library.
//
// Colour rule used everywhere: received = blue, sent = orange. Text never
// takes a series colour; a coloured swatch next to it carries the meaning.

import { $, $$, esc, showTip, hideTip, debounce } from './dom.js';
import { fmtBytes, fmtNum } from './format.js';
import { app } from './state.js';

const drawn = new Map();   // chart element id -> { points, options }, for redraws

/** Does this chart point hold a value? (A point without one is a gap.) */
const known = (p) => p.a != null && p.b != null;

/** A round step for about four gridlines between 0 and `max`. */
function niceStep(max) {
  const rough = (max || 1) / 4;
  const unit = rough < 1 ? 1 : 1000 ** Math.floor(Math.log(rough) / Math.log(1000));
  const scaled = rough / unit;
  const step = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000].find((s) => s >= scaled) || 1000;
  return Math.max(1, step * unit);
}

/**
 * Two-line chart (received and sent) with a hover crosshair.
 * @param {string} id        id of the container element
 * @param {{t:number, a:?number, b:?number}[]} points   time, received, sent.
 *        A point with a == null is a gap: nothing is drawn there.
 * @param {{label:string, fmtY:(n:number)=>string, fmtX:(t:number, full?:boolean)=>string,
 *          gapText?:string, note?:(p:object)=>string}} options
 *        gapText is the tooltip for a gap; note adds one line to a point's tooltip.
 */
export function lineChart(id, points, options) {
  drawn.set(id, { points, options });
  const el = $(`#${id}`);
  if (el.classList.contains('as-table')) { drawAsTable(el, points, options); return; }
  const width = el.clientWidth, height = el.clientHeight;
  if (!width || !height) return;                 // not visible yet
  if (!points.some(known)) { el.innerHTML = '<div class="none">No data in this period yet.</div>'; return; }

  const u = app.unit;                      // grows with the text size
  const margin = { left: 62 * u, right: 14 * u, top: 10 * u, bottom: 22 * u };
  const plotW = width - margin.left - margin.right;
  const plotH = height - margin.top - margin.bottom;
  const max = Math.max(1, ...points.filter(known).map((p) => Math.max(p.a, p.b)));
  const step = niceStep(max);
  const top = Math.ceil(max / step) * step;
  const x = (i) => margin.left + (points.length > 1 ? (i / (points.length - 1)) * plotW : plotW / 2);
  const y = (v) => margin.top + plotH - (v / top) * plotH;

  let axes = '';
  for (let v = 0; v <= top + 0.5; v += step) {
    axes += `<line class="${v ? 'grid' : 'base'}" x1="${margin.left}" x2="${width - margin.right}" y1="${y(v)}" y2="${y(v)}"/>`
      + `<text x="${margin.left - 8 * u}" y="${y(v) + 4 * u}" text-anchor="end">${esc(options.fmtY(v))}</text>`;
  }
  const labels = Math.max(2, Math.min(7, Math.floor(plotW / (110 * u))));
  for (let k = 0; k <= labels; k++) {
    const i = Math.round((k / labels) * (points.length - 1));
    const anchor = k === 0 ? 'start' : k === labels ? 'end' : 'middle';
    axes += `<text x="${x(i)}" y="${height - 5 * u}" text-anchor="${anchor}">${esc(options.fmtX(points[i].t))}</text>`;
  }
  // The line is cut at gaps. Each unbroken stretch ("run") is drawn on its own.
  const runs = [];
  points.forEach((p, i) => {
    if (!known(p)) return;
    if (i && known(points[i - 1])) runs[runs.length - 1].push(i); else runs.push([i]);
  });
  const at = (i, key) => `${x(i).toFixed(1)},${y(points[i][key]).toFixed(1)}`;
  // a stretch of one point gets a tiny stroke, which the round line ends turn into a dot
  const stroke = (run, key) => `M${run.map((i) => at(i, key)).join('L')}${run.length === 1 ? 'h0.01' : ''}`;
  const line = (key) => runs.map((run) => stroke(run, key)).join('');
  const area = (key) => runs.map((run) =>
    `${stroke(run, key)}L${x(run[run.length - 1]).toFixed(1)},${y(0)}L${x(run[0]).toFixed(1)},${y(0)}Z`).join('');

  el.innerHTML = `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="${esc(options.label)}. Use the Table button for the numbers.">${axes}
    <path class="area a-in" d="${area('a')}"/><path class="area a-out" d="${area('b')}"/>
    <path class="line l-in" d="${line('a')}"/><path class="line l-out" d="${line('b')}"/>
    <g class="hover" visibility="hidden"><line class="cross" y1="${margin.top}" y2="${margin.top + plotH}"/>
      <circle class="dot d-in" r="5"/><circle class="dot d-out" r="5"/></g>
    <rect x="${margin.left}" y="${margin.top}" width="${plotW}" height="${plotH}" fill="transparent"/></svg>`;

  const hover = $('.hover', el), cross = $('line', hover);
  const [dotIn, dotOut] = $$('circle', hover);
  const hitArea = $('rect', el);
  hitArea.addEventListener('mousemove', (event) => {
    const box = hitArea.getBoundingClientRect();
    const fraction = (event.clientX - box.left) / box.width;
    const i = Math.max(0, Math.min(points.length - 1, Math.round(fraction * (points.length - 1))));
    const p = points[i];
    hover.setAttribute('visibility', 'visible');
    cross.setAttribute('x1', x(i)); cross.setAttribute('x2', x(i));
    for (const [dot, key] of [[dotIn, 'a'], [dotOut, 'b']]) {
      dot.setAttribute('visibility', known(p) ? 'inherit' : 'hidden');
      if (known(p)) { dot.setAttribute('cx', x(i)); dot.setAttribute('cy', y(p[key])); }
    }
    const lines = known(p)
      ? `<div><i class="sw in"></i>Received ${esc(options.fmtY(p.a))}</div>`
        + `<div><i class="sw out"></i>Sent ${esc(options.fmtY(p.b))}</div>`
        + (options.note ? `<div>${esc(options.note(p))}</div>` : '')
      : `<div>${esc(options.gapText || 'No data')}</div>`;
    showTip(`<b>${esc(options.fmtX(p.t, true))}</b>${lines}`, event.clientX, event.clientY);
  });
  hitArea.addEventListener('mouseleave', () => { hover.setAttribute('visibility', 'hidden'); hideTip(); });
}

function drawAsTable(el, points, options) {
  if (!points.some(known)) { el.innerHTML = '<div class="none">No data in this period yet.</div>'; return; }
  const rows = points.filter(known).reverse().map((p) =>
    `<tr><td>${esc(options.fmtX(p.t, true))}</td><td>${esc(options.fmtY(p.a))}</td><td>${esc(options.fmtY(p.b))}</td></tr>`).join('');
  el.innerHTML = `<table class="mini-table"><thead><tr><th scope="col">Time</th>`
    + `<th scope="col">Received</th><th scope="col">Sent</th></tr></thead><tbody>${rows}</tbody></table>`;
}

/** Redraw every line chart (after a resize or a chart/table switch). */
export function redrawCharts() {
  for (const [id, chart] of drawn) lineChart(id, chart.points, chart.options);
}

/** Make the "Table" / "Chart" buttons work and keep charts sized to their card. */
export function initCharts(root) {
  for (const button of $$('[data-table]', root)) {
    button.addEventListener('click', () => {
      const el = $(`#${button.dataset.table}`);
      button.textContent = el.classList.toggle('as-table') ? 'Chart' : 'Table';
      const chart = drawn.get(button.dataset.table);
      if (chart) lineChart(button.dataset.table, chart.points, chart.options);
    });
  }
  new ResizeObserver(debounce(redrawCharts, 80)).observe(root);
}

/**
 * Horizontal bars, one row per item, split into received and sent.
 * When no sizes are known (limited mode) the bars show `count` instead.
 * @param {{title:string, icon?:string, in:number, out:number, count:number, click?:string}[]} items
 * @param {string} countWord   what `count` counts, e.g. "packets" or "calls"
 */
export function barList(id, items, countWord) {
  const el = $(`#${id}`);
  if (!items.length) { el.innerHTML = '<div class="none">Nothing in this period yet.</div>'; return; }
  const haveBytes = items.some((it) => it.in + it.out > 0);
  const valueOf = (it) => (haveBytes ? it.in + it.out : it.count);
  const max = Math.max(1, ...items.map(valueOf));
  const pct = (n) => `${(n / max) * 100}%`;

  el.innerHTML = `<div class="bars">${items.map((it) => {
    const tip = `<b>${esc(it.title)}</b>` + (haveBytes
      ? `<div><i class="sw in"></i>Received ${fmtBytes(it.in)}</div><div><i class="sw out"></i>Sent ${fmtBytes(it.out)}</div>`
      : '') + `<div>${fmtNum(it.count)} ${esc(countWord)}</div>`;
    const segments = haveBytes
      ? (it.in ? `<i class="seg-in" style="width:${pct(it.in)}"></i>` : '')
        + (it.out ? `<i class="seg-out" style="width:${pct(it.out)}"></i>` : '')
      : `<i class="seg-in" style="width:${pct(it.count)}"></i>`;
    // Rows that lead somewhere are real buttons, so the keyboard can reach them.
    const tag = it.click ? 'button' : 'div';
    const attrs = it.click ? ` type="button" data-click="${esc(it.click)}"` : '';
    return `<${tag} class="bar-row"${attrs} data-tip="${esc(tip)}">
      <span class="name">${it.icon || ''}<span>${esc(it.title)}</span></span>
      <span class="track">${segments}</span>
      <span class="val">${haveBytes ? fmtBytes(valueOf(it)) : fmtNum(valueOf(it))}</span></${tag}>`;
  }).join('')}</div>`;
}

/** Tiny two-line chart for an interface card. `history` is [[rx, tx], ...]. */
export function sparkline(history) {
  if (history.length < 2) return '';
  const width = 300, height = 44;
  const max = Math.max(1000, ...history.flat());
  const line = (k) => history.map((h, i) =>
    `${i ? 'L' : 'M'}${((i / (history.length - 1)) * width).toFixed(1)},${(height - 2 - (h[k] / max) * (height - 6)).toFixed(1)}`).join('');
  const path = (k, color) => `<path d="${line(k)}" fill="none" stroke="var(${color})" stroke-width="2" vector-effect="non-scaling-stroke"/>`;
  return `<svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" aria-hidden="true">${path(0, '--series-in')}${path(1, '--series-out')}</svg>`;
}
