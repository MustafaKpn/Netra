// Tools that a lesson can place on its page with data-tool="...":
//
//   dns-lookup      ask one real DNS question and show the whole answer
//   http-practice   start a small plain-HTTP server on this computer
//
// Unlike practice traffic these are real: the lookup sends one question to
// the DNS server this computer uses, and the practice server answers real
// requests on 127.0.0.1. Each tool says so before anything is sent.
//
// Names and record data in an answer come from the network, so they pass
// through esc().

import { $, $$, esc, announce } from './dom.js';
import { api } from './api.js';
import { lookupRows } from './learncore.js';

const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'PTR'];
let toolSeq = 0;

// ---------------------------------------------------------------- DNS lookup
function lookupHtml(r) {
  const rows = lookupRows(r);
  const local = /^(127\.|::1$)/.test(r.server);
  const table = rows.length ? `
    <div class="tool-scroll"><table class="tool-table">
      <thead><tr><th scope="col">Section</th><th scope="col">Name</th><th scope="col">Type</th>
        <th scope="col">Keep for</th><th scope="col">Data</th></tr></thead>
      <tbody>${rows.map((row) => `<tr><td>${esc(row.section)}</td><td class="mono">${esc(row.name)}</td>
        <td>${esc(row.type)}</td><td>${esc(row.keep)}</td><td class="mono">${esc(row.data)}</td></tr>`).join('')}</tbody>
    </table></div>` : '';
  let verdict = '';
  if (r.rcode === 3) verdict = 'This name does not exist.';
  else if (r.rcode) verdict = 'The server did not answer the question.';
  else if (!r.answers.length) verdict = `The name exists, but it has no ${esc(r.type)} record.`;
  return `
    <p><b>${esc(r.name)}</b>, type ${esc(r.type)}. Result: <b>${esc(r.result)}</b>.
      ${verdict}</p>
    ${table}
    <ul class="plain tool-facts">
      <li><b>Asked:</b> the DNS server at <code>${esc(r.server)}</code>. It answered in ${esc(r.ms)} ms.</li>
      <li><b>Size:</b> question ${esc(r.question_bytes)} bytes, answer ${esc(r.answer_bytes)} bytes. Transaction ID <code>${esc(r.id)}</code>.</li>
      <li><b>From the source (AA):</b> ${r.aa ? 'yes. This server holds the records itself.'
    : 'no. This server passed on what it learned or remembered.'}</li>
      ${r.tc ? '<li><b>Cut short (TC):</b> yes. The whole answer did not fit in one UDP packet.</li>' : ''}
      ${r.cut ? '<li><b>Incomplete:</b> part of the answer could not be read.</li>' : ''}
    </ul>
    <p class="muted">${local
    ? `<code>${esc(r.server)}</code> is a helper program on this computer. It passes questions on to the real DNS server.
       The hop to the helper uses the <b>loopback</b> interface, which is only recorded when you switch it on in Interfaces.
       The passed-on question shows on your normal interface, unless your system encrypts DNS.`
    : 'The question and its answer are real packets, so they are in Traffic.'}
      <button type="button" class="link" data-do="filter:proto:dns -is:lab">Show DNS in Traffic</button></p>`;
}

function mountLookup(box) {
  const id = `tool-${++toolSeq}`;
  const wanted = (box.dataset.type || 'A').toUpperCase();
  box.innerHTML = `
    <form class="tool-form">
      <label for="${id}-name">Name</label>
      <input type="text" id="${id}-name" name="name" value="${esc(box.dataset.name || '')}"
        spellcheck="false" autocomplete="off" autocapitalize="none" maxlength="253">
      <label for="${id}-type">Record type</label>
      <select id="${id}-type" name="type">${TYPES.map((type) =>
    `<option${type === wanted ? ' selected' : ''}>${type}</option>`).join('')}</select>
      <button type="submit" class="btn">Look up</button>
    </form>
    <div class="tool-out" role="status">
      <p class="muted">This sends one real DNS question to the DNS server your computer already uses.
        Nothing is sent until you press <b>Look up</b>.</p>
    </div>`;
  const form = $('form', box), out = $('.tool-out', box), button = $('button', form);
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    button.disabled = true;
    out.innerHTML = '<p class="muted">Asking…</p>';
    try {
      out.innerHTML = lookupHtml(await api('/api/lookup', {
        name: form.elements.name.value, type: form.elements.type.value,
      }));
      announce('Answer received');
    } catch (err) {
      out.innerHTML = `<p class="tool-note">${esc(err.message)}</p>`;
    }
    button.disabled = false;
  });
}

// ---------------------------------------------------------------- practice web server
function practiceHtml(state) {
  if (!state.running) {
    return `
      <p>The practice server is <b>not running</b>.</p>
      <p><button type="button" class="btn" data-practice="start">Start the practice server</button></p>
      <p class="muted">It runs on this computer only, answers with a few fixed pages, and stops by itself after 20 minutes.</p>`;
  }
  const url = esc(state.url);
  const commands = [
    ['A page', `curl -v ${url}/`],
    ['A redirect', `curl -v ${url}/old`],
    ['A missing page', `curl -v ${url}/missing`],
    ['Sending data', `curl -v -d "title=Hello" ${url}/notes`],
    ['A page you already have', `curl -v -H 'If-None-Match: "v1"' ${url}/`],
  ];
  return `
    <p>The practice server is <b>running</b> at <code>${url}</code>. It stops by itself in about ${esc(state.minutes_left)} minutes.</p>
    <p>Run these in a terminal, one at a time. In the output, lines that start with <code>&gt;</code> were sent and lines that start with <code>&lt;</code> were received.</p>
    <dl class="tool-cmds">${commands.map(([label, command]) =>
    `<dt>${label}</dt><dd><code>${command}</code></dd>`).join('')}</dl>
    <p class="muted">These packets never leave your computer, so they travel on the <b>loopback</b> interface.
      Loopback is only recorded when you switch it on.</p>
    <p class="tool-row">
      <button type="button" class="btn" data-do="view:ifaces">Open Interfaces</button>
      <button type="button" class="btn" data-do="filter:port:${esc(state.port)}">Show these packets in Traffic</button>
      <button type="button" class="btn" data-practice="stop">Stop the server</button>
    </p>`;
}

function mountPractice(box) {
  const draw = (state) => { box.innerHTML = practiceHtml(state); };
  const call = async (action) => {
    for (const button of $$('[data-practice]', box)) button.disabled = true;
    try {
      draw(await api('/api/practice', { action }));
      if (action !== 'status') announce(action === 'start' ? 'Practice server started' : 'Practice server stopped');
    } catch (err) {
      box.innerHTML = `<p class="tool-note">${esc(err.message)}</p>`;
    }
  };
  box.setAttribute('role', 'status');
  box.innerHTML = '<p class="muted">Checking…</p>';
  box.addEventListener('click', (event) => {
    const button = event.target.closest('[data-practice]');
    if (button) call(button.dataset.practice);
  });
  call('status');
}

const MOUNTS = { 'dns-lookup': mountLookup, 'http-practice': mountPractice };

/** Bring every tool placeholder inside `root` to life. */
export function mountTools(root) {
  for (const box of $$('[data-tool]', root)) {
    const mount = MOUNTS[box.dataset.tool];
    if (mount) { box.classList.add('tool'); mount(box); }
  }
}
