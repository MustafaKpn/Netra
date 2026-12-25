// Start-up: loads the first state, opens the live stream, and connects the
// screens. Each screen lives in its own file; they talk through the message
// bus in state.js.

import { $, $$, toast } from './dom.js';
import { fmtRate, fmtNum } from './format.js';
import { app, on, emit } from './state.js';
import { api } from './api.js';
import { initTraffic, addRows, lastRowId, toggleMode } from './traffic.js';
import { initConnections } from './connections.js';
import { initAddresses, loadAddresses } from './addresses.js';
import { initStats, loadStats } from './stats.js';
import { initInterfaces, loadInterfaces } from './interfaces.js';
import { initSpeeds } from './speed.js';
import { initDrawer, closeDetails } from './drawer.js';
import { initSettings, changeTextSize } from './settings.js';
import { initLearn } from './learn.js';

const VIEWS = {
  traffic: 'Traffic', addresses: 'Addresses', stats: 'Statistics', ifaces: 'Interfaces',
  learn: 'Learn',
};

// ---------------------------------------------------------------- screens
/**
 * Show one screen. The address bar is the source of truth: #name, or
 * #name/argument (for example #learn/layers opens that lesson).
 */
function showView(target) {
  let [name, arg = ''] = String(target).split('/');
  if (!VIEWS[name]) { name = 'traffic'; arg = ''; }
  const moved = app.view && app.view !== name;
  app.view = name;
  app.viewArg = decodeURIComponent(arg);
  for (const link of $$('a.nav')) {
    if (link.hash === `#${name}`) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  for (const view of $$('.view')) view.hidden = view.id !== `view-${name}`;
  $('#title').textContent = VIEWS[name];
  document.title = `${VIEWS[name]} · Netra`;
  emit('view-shown', name);
  // A new screen: put the keyboard and the screen reader at its start.
  if (moved) $('#main').focus({ preventScroll: true });
}
const viewFromHash = () => showView(location.hash.slice(1));

// ---------------------------------------------------------------- capture status
function showCaptureStatus(capture, paused) {
  app.capture = capture;
  app.paused = paused;
  const pill = $('#cap-pill');
  const limited = capture.mode === 'connections';
  const kind = paused ? 'paused' : capture.mode === 'demo' ? 'demo' : capture.full ? 'live' : 'limited';
  pill.className = `pill ${kind}`;
  $('span', pill).textContent = paused ? 'Paused'
    : capture.mode === 'demo' ? 'Demo mode · sample data'
      : capture.full ? 'Recording · full capture' : capture.label;
  $('#btn-pause').textContent = paused ? 'Resume' : 'Pause';
  $('#btn-pause').classList.toggle('resume', paused);

  $('#banner').hidden = !limited;
  if (limited) {
    $('#banner-text').textContent = 'Connections are listed, but sizes and packet details need permission to capture packets. '
      + (capture.can_elevate ? 'You will be asked for your password.'
        : 'Run "netra --doctor" in a terminal to see how to fix this.')
      + (capture.message ? ` (${capture.message})` : '');
    $('#btn-elevate').hidden = !capture.can_elevate;
  }
}

async function togglePause() {
  const result = await api('/api/capture', { action: app.paused ? 'resume' : 'pause' });
  showCaptureStatus(result.capture, result.paused);
}

async function askForFullCapture(button) {
  button.disabled = true;
  button.textContent = 'Waiting for permission…';
  try {
    const result = await api('/api/capture', { action: 'elevate' });
    showCaptureStatus(result.capture, app.paused);
    toast(result.ok ? 'Full capture is on.' : (result.capture.message || 'Permission was not granted.'));
  } catch (err) { toast(err.message); }
  button.disabled = false;
  button.textContent = 'Enable full capture';
}

// ---------------------------------------------------------------- live stream
/** The session counters in the top bar. */
function showCounters(counters) {
  $('#ro-flows').textContent = fmtNum(counters.flows);
  $('#ro-addr').textContent = fmtNum(counters.addresses);
  $('#ro-new').textContent = fmtNum(counters.new_addresses);
}

/** Once-a-second update from the server. */
function onTick(tick) {
  showCaptureStatus(tick.capture, tick.paused);
  showCounters(tick);
  $('#rate-in').textContent = fmtRate(tick.rate[1]);
  $('#rate-out').textContent = fmtRate(tick.rate[2]);
  const newest = app.rates[app.rates.length - 1];
  if (!newest || tick.rate[0] > newest[0]) {
    app.rates.push(tick.rate);
    if (app.rates.length > 300) app.rates.shift();
  }
  emit('tick', tick);
}

/** Open the event stream; if it drops, reconnect from the last row we have. */
function connectStream() {
  const stream = new EventSource(`/api/stream?cursor=${lastRowId()}`);
  stream.addEventListener('packets', (event) => addRows(JSON.parse(event.data)));
  stream.addEventListener('tick', (event) => onTick(JSON.parse(event.data)));
  stream.onerror = () => {
    stream.close();
    $('#cap-pill').className = 'pill';
    $('#cap-pill span').textContent = 'Reconnecting…';
    setTimeout(connectStream, 1500);
  };
}

// ---------------------------------------------------------------- keyboard
function onShortcut(event) {
  if (event.key === 'Escape') { closeDetails(); return; }
  const typing = event.target.closest?.('input, select, textarea, [contenteditable]');
  if (typing || event.ctrlKey || event.metaKey || event.altKey || $('dialog:modal')) return;
  const views = Object.keys(VIEWS);
  if (event.key >= '1' && event.key <= String(views.length)) location.hash = views[event.key - 1];
  else if (event.key === '/') { event.preventDefault(); emit('focus-filter'); }
  else if (event.key === 'p' || event.key === 'P') togglePause();
  else if (event.key === '+' || event.key === '=') changeTextSize(1);
  else if (event.key === '-') changeTextSize(-1);
  else if (event.key === '0') changeTextSize(0);
  else if (event.key === 'c' || event.key === 'C') { location.hash = 'traffic'; toggleMode(); }
}

// ---------------------------------------------------------------- start
/**
 * Read which network owners have a bundled logo. The screens work without
 * it, so start-up does not wait: the Addresses list is redrawn once it is in.
 */
async function loadLogos() {
  try {
    const response = await fetch('logos.json');
    if (!response.ok) return;
    app.logos = (await response.json()).asn || {};
    emit('logos-ready');
  } catch { /* no logos: owner names are still shown */ }
}

async function start() {
  const info = await api('/api/state');
  Object.assign(app, {
    countries: info.countries, settings: info.settings, rates: info.live.rates,
    started: info.live.started, demo: info.demo,
  });

  loadLogos();

  initTraffic();
  initConnections();
  initAddresses();
  initStats();
  initInterfaces();
  initSpeeds();
  initDrawer();
  initSettings(info);
  for (const i of info.interfaces) emit('interface-seen', i.name);

  on('show-view', (name) => { if (location.hash === `#${name}`) showView(name); else location.hash = name; });
  initLearn(info);
  addEventListener('hashchange', viewFromHash);
  // The skip link must not change the address: the address names the screen.
  $('#skip').addEventListener('click', (event) => { event.preventDefault(); $('#main').focus(); });
  $('#btn-pause').addEventListener('click', togglePause);
  $('#btn-elevate').addEventListener('click', (event) => askForFullCapture(event.target));
  document.addEventListener('keydown', onShortcut);

  showCaptureStatus(info.capture, info.live.paused);
  showCounters(info.live);
  viewFromHash();
  connectStream();
  loadAddresses(true);                       // fills the count in the sidebar

  // Refresh whichever screen is showing. Hidden windows do no work.
  setInterval(() => { if (!document.hidden && app.view === 'ifaces') loadInterfaces(); }, 1000);
  setInterval(() => {
    if (document.hidden) return;
    if (app.view === 'stats') loadStats();
    if (app.view === 'addresses') loadAddresses();
  }, 5000);
}

start().catch((err) => {
  document.body.textContent = `Netra could not start: ${err.message}`;
});
