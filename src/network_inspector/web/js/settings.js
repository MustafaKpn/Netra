// The Settings dialog: appearance, text size, how long data is kept, deleting data.
//
// Appearance has three states. "System" stores nothing; "Light" and "Dark"
// are stored in localStorage and written to <meta name="color-scheme">, which
// style.css maps onto the CSS color-scheme property.

import { $, $$, toast } from './dom.js';
import { app, emit } from './state.js';
import { api } from './api.js';
import { redrawCharts } from './charts.js';
import { DEFAULT_SCALE, nearestScale, stepScale, unitPx } from './textsize.js';

const dialog = $('#settings');
const STORAGE_KEY = 'color-scheme';
const systemDark = matchMedia('(prefers-color-scheme: dark)');

// ---------------------------------------------------------------- appearance
function storedScheme() {
  try {
    const value = localStorage.getItem(STORAGE_KEY);
    return value === 'light' || value === 'dark' ? value : 'light dark';
  } catch { return 'light dark'; }
}

function applyScheme(scheme) {
  $('meta[name="color-scheme"]').content = scheme;
  for (const radio of $$('#set-theme input')) radio.checked = radio.value === scheme;
  redrawCharts();
}

function chooseScheme(scheme) {
  try {
    if (scheme === 'light dark') localStorage.removeItem(STORAGE_KEY);
    else localStorage.setItem(STORAGE_KEY, scheme);
  } catch { /* cannot be saved; still applies until the window closes */ }
  applyScheme(scheme);
}

function labelSystemOption() {
  $('#theme-system').textContent = `System (currently ${systemDark.matches ? 'dark' : 'light'})`;
}

// ---------------------------------------------------------------- text size
const SCALE_KEY = 'text-scale';
let textScale = DEFAULT_SCALE;

function storedScale() {
  try { return nearestScale(localStorage.getItem(SCALE_KEY) ?? DEFAULT_SCALE); } catch { return DEFAULT_SCALE; }
}

function applyScale(scale) {
  textScale = scale;
  const root = document.documentElement;
  root.style.setProperty('--text-scale', String(scale));
  // Scripts that measure things (row heights, chart margins) need the real size.
  app.unit = unitPx(scale, parseFloat(getComputedStyle(root).fontSize) || 16);
  for (const button of $$('#set-text-size button')) {
    button.setAttribute('aria-pressed', String(Number(button.dataset.scale) === scale));
  }
  emit('text-size-changed');
  redrawCharts();
}

function chooseScale(scale) {
  try {
    if (scale === DEFAULT_SCALE) localStorage.removeItem(SCALE_KEY);
    else localStorage.setItem(SCALE_KEY, String(scale));
  } catch { /* cannot be saved; still applies until the window closes */ }
  applyScale(scale);
}

/** Make text one step bigger (+1), smaller (-1), or normal again (0). */
export function changeTextSize(direction) {
  const scale = direction === 0 ? DEFAULT_SCALE : stepScale(textScale, direction);
  chooseScale(scale);
  const name = $(`#set-text-size button[data-scale="${scale}"]`)?.textContent || '';
  toast(`Text size: ${name}`, 1500);
}

// ---------------------------------------------------------------- dialog
function openSettings() {
  $('#set-retention').value = String(app.settings.retention_days ?? 30);
  const button = $('#set-clear');
  button.textContent = 'Delete all saved data…';
  delete button.dataset.armed;
  dialog.showModal();
}

/** Deleting takes two clicks on the same button instead of a pop-up question. */
async function clearSavedData(button) {
  if (!button.dataset.armed) {
    button.dataset.armed = '1';
    button.textContent = 'Click again to delete every saved address and statistic';
    return;
  }
  await api('/api/clear', { what: 'saved' });
  dialog.close();
  toast('All saved data was deleted.');
  emit('data-cleared');
}

export function initSettings(info) {
  $('#set-path').textContent = info.demo ? 'demo mode: nothing is kept' : info.data_path;
  $('#set-version').textContent = info.version;
  $('#set-quit-row').hidden = !info.can_quit;

  applyScheme(storedScheme());
  labelSystemOption();
  systemDark.addEventListener('change', () => { labelSystemOption(); redrawCharts(); });
  $('#set-theme').addEventListener('change', (event) => chooseScheme(event.target.value));
  // Another window of the app changed the setting: follow it.
  addEventListener('storage', (event) => {
    if (event.key === STORAGE_KEY) applyScheme(storedScheme());
    if (event.key === SCALE_KEY) applyScale(storedScale());
  });

  applyScale(storedScale());
  $('#set-text-size').addEventListener('click', (event) => {
    const button = event.target.closest('button[data-scale]');
    if (button) chooseScale(Number(button.dataset.scale));
  });

  $('#open-settings').addEventListener('click', openSettings);
  $('#set-retention').addEventListener('change', async (event) => {
    const result = await api('/api/settings', { retention_days: Number(event.target.value) });
    app.settings = result.settings;
    toast('Saved.');
  });
  $('#set-clear').addEventListener('click', (event) => clearSavedData(event.target));
  $('#set-quit').addEventListener('click', async () => {
    await api('/api/quit', {}).catch(() => {});
    document.body.innerHTML = '<div class="empty">Network Inspector has stopped. You can close this tab.</div>';
  });

  // closedby="any" lets a click outside close the dialog. Browsers without it
  // get the same behaviour from this check.
  if (!('closedBy' in HTMLDialogElement.prototype)) {
    dialog.addEventListener('click', (event) => {
      if (event.target !== dialog) return;
      const box = dialog.getBoundingClientRect();
      const inside = box.top <= event.clientY && event.clientY <= box.bottom
        && box.left <= event.clientX && event.clientX <= box.right;
      if (!inside) dialog.close();
    });
  }
}
