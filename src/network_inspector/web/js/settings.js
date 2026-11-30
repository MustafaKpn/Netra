// The Settings dialog: appearance, how long data is kept, deleting data.
//
// Appearance has three states. "System" stores nothing; "Light" and "Dark"
// are stored in localStorage and written to <meta name="color-scheme">, which
// style.css maps onto the CSS color-scheme property.

import { $, $$, toast } from './dom.js';
import { app, emit } from './state.js';
import { api } from './api.js';
import { redrawCharts } from './charts.js';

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
  addEventListener('storage', (event) => { if (event.key === STORAGE_KEY) applyScheme(storedScheme()); });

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
