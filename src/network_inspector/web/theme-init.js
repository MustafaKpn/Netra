// Runs before the page paints (it is a plain, blocking script on purpose) so a
// saved Light/Dark choice never flashes the wrong colours. Everything else
// about themes lives in js/settings.js.
try {
  const saved = localStorage.getItem('color-scheme');
  if (saved === 'light' || saved === 'dark') {
    document.querySelector('meta[name="color-scheme"]').content = saved;
  }
} catch { /* storage blocked: keep following the system */ }
