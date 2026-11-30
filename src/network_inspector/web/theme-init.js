// Runs before the page paints (it is a plain, blocking script on purpose) so a
// saved theme or text size never flashes the wrong look. The controls for
// both live in js/settings.js; the text-size rules are in js/textsize.js.
try {
  const scheme = localStorage.getItem('color-scheme');
  if (scheme === 'light' || scheme === 'dark') {
    document.querySelector('meta[name="color-scheme"]').content = scheme;
  }
  const scale = Number(localStorage.getItem('text-scale'));
  if (scale >= 0.5 && scale <= 2) {
    document.documentElement.style.setProperty('--text-scale', String(scale));
  }
} catch { /* storage blocked: keep the defaults */ }
