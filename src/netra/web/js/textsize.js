// Text size: the steps a user can choose, and the arithmetic around them.
// Pure functions (no page access) so they can be unit-tested.
//
// The chosen scale is written to the CSS variable --text-scale. style.css
// multiplies every length by it (see --u), so the whole interface grows, not
// only the letters.

/** Allowed scales, smallest first. 1 is "Normal". */
export const TEXT_SCALES = [0.875, 1, 1.125, 1.25, 1.5];
export const DEFAULT_SCALE = 1;

/** The allowed scale closest to `value` (handles junk from storage). */
export function nearestScale(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_SCALE;
  return TEXT_SCALES.reduce((best, s) => (Math.abs(s - n) < Math.abs(best - n) ? s : best));
}

/** One step bigger (+1) or smaller (-1), stopping at the ends. */
export function stepScale(current, direction) {
  const index = TEXT_SCALES.indexOf(nearestScale(current));
  const next = Math.max(0, Math.min(TEXT_SCALES.length - 1, index + Math.sign(direction)));
  return TEXT_SCALES[next];
}

/**
 * Pixels per design unit: how big "1 unit" in style.css really is right now.
 * `rootFontPx` is the browser's root font size (16 unless the user changed it).
 */
export function unitPx(scale, rootFontPx = 16) {
  return (rootFontPx / 16) * scale;
}
