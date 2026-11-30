import test from 'node:test';
import assert from 'node:assert/strict';
import { TEXT_SCALES, DEFAULT_SCALE, nearestScale, stepScale, unitPx }
  from '../../src/network_inspector/web/js/textsize.js';

test('the steps are sorted and include Normal', () => {
  assert.deepEqual([...TEXT_SCALES].sort((a, b) => a - b), TEXT_SCALES);
  assert.ok(TEXT_SCALES.includes(DEFAULT_SCALE));
});

test('nearestScale snaps stored values to an allowed step', () => {
  assert.equal(nearestScale('1.25'), 1.25);
  assert.equal(nearestScale(1.3), 1.25);
  assert.equal(nearestScale(9), 1.5);
  assert.equal(nearestScale(0.1), 0.875);
  for (const junk of [null, undefined, '', 'big', NaN, -1, 0]) {
    assert.equal(nearestScale(junk), DEFAULT_SCALE);
  }
});

test('stepScale moves one step and stops at the ends', () => {
  assert.equal(stepScale(1, 1), 1.125);
  assert.equal(stepScale(1, -1), 0.875);
  assert.equal(stepScale(1.5, 1), 1.5);
  assert.equal(stepScale(0.875, -1), 0.875);
  assert.equal(stepScale(1.125, 5), 1.25);      // direction only, never a jump
});

test('unitPx combines the chosen scale with the browser font size', () => {
  assert.equal(unitPx(1), 1);
  assert.equal(unitPx(1.5), 1.5);
  assert.equal(unitPx(1, 20), 1.25);            // browser default raised to 20px
  assert.equal(unitPx(1.25, 20), 1.5625);
});
