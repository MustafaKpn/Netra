import test from 'node:test';
import assert from 'node:assert/strict';
import { fmtBytes, fmtRate, fmtNum, fmtAgo, fmtDuration, hexDump } from '../../src/network_inspector/web/js/format.js';

test('fmtBytes uses decimal units and three significant digits', () => {
  assert.equal(fmtBytes(0), '0 B');
  assert.equal(fmtBytes(999), '999 B');
  assert.equal(fmtBytes(1000), '1.00 kB');
  assert.equal(fmtBytes(15600), '15.6 kB');
  assert.equal(fmtBytes(999999), '1.00 MB');
  assert.equal(fmtBytes(244_000_000), '244 MB');
  assert.equal(fmtBytes(undefined), '0 B');
  assert.equal(fmtRate(1500), '1.50 kB/s');
});

test('fmtNum compacts large counts', () => {
  assert.equal(fmtNum(1284), '1,284');
  assert.equal(fmtNum(12900), '12.9K');
  assert.equal(fmtNum(299000), '299K');
  assert.equal(fmtNum(4_200_000), '4.20M');
});

test('fmtAgo and fmtDuration', () => {
  assert.equal(fmtAgo(1000, 1005), 'just now');
  assert.equal(fmtAgo(1000, 1045), '45 s ago');
  assert.equal(fmtAgo(1000, 1000 + 600), '10 min ago');
  assert.equal(fmtAgo(1000, 1000 + 7200), '2 h ago');
  assert.equal(fmtDuration(0.2), '<1 s');
  assert.equal(fmtDuration(75), '1 min 15 s');
  assert.equal(fmtDuration(3700), '1 h 1 min');
});

test('hexDump shows offset, hex and printable text', () => {
  assert.equal(hexDump('48690a'), `0000  48 69 0a${' '.repeat(39)}  Hi.`);
  assert.equal(hexDump('00'.repeat(17)).split('\n').length, 2);
});
