// Run with:  node --test tests/js/
import test from 'node:test';
import assert from 'node:assert/strict';
import { parseQuery, buildMatcher } from '../../src/network_inspector/web/js/filter.js';

const row = {
  src: '192.168.1.20', sp: 40001, dst: '8.8.8.8', dp: 443, dir: 'out', tr: 'TCP',
  svc: 'HTTPS', cc: 'US', host: 'search.example', proc: 'browser', if: 'wlan0',
  info: 'TLS Client Hello', label: 'Work VPN', new: 1, watched: 0,
};
const names = (cc) => ({ US: 'United States of America' }[cc] || cc);
const match = (text, extra = {}) => buildMatcher({ text, ...extra }, names)({ ...row });

test('parseQuery splits keys, values and negation', () => {
  assert.deepEqual(parseQuery('port:443 -proto:dns google'), [
    { key: 'port', value: '443', negate: false },
    { key: 'proto', value: 'dns', negate: true },
    { key: '', value: 'google', negate: false },
  ]);
});

test('an IPv6 address is not mistaken for key:value', () => {
  assert.deepEqual(parseQuery('2001:db8::1'), [{ key: '', value: '2001:db8::1', negate: false }]);
});

test('free text searches every field', () => {
  assert.ok(match('search'));
  assert.ok(match('united states'.split(' ')[0]));
  assert.ok(match('hello'));
  assert.ok(!match('nothing-like-this'));
});

test('keyed terms', () => {
  assert.ok(match('port:443'));
  assert.ok(match('port:40001'));
  assert.ok(!match('port:80'));
  assert.ok(match('country:us'));
  assert.ok(match('country:united'));
  assert.ok(match('proto:https'));
  assert.ok(match('proto:tcp'));
  assert.ok(!match('proto:udp'));
  assert.ok(match('ip:8.8.'));
  assert.ok(match('proc:brow'));
  assert.ok(match('iface:wlan'));
  assert.ok(match('dir:request'));
  assert.ok(!match('dir:in'));
  assert.ok(match('label:vpn'));
});

test('is: flags', () => {
  assert.ok(match('is:new'));
  assert.ok(!match('is:watched'));
  assert.ok(match('is:labeled'));
});

test('terms are ANDed and minus excludes', () => {
  assert.ok(match('port:443 country:us'));
  assert.ok(!match('port:443 country:de'));
  assert.ok(!match('-proto:https'));
  assert.ok(match('-proto:dns'));
});

test('dropdown filters and the active flag', () => {
  assert.ok(match('', { iface: 'wlan0', service: 'HTTPS', direction: 'out', country: 'US', publicOnly: true }));
  assert.ok(!match('', { iface: 'eth0' }));
  assert.equal(buildMatcher({ text: '' }).active, false);
  assert.equal(buildMatcher({ text: 'x' }).active, true);
  assert.equal(buildMatcher({ text: '', publicOnly: true }).active, true);
  const lan = buildMatcher({ publicOnly: true });
  assert.ok(!lan({ ...row, cc: '' }));
});
