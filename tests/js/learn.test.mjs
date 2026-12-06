import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { lessonList, progressOf, nextLesson, parseAction, taskMatches, lookupRows, TOOLS }
  from '../../src/netra/web/js/learncore.js';
import { hexDump, hexSpans } from '../../src/netra/web/js/format.js';
import { parseQuery, termMatches } from '../../src/netra/web/js/filter.js';

const course = JSON.parse(readFileSync(
  new URL('../../src/netra/web/learn/index.json', import.meta.url)));

test('the outline flattens into numbered lessons', () => {
  const lessons = lessonList(course);
  assert.equal(lessons.length, 44);
  assert.deepEqual(lessons.map((l) => l.number), lessons.map((_, i) => i + 1));
  assert.equal(lessons[0].id, 'your-lab');
  assert.equal(lessons[2].module, 'The big picture');
  assert.equal(lessons[2].moduleNumber, 1);
});

test('progress counts only lessons that exist yet', () => {
  const lessons = lessonList(course);
  const ready = lessons.filter((l) => l.ready).length;
  assert.deepEqual(progressOf(lessons, []), { total: 44, ready, done: 0 });
  // 'udp' is in the outline but not written yet, so it cannot count as done
  assert.equal(progressOf(lessons, ['your-lab', 'udp', 'unknown']).done, 1);
  assert.equal(nextLesson(lessons, []).id, 'your-lab');
  assert.equal(nextLesson(lessons, ['your-lab']).id, 'rules-of-the-road');
  assert.equal(nextLesson(lessons, lessons.map((l) => l.id)), null);
});

test('parseAction understands lesson buttons and rejects the rest', () => {
  assert.deepEqual(parseAction('scenario:web-visit'), { kind: 'scenario', value: 'web-visit' });
  assert.deepEqual(parseAction('filter:-is:lab'), { kind: 'filter', value: '-is:lab' });
  assert.deepEqual(parseAction('view:ifaces'), { kind: 'view', value: 'ifaces' });
  for (const bad of ['', 'scenario', 'scenario:', 'delete:everything', null, undefined]) {
    assert.equal(parseAction(bad), null);
  }
});

test('taskMatches checks the opened packet against the task', () => {
  const syn = { lab: 3, dir: 'out', info: '[SYN]', dp: 80 };
  assert.ok(taskMatches({ lab: true, info: '[SYN]' }, syn));
  assert.ok(!taskMatches({ lab: true, info: '[SYN]' }, { ...syn, info: '[SYN, ACK]' }));
  assert.ok(taskMatches({ lab: true, dp: 80, dir: 'out' }, syn));
  assert.ok(!taskMatches({ lab: true, dp: 443 }, syn));
  assert.ok(!taskMatches({ lab: true }, { dir: 'out', info: 'x' }));
  assert.ok(taskMatches({ lab: false }, { dir: 'out', info: 'x' }));
  assert.ok(taskMatches({ info: 'answer lab' }, { info: 'Answer lab.example → 203.0.113.10' }));
});

test('hexSpans finds a field in the text made by hexDump', () => {
  const bytes = Array.from({ length: 40 }, (_, i) => (i === 33 ? 0x48 : i));
  const hex = bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
  const text = hexDump(hex);
  const cut = ([from, to]) => text.slice(from, to);

  assert.deepEqual(hexSpans(8, 9, 40).map(cut), ['08', '.']);
  assert.deepEqual(hexSpans(12, 16, 40).map(cut), ['0c 0d 0e 0f', '....']);
  // a field that runs over the end of a line gets one pair of spans per line
  assert.deepEqual(hexSpans(14, 18, 40).map(cut), ['0e 0f', '..', '10 11', '..']);
  assert.deepEqual(hexSpans(33, 34, 40).map(cut), ['48', 'H']);
  // bytes the capture did not keep are simply not highlighted
  assert.deepEqual(hexSpans(38, 60, 40).map(cut), ['26 27', "&'"]);
  assert.deepEqual(hexSpans(50, 60, 40), []);
});

test('practice traffic can be filtered by run', () => {
  const row = { lab: 3 }, real = {};
  const match = (text, r) => termMatches(parseQuery(text)[0], r);
  assert.ok(match('lab:3', row));
  assert.ok(!match('lab:4', row));
  assert.ok(!match('lab:3', real));
  assert.ok(match('is:lab', row));
  assert.ok(!match('is:lab', real));
});

test('a lookup result becomes table rows in the order the records travelled', () => {
  const rows = lookupRows({
    answers: [{ name: 'lab.example', tname: 'MX', keep: '1 hour', data: '10 mail.lab.example' }],
    authority: [],
    additional: [{ name: '', tname: 'A', keep: '5 minutes', data: '203.0.113.25' }],
  });
  assert.deepEqual(rows.map((r) => [r.section, r.name, r.type]),
    [['Answer', 'lab.example', 'MX'], ['Additional', '.', 'A']]);
  assert.deepEqual(lookupRows({}), []);
});

test('every tool a lesson uses is one the page knows', () => {
  const folder = new URL('../../src/netra/web/learn/', import.meta.url);
  for (const id of lessonList(course).filter((l) => l.ready).map((l) => l.id)) {
    const html = readFileSync(new URL(`${id}.html`, folder), 'utf8');
    for (const [, tool] of html.matchAll(/data-tool="([^"]+)"/g)) assert.ok(TOOLS.includes(tool), tool);
  }
});
