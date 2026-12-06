// The logic of the Learn tab that needs no page: reading the course outline,
// understanding lesson buttons, and checking tasks. Pure functions, unit-tested
// in tests/js/.

/**
 * Flatten the course outline (learn/index.json) into a list of lessons, each
 * knowing its number and its module.
 */
export function lessonList(course) {
  const lessons = [];
  for (const [index, module] of course.modules.entries()) {
    for (const lesson of module.lessons) {
      lessons.push({
        ...lesson, number: lessons.length + 1, ready: Boolean(lesson.ready),
        module: module.title, moduleNumber: index,
      });
    }
  }
  return lessons;
}

/** Counts for the progress bar. Only lessons that exist yet can be done. */
export function progressOf(lessons, doneIds) {
  const done = new Set(doneIds);
  const ready = lessons.filter((lesson) => lesson.ready);
  return {
    total: lessons.length,
    ready: ready.length,
    done: ready.filter((lesson) => done.has(lesson.id)).length,
  };
}

/** The first lesson that is ready and not done yet (or null when all are). */
export function nextLesson(lessons, doneIds) {
  const done = new Set(doneIds);
  return lessons.find((lesson) => lesson.ready && !done.has(lesson.id)) || null;
}

/** What a lesson button may do. */
export const ACTIONS = ['scenario', 'filter', 'view'];

/**
 * A lesson button says what it does in its data-do attribute:
 *   "scenario:web-visit"   play that practice traffic and show it
 *   "filter:-is:lab"       show Traffic with this filter
 *   "view:ifaces"          switch to another screen
 * Returns {kind, value}, or null when the text is not a known action.
 */
export function parseAction(text) {
  const colon = String(text || '').indexOf(':');
  if (colon < 1) return null;
  const kind = text.slice(0, colon), value = text.slice(colon + 1).trim();
  return ACTIONS.includes(kind) && value ? { kind, value } : null;
}

/**
 * Does the packet the learner opened satisfy a task?
 *
 * `want` comes from the task's data-match attribute, for example
 * {"lab": true, "info": "[SYN]", "dir": "out"}. `info` and `host` match when
 * the row's text contains the wanted text; `lab` is yes/no; everything else
 * must be equal.
 */
export function taskMatches(want, row) {
  for (const [key, wanted] of Object.entries(want)) {
    const have = row[key];
    if (key === 'lab') {
      if (Boolean(have) !== Boolean(wanted)) return false;
    } else if (key === 'info' || key === 'host') {
      if (!String(have ?? '').toLowerCase().includes(String(wanted).toLowerCase())) return false;
    } else if (String(have ?? '').toLowerCase() !== String(wanted).toLowerCase()) {
      return false;
    }
  }
  return true;
}

/** The tools a lesson may place on its page with data-tool (see learntools.js). */
export const TOOLS = ['dns-lookup', 'http-practice'];

/**
 * The records of a DNS lookup result as one flat list of table rows, in the
 * order they travelled: answers, then authority, then additional.
 */
export function lookupRows(result) {
  const sections = [['Answer', result.answers], ['Authority', result.authority],
    ['Additional', result.additional]];
  return sections.flatMap(([section, records]) => (records || []).map((record) => ({
    section, name: record.name || '.', type: record.tname, keep: record.keep, data: record.data,
  })));
}
