// The Learn screen: a networking course whose practicals drive this app.
//
// The course outline is learn/index.json. Each lesson is one HTML file in
// learn/ with the same five parts: one sentence, a diagram, how it works, a
// practical, and checks. Lessons are our own files, so their HTML is trusted.
//
// Lesson buttons carry data-do="scenario:web-visit" (see learncore.js).
// A lesson may also place a tool with data-tool="dns-lookup" (see learntools.js).
// A task is an element with data-task and data-match: it is ticked off when
// the learner opens a packet that matches.

import { $, $$, esc, toast, announce } from './dom.js';
import { app, on, emit } from './state.js';
import { api } from './api.js';
import { lessonList, progressOf, nextLesson, parseAction, taskMatches } from './learncore.js';
import { mountTools } from './learntools.js';

const state = {
  lessons: [],          // flattened outline
  course: null,
  done: new Set(),      // ids of finished lessons
  tasks: new Set(),     // "lesson-id/task-id" of finished tasks
  current: null,        // the lesson on screen
  practical: false,     // a practical button of that lesson was pressed
  section: null,        // the practical that button belongs to
  loaded: false,
};

const toc = $('#learn-toc'), page = $('#learn-page'), bar = $('#lesson-bar');

// ---------------------------------------------------------------- outline
function marker(lesson) {
  if (!lesson.ready) return '<span class="tag">Soon</span>';
  return state.done.has(lesson.id)
    ? '<span class="tick done" title="Done">✓</span>'
    : '<span class="tick" title="Not done yet"></span>';
}

function drawOutline() {
  const p = progressOf(state.lessons, state.done);
  const modules = state.course.modules.map((module, index) => {
    const lessons = state.lessons.filter((lesson) => lesson.moduleNumber === index);
    const items = lessons.map((lesson) => {
      const label = `<span class="n">${lesson.number}</span><span class="t">${esc(lesson.title)}</span>${marker(lesson)}`;
      const current = state.current?.id === lesson.id ? ' aria-current="page"' : '';
      return lesson.ready
        ? `<li><a href="#learn/${esc(lesson.id)}"${current}>${label}</a></li>`
        : `<li><span class="soon">${label}</span></li>`;
    }).join('');
    return `<section><h3>${index}. ${esc(module.title)}</h3><ol>${items}</ol></section>`;
  }).join('');
  toc.innerHTML = `
    <div class="learn-progress">
      <label for="learn-bar">${p.done} of ${p.ready} lessons done</label>
      <progress id="learn-bar" max="${p.ready}" value="${p.done}"></progress>
      <span class="muted">${p.total - p.ready} more lessons arrive in later versions</span>
    </div>${modules}`;
}

// ---------------------------------------------------------------- pages
function showHome() {
  state.current = null;
  const next = nextLesson(state.lessons, state.done);
  const p = progressOf(state.lessons, state.done);
  page.innerHTML = `
    <header class="lesson-h"><p class="eyebrow">A practical networking course</p>
      <h2>Learn how networks work, by watching your own</h2></header>
    <p class="lead">Each lesson explains one idea, then lets you see it happen in this app.</p>
    <ul class="plain">
      <li><b>Short.</b> One idea per lesson, 10 to 15 minutes.</li>
      <li><b>Visual.</b> Every lesson has a diagram.</li>
      <li><b>Hands-on.</b> Every lesson has a practical with buttons that play practice traffic.</li>
      <li><b>Checked.</b> Tasks tick themselves off when you find the right packet.</li>
      <li><b>Safe.</b> Practice traffic is made up. Nothing is sent to the network.</li>
    </ul>
    <p>${next
    ? `<a class="btn primary" href="#learn/${esc(next.id)}">${p.done ? 'Continue' : 'Start'}: ${esc(next.title)}</a>`
    : '<b>You finished every lesson that exists so far.</b> More arrive with the next versions.'}</p>
    <h3>The route</h3>
    <ol class="route">${state.course.modules.map((module) =>
    `<li><b>${esc(module.title)}.</b> ${esc(module.about)}</li>`).join('')}</ol>`;
  page.scrollTop = 0;
  drawOutline();
  updateBar();
}

async function showLesson(id) {
  const lesson = state.lessons.find((item) => item.id === id && item.ready);
  if (!lesson) { showHome(); return; }
  let html;
  try {
    const response = await fetch(`learn/${encodeURIComponent(lesson.id)}.html`);
    if (!response.ok) throw new Error(`Lesson not found (${response.status})`);
    html = await response.text();
  } catch (err) { toast(err.message); showHome(); return; }

  state.current = lesson;
  state.practical = false;
  state.section = null;
  const after = state.lessons.find((item) => item.number > lesson.number && item.ready);
  page.innerHTML = `
    <header class="lesson-h">
      <p class="eyebrow"><a href="#learn">All lessons</a> · Module ${lesson.moduleNumber}: ${esc(lesson.module)} · Lesson ${lesson.number} · about ${lesson.minutes} min</p>
      <h2>${esc(lesson.title)}</h2>
    </header>
    ${html}
    <footer class="lesson-f">
      <button type="button" class="btn" id="lesson-done" aria-pressed="false"></button>
      ${after ? `<a class="btn primary" href="#learn/${esc(after.id)}">Next: ${esc(after.title)}</a>`
    : '<span class="muted">This is the last lesson so far. More arrive with the next versions.</span>'}
    </footer>`;
  page.scrollTop = 0;
  mountTools(page);
  drawTasks();
  drawDoneButton();
  drawOutline();
  updateBar();
}

function drawDoneButton() {
  const button = $('#lesson-done');
  if (!button || !state.current) return;
  const done = state.done.has(state.current.id);
  button.setAttribute('aria-pressed', String(done));
  button.textContent = done ? '✓ Lesson done' : 'Mark lesson as done';
}

// ---------------------------------------------------------------- tasks
const taskKey = (el) => `${state.current.id}/${el.dataset.task}`;

/** Tasks of the lesson on screen that are not ticked off yet, in order. */
const openTasks = () => (state.current
  ? $$('[data-task]', page).filter((el) => !state.tasks.has(taskKey(el))) : []);

/**
 * The task to talk about: the first open one in the practical the learner is
 * working on, or else the first open one of the lesson.
 */
function nextTask(pending = openTasks()) {
  return pending.find((el) => state.section?.contains(el)) || pending[0];
}

function drawTasks() {
  for (const el of $$('[data-task]', page)) {
    const done = state.tasks.has(taskKey(el));
    el.classList.toggle('done', done);
    let status = $('.task-state', el);
    if (!status) {
      status = document.createElement('span');
      status.className = 'task-state';
      el.prepend(status);
    }
    status.textContent = done ? '✓ Done' : 'Task';
  }
}

/** The learner opened a packet somewhere in the app: does it finish a task? */
function checkTask(row) {
  const pending = openTasks();
  if (!pending.length) return;
  const hit = pending.find((el) => taskMatches(JSON.parse(el.dataset.match), row));
  if (!hit) {
    // Only comment on practice packets; real traffic is not part of the task.
    const hint = nextTask(pending).dataset.hint;
    if (row.lab && hint) toast(`Not that one. Hint: ${hint}`, 6000);
    return;
  }
  state.tasks.add(taskKey(hit));
  api('/api/learn', { task: taskKey(hit), done: true }).catch(() => {});
  drawTasks();
  updateBar();
  toast('Correct. That task is done.');
  announce('Task done');
}

// ---------------------------------------------------------------- practical buttons
async function runAction(button) {
  const action = parseAction(button.dataset.do);
  if (!action) return;
  state.practical = true;          // from here on, the lesson bar follows the learner
  state.section = button.closest('.practical');
  if (action.kind === 'view') { emit('show-view', action.value); return; }
  if (action.kind === 'filter') { emit('set-filter', action.value); return; }
  button.disabled = true;
  try {
    const result = await api('/api/scenario', { name: action.value });
    emit('set-filter', `lab:${result.run}`);
    toast(`Playing ${result.packets} practice packets. Watch them arrive.`);
  } catch (err) { toast(err.message); }
  button.disabled = false;
}

/** The strip shown on other screens while a lesson is under way. */
function updateBar() {
  const lesson = state.current;
  bar.hidden = !lesson || !state.practical || app.view === 'learn';
  if (bar.hidden) return;
  const task = nextTask();
  $('#lesson-bar-text').innerHTML = `<b>Lesson ${lesson.number}: ${esc(lesson.title)}.</b> ${
    task ? esc(task.dataset.prompt || task.textContent.replace(/^Task/, '').trim())
      : 'No open tasks. Go back to continue.'}`;
}

// ---------------------------------------------------------------- set-up
async function load() {
  if (!state.loaded) {
    const response = await fetch('learn/index.json');
    state.course = await response.json();
    state.lessons = lessonList(state.course);
    state.loaded = true;
  }
  if (app.viewArg && state.current?.id === app.viewArg) {
    drawTasks();              // coming back from a practical: keep the page as it was
    updateBar();
  } else if (app.viewArg) await showLesson(app.viewArg);
  else showHome();
}

export function initLearn(info) {
  state.done = new Set(info.learn?.lessons || []);
  state.tasks = new Set(info.learn?.tasks || []);

  page.addEventListener('click', (event) => {
    const doer = event.target.closest('[data-do]');
    if (doer) { runAction(doer); return; }
    if (event.target.closest('#lesson-done') && state.current) {
      const id = state.current.id, done = !state.done.has(id);
      if (done) state.done.add(id); else state.done.delete(id);
      api('/api/learn', { lesson: id, done }).catch((err) => toast(err.message));
      drawDoneButton();
      drawOutline();
    }
  });
  $('#lesson-bar-back').addEventListener('click', () => {
    location.hash = `learn/${state.current.id}`;
  });
  on('view-shown', (name) => {
    if (name === 'learn') load().catch((err) => toast(err.message));
    else updateBar();
  });
  on('packet-opened', checkTask);
}
