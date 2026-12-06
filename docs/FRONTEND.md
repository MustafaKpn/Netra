# Frontend standards

The rules every change to the interface follows. They are written so a
reviewer can check them and, where possible, so a test fails when one is
broken (`tests/test_frontend.py`).

They are adapted from a frontend standard written for a larger web product.
What did not apply to a small, local, no-build tool was left out (framework
rules, type-checker rules, page-speed budgets measured on phones over mobile
data). What stayed was rewritten for this code.

When two rules pull in different directions, the earlier section wins.

## 0. Covenants

These outrank everything below.

- **Attention stops at amber.** Nothing about the user's own traffic is ever
  an error. Limited capture, a paused recording, demo data, dropped packets
  and a new address are all "look at this", so they are amber, with an icon
  or a dot and words. Red is kept for one thing: a button that destroys
  data. An invalid entry in a form may also use it.
- **Describe what happened, not who is at fault.** "Sizes and packet details
  need permission to capture packets", never "You did not grant permission".
  "No answer from the server", never "The server failed".
- **Show only what the screen is for.** A column is not free because the
  capture produced it. The list shows what is needed to recognise a packet;
  everything else is one click away in the details panel.
- **Mirror, never invent.** The app shows what it captured. An unknown value
  reads "—" or says it is unknown. It is never a zero, a guess or a sample.
  Practice traffic and demo data are always labelled as such.
- **Only made-up data in the repository.** Fixtures, tests, screenshots and
  examples use documentation addresses (`192.0.2.0/24`, `203.0.113.0/24`,
  `2001:db8::/32`) and `.example` names. Never a real capture.

## 1. Accessibility (WCAG 2.2 level AA)

- **Use the element that already does the job.** `button` for actions,
  `a href` for navigation, `nav`, `main`, `header`, `table` with
  `th scope`, `dl` for facts about one thing, `label` for every field,
  `dialog` for dialogs, `details` for things that open. No `div` standing in
  for a control.
- **Everything works from the keyboard.** Tab reaches it, Enter or Space
  activates it, arrow keys move inside a list. Tab order follows the screen.
  No `tabindex` above 0.
- **One visible focus ring**, the same on every control (`:focus-visible`,
  2px, `--focus`). Never remove an outline without an equal replacement. A
  focused control is never hidden behind another layer.
- **A new screen moves focus to its start.** `showView()` focuses `main`, and
  a skip link is the first Tab stop.
- **ARIA fills gaps; it does not replace elements.** `aria-current="page"`
  on the current section, `aria-pressed` on toggles, `aria-sort` on sorted
  columns, `aria-label` on icon-only buttons, `aria-hidden="true"` on
  decorative icons, `role="status"` for things that change by themselves
  (the capture state, the toast).
- **Contrast is measured, not judged by eye,** in both themes. Text 4.5:1 at
  least (this project holds body text to 7:1), and 3:1 for anything else
  that carries meaning: control outlines, icons, chart lines, the focus
  ring.
- **Colour is never the only signal.** Sent and received have arrows and a
  legend. The current section is filled and bold. A pressed button is bold
  and underlined. A finished lesson has a tick.
- **Respect the user's settings.** Text size, zoom, light or dark, more
  contrast, forced colours and reduced motion all come from the browser or
  the system and are followed. Sizes are written in `--u` so they scale; the
  layout holds at 200% zoom.
- **Pointer targets are at least 24 × 24 CSS pixels** (`--control-sm`).
  Ordinary controls are 32 high. On a touch screen (`pointer: coarse`) every
  control grows to 44.
- **Diagrams and charts are named images.** `role="img"` with a `<title>`
  and `<desc>`, and the same information as text nearby (a caption, or the
  "Table" switch on a chart).

## 2. Every state, not only the happy one

Each screen says what it is doing in words.

| State | What it shows |
|---|---|
| Loading | "Starting…", "Waiting for traffic…". Space is kept, nothing jumps when data arrives. |
| Empty | Why it is empty and what will change it: "No connection matches these filters." |
| Error | What went wrong, in a toast; the rest of the screen keeps working. |
| Success | Confirmed in words and announced: "Correct. That task is done." |
| No permission | Limited mode: what still works, and one button to get the rest. |
| Illustrative | Demo data and practice traffic are labelled in amber. |

- Every control has hover, pressed, focus and disabled looks, and they are
  different from each other.
- A button that starts something slow is disabled until it finishes.
- Something destructive asks first, and the question names what is deleted.

## 3. Progressive enhancement

- The page is plain HTML and CSS first. Scripts add behaviour.
- When a browser feature is missing there is a fallback, not a dead end (the
  hex view falls back to `<mark>` when highlights are unsupported).
- Nothing is loaded from the internet. Fonts, flags and data ship with the
  app.

## 4. Design tokens

All of them live in section 1 of `web/style.css`. A rule never contains a
colour, a font or a text size of its own.

**Colours are named for the job, not the shade.**

| Token | Job | Light | Dark |
|---|---|---|---|
| `--page` | behind everything | `#f7f7f8` | `#0c0c0e` |
| `--surface` | panels | `#ffffff` | `#151517` |
| `--surface-2` | raised or pressed | `#eeeef0` | `#212125` |
| `--ink` | text | `#111113` | `#f4f4f5` |
| `--ink-2` (`--ink-mid`) | secondary text | `#3b3b42` | `#c9c9d1` |
| `--ink-3` | small labels | `#5d5d68` | `#a0a0ac` |
| `--line` | hairlines, panel outlines | `#e6e6ea` | `#26262b` |
| `--edge` | outlines of controls | `#74747f` | `#7a7a86` |
| `--primary` | the main action: a yellow fill, dark text | `#f2d13d` | `#f2d13d` |
| `--accent`, `--focus`, `--series-in`, `--olive` | selected, pressed, the keyboard ring, received | `#66761f` | `#b3c45a` |
| `--series-in` | received: deep olive | `#4f6016` | `#6f8a26` |
| `--series-out`, `--series-out-fill` | sent: yellow (gold line, yellow fill) | `#a88200`, `#f2d13d` | `#f2d13d` |
| `--good` | connected, recording, done | `#56641a` | `#b3c45a` |
| `--hue-violet`, `-teal`, `-clay`, `-rose` | one colour per kind of number on Statistics | `#6d4bd8` `#0f7c84` `#b4532a` `#b8336a` | `#a996ff` `#4cc3cc` `#f09a6c` `#f08ab0` |
| `--amber` | attention | `#a8690a` | `#e5a83b` |
| `--danger` | a destructive button | `#b3261e` | `#ffb4ab` |

- **Neutral greys, olive green and yellow.** The greys carry no hue. Olive
  green is the accent: selected, focused, received, connected, done. Yellow
  is a fill with dark text: the main button, a highlighted field, a "new"
  marker. Yellow is never a thin line or text on white, where it would not
  be readable. Received is a deep olive and sent is yellow: they differ in
  lightness as well as hue, so the pair stays apart for every kind of
  colour vision.
- **Statistics gets a colour per kind of number.** Each tile has a dot and a
  faint wash in its own colour, and the card that breaks that number down
  carries the same dot. It is decoration: the label always says it too.
- **Attention is a tint, not an outline.** An amber notice has a soft amber
  fill, a dot or icon, and words. No coloured border.
- **Never pure black on pure white.** Near-black ink on a pale grey page; in
  the dark theme near-black panels with off-white text.
- **The toast is always dark.** It sets `color-scheme: dark`, so every token
  inside resolves to its dark value. There is no second set of colours.
- **Changing a token means measuring it again** against `--page`,
  `--surface` and `--surface-2`, in both themes.

**Type: three faces, six sizes.**

- IBM Plex Sans for the interface, IBM Plex Mono for data (addresses, sizes,
  times, bytes), Space Grotesk for titles.
- Sizes come from the scale: `--t-caption` 12, `--t-label` 13, `--t-body`
  14, `--t-subhead` 15, `--t-lead` 18, `--t-title` 26. A screen uses three
  or four of them. Weight and colour do the rest.
- Numbers that line up in a column use tabular figures.

**Shape and space.**

- Radii: `--radius` 8 for controls, `--radius-lg` 10 for panels, `--pill`
  for status, `--radius-sm` 4 for small marks.
- Space comes in steps of 4 design units. Related things sit close;
  separate sections get clear room.
- Hairlines are 1px and do not scale.

**Motion.**

- Two durations: `--motion-fast` (120ms) for hover and press,
  `--motion-state` (180ms) for a panel opening.
- Motion only marks a change of state. Nothing runs on a loop.
- With reduced motion, nothing slides.

## 5. Components

One look per job, the same on every screen. Reuse before writing a new one;
make a shared class the third time something repeats.

| Class | Job |
|---|---|
| `.btn` | an ordinary action |
| `.btn.primary` | the main action of a screen. One per screen. |
| `.btn.ghost` | a quiet action in a toolbar |
| `.btn.danger` | destroys something |
| `.seg` | a choice between views of the same data |
| `.pill` | the state of the capture: a dot and words |
| `.tag`, `.badge`, `.chip` | a fact about a row, a marker, a value |
| `.banner` | a notice that asks for attention |
| `.card`, `.tile` | a panel, a single number |
| `.table`, `.vtable` | data in rows; wide tables scroll inside their own box |

- Tables keep a sticky header, sortable columns say how they are sorted, and
  a row opens its details with Enter as well as a click.
- A screen that does not fit drops its least important column first
  (container queries in section 6 of the stylesheet), then scrolls inside
  its own box. The page itself never scrolls sideways.

## 6. Words

- Plain words. An acronym is spelled out the first time a screen uses it.
- Sentence case for buttons and titles. Capitals only for small labels.
- Placeholders and examples are generic: `lab.example`, never a real site.

## 7. Code

- No build step, no framework, no dependency. ES modules, one concern per
  file, messages on the bus in `js/state.js`.
- Untrusted text goes through `esc()` before it enters HTML.
- Comments say why, not what.
- A change to setup, conventions or these rules updates the docs in the same
  commit.

## 8. Before a change is done

- [ ] `python3 -m unittest discover -s tests` and `node --test tests/js/*.mjs` pass.
- [ ] Nothing about traffic is red; notices name a cause.
- [ ] The whole change works with the keyboard alone, and the focus ring is
      always visible.
- [ ] Looked at in light and dark, at the largest text size, and in a window
      about 720px wide (`python3 tools/screenshots.py <folder>`).
- [ ] Loading, empty and error states exist and say something useful.
- [ ] No colour, font or text size outside the tokens.
- [ ] Any new or changed colour pair was measured.
