# How the code is organised

This page is for anyone who wants to read or change the code. It explains the
moving parts in the order data flows through them.

## The big picture

```
   network card
        │  raw packets
        ▼
┌──────────────────┐   pcap stream    ┌───────────────┐
│ capture backend  │ ───────────────▶ │   decode.py   │  bytes → {src, dst, ports,
│ (capture.py)     │                  └───────┬───────┘          protocol, summary}
└──────────────────┘                          ▼
                                      ┌───────────────┐
        interfaces, programs ───────▶ │   engine.py   │  rows, connections,
        (ifaces.py)                   │               │  addresses, per-minute totals
        country, owner ─────────────▶ │               │
        (geo.py)                      └───┬───────┬───┘
                                 every 3 s│       │ in memory
                                          ▼       ▼
                                   ┌──────────┐ ┌────────────┐
                                   │ store.py │ │ server.py  │  127.0.0.1 only
                                   │ (SQLite) │ │ JSON + SSE │
                                   └──────────┘ └─────┬──────┘
                                                      ▼
                                              web/ (the interface)
```

One sentence each:

- **Capture** gets packets from the kernel.
- **Decode** turns bytes into a small summary.
- **Engine** keeps the live list, groups packets into connections, and
  remembers addresses and statistics.
- **Store** saves addresses, calls and statistics in SQLite.
- **Server** hands all of that to the interface in the browser window.

## Words used in the code

| Word | Meaning |
|---|---|
| **packet** | one captured network packet |
| **row** | the small record describing one packet in the live list |
| **flow** | one connection: every packet between a local port and a remote address and port |
| **call** | a flow, once saved to the database (this is the "when it was called" log) |
| **address** | a unique remote IP and everything learned about it |
| **bucket** | one minute of traffic totals, used by the charts |
| **mark** | a user's label and/or watchlist flag on an address |
| **scope** | what kind of address it is: public (internet), private (LAN), loopback, multicast… |

## Python files (`src/netra/`)

| File | Job |
|---|---|
| `app.py` | Command line. Builds the pieces, opens the window, shuts down cleanly. |
| `capture.py` | Chooses and runs a capture backend; parses the pcap stream they emit. |
| `capture_helper.py` | The only code that may run as administrator. Opens a packet socket and writes pcap to stdout. Standard library only, no imports from the app. |
| `decode.py` | IPv4, IPv6, TCP, UDP, ICMP, ARP, plus DNS answers, TLS server names and HTTP request lines. Never raises on bad input. |
| `engine.py` | The centre. Read its docstring first. |
| `store.py` | All SQL lives here. Four tables: `addresses`, `calls`, `buckets`, `speeds`. |
| `ifaces.py` | Interface list and speeds, and the "local port → program" map (via psutil). |
| `geo.py` | Offline IP → country and IP → network owner lookups. |
| `server.py` | Local web server: static files, JSON API, live event stream. |
| `demo.py` | Demo mode: fake interfaces and a generator of realistic sample packets. |
| `dissect.py` | Takes one packet apart layer by layer, with a note and byte positions for every field. Runs only when a packet is opened. Never raises on bad input. |
| `scenarios.py` | Lesson scenarios: short scripted practice traffic with correct checksums and sequence numbers, fed to the engine as `lab` packets. |
| `dnsmsg.py` | Reads a whole DNS message: flags, question, and the answer, authority and additional records of every common type. Used by `dissect.py` and `lookup.py`. Never raises on bad input. |
| `lookup.py` | The lessons' DNS lookup tool. Builds one question by hand, sends it to the DNS server in `/etc/resolv.conf`, and returns the parsed answer. Sends only when asked. |
| `practice.py` | The HTTP lesson's practice web server: fixed pages on `127.0.0.1`, started on request, stops by itself. |
| `doctor.py` | `--doctor`: checks the setup and prints fixes. |
| `updater.py` | `--update` / `--check-update`: the only code that contacts a server on the internet by its own choice (GitHub), and only on request. |

### Capture backends

Every backend feeds the same two engine methods, so they are interchangeable:

```python
engine.on_packet(ts, ifname, pkttype, ethertype, data, wire_len)   # full capture
engine.on_connection(ts, transport, lip, lport, rip, rport)        # limited mode
```

| Backend | Needs | Notes |
|---|---|---|
| `dumpcap` | Wireshark's dumpcap + `wireshark` group | Child process, pcap on stdout |
| `helper` | root, or approval through pkexec | `capture_helper.py`, same pcap format |
| `connections` | nothing | Polls the kernel connection table; no sizes |
| demo | nothing | `demo.DemoBackend`, builds packets in memory |

To add a backend, produce packets and call `engine.on_packet`. Nothing else
needs to change.

### Threads

| Thread | Does | Touches disk? |
|---|---|---|
| capture | `on_packet` → decode → update memory | no |
| flusher | every 3 s, writes accumulated changes to SQLite | yes |
| system monitor | interface speeds and the port → program map | reads `/proc` |
| HTTP (one per request) | reads memory and SQLite | reads |

One lock (`Engine.lock`) guards all in-memory state. The hot path never waits
on the disk.

### Database

SQLite, at `~/.local/share/netra/inspector.db`, file mode `0600`.

| Table | One row per | Key columns |
|---|---|---|
| `addresses` | unique remote IP | country, owner, names, ports, programs, first/last seen, totals, `label`, `watched` |
| `calls` | connection | ip, started, ended, protocol, ports, program, bytes |
| `buckets` | minute × interface × protocol × country × program | bytes and packets in and out |
| `speeds` | interface × period (one minute; one hour once older than 8 days) | seconds measured, bytes in and out, highest speed in and out. Kept for 366 days. Read from the system's byte counters, so it needs no capture permission |
| `meta` | setting | JSON value |

New columns are added through `MIGRATIONS` in `store.py`, so older databases
upgrade themselves when opened.

### Web API

All under `http://127.0.0.1:<port>`, all requiring the session cookie.

| Method and path | Returns |
|---|---|
| `GET /api/state` | everything needed at start-up |
| `GET /api/stream` | server-sent events: `packets` batches and a one-second `tick` |
| `GET /api/flows` | current connections |
| `GET /api/packet?id=` | one row, the first bytes of the packet, and its `layers` (from `dissect.py`) |
| `GET /api/addresses?q=&scope=&country=&sort=&order=&limit=` | a page of the address book |
| `GET /api/address?ip=` | one address with its call log |
| `GET /api/stats?range=&iface=` | totals and chart data |
| `GET /api/interfaces` | interface cards |
| `GET /api/speeds?range=&iface=` | average speed of one interface over time (`1h` to `1y`); unmeasured periods are `null` |
| `POST /api/capture` | `{action: pause \| resume \| elevate \| restart}` |
| `POST /api/mark` | `{ip, label, watched}` |
| `POST /api/settings` | `{ignored_ifaces, retention_days}` |
| `POST /api/clear` | `{what: live \| saved}` |
| `POST /api/export` | writes CSV/JSON to the Downloads folder |
| `POST /api/resolve` | reverse DNS lookup for one address |
| `POST /api/scenario` | `{name}`: plays a lesson scenario, returns its run number |
| `POST /api/learn` | `{lesson, done}` or `{task, done}`: remembers course progress |
| `POST /api/lookup` | `{name, type}`: one real DNS question to this computer's DNS server; refused (409) in demo mode |
| `POST /api/practice` | `{action: start \| stop \| status}`: the practice web server of the HTTP lesson |
| `POST /api/quit` | stops the app |

## The interface (`src/netra/web/`)

Plain HTML, CSS and JavaScript modules. No framework, no build step, no
dependencies: edit a file and reload.

| File | Job |
|---|---|
| `index.html` | All markup: four screens, the details panel, the settings dialog. |
| `style.css` | All styles. Section 1 holds every colour as a `light-dark()` token, the type scale, and `--u`, the unit every size is written in. |
| `fonts/` | The three typefaces, served by the app itself, with their licences. |
| `theme-init.js` | Applies the saved theme and text size before first paint. |
| `js/main.js` | Start-up, navigation, live stream, keyboard shortcuts. |
| `js/state.js` | Shared values and the message bus. |
| `js/api.js` | `api(path, body)`: one function for talking to the server. |
| `js/dom.js` | Page helpers: `esc()`, flags, company logos, tooltip, toast, table row syncing. |
| `js/format.js` | Numbers and times as text. Pure, unit-tested. |
| `js/filter.js` | The filter language. Pure, unit-tested. |
| `js/textsize.js` | The text-size steps and their arithmetic. Pure, unit-tested. |
| `js/charts.js` | Line chart (with gaps for missing data), bar list and sparkline, drawn as SVG/HTML. |
| `js/traffic.js` | Traffic screen: filter bar and the virtual packet list. |
| `js/connections.js` | Connections view. |
| `js/addresses.js` | Addresses screen. |
| `js/stats.js` | Statistics screen. |
| `js/interfaces.js` | Interfaces screen. |
| `js/speed.js` | The average-speed-over-time chart on the Interfaces screen. |
| `js/speedtext.js` | Wording for that chart. Pure, unit-tested. |
| `js/drawer.js` | Details panel for a packet or an address. |
| `js/settings.js` | Settings dialog and theme. |
| `js/learn.js` | Learn screen: lesson list, lesson pages, practical buttons, tasks. |
| `js/learncore.js` | Outline, button and task logic of the Learn screen. Pure, unit-tested. |
| `js/learntools.js` | The tools a lesson can place on its page: the DNS lookup and the practice web server. |
| `learn/index.json` | The course outline: modules and lessons, in order. |
| `learn/<id>.html` | One lesson each. |

### How screens talk to each other

Screens do not import one another. They send messages through `state.js`:

```js
emit('open-address', '8.8.8.8');     // any screen can ask for the details panel
on('open-address', openAddress);     // drawer.js answers
```

The message names are listed at the top of `js/state.js`.

### Rules the interface follows

The full set, with the colour and type tokens, is in
[FRONTEND.md](FRONTEND.md). The ones that shape the code:

- **Escape everything.** Host names, URL paths, program names and labels come
  from the network or the user. They go through `esc()` before entering HTML.
  The page also forbids inline scripts through its Content-Security-Policy.
- **System theme by default.** A manual choice lives in Settings and is stored
  as `<meta name="color-scheme">`; CSS follows it with `light-dark()`.
- **Native elements first.** `<dialog>` for settings (modal) and details
  (non-modal popover), links for navigation, buttons inside sortable headers.
- **Every size scales.** Lengths are written as `calc(N * var(--u))`, where
  `--u` is one pixel at the default text size. Changing the text size (or the
  browser's font size) scales the whole interface. Scripts that measure
  things use `app.unit` for the same factor.
- **Colours are measured.** Every colour is a token in section 1 of
  `style.css`. Text is at least 7:1 against its background, small labels
  4.5:1, and control outlines, chart lines and icons 3:1. Check the
  ratio before changing a token (`tests/test_frontend.py` does); `--line` and
  `--border` are the only quiet ones, because they separate things that space
  already separates.
- **Attention stops at amber.** Nothing about traffic is shown in red. Red is
  only for a button that destroys data.
- **Colour is never the only signal.** The current section is filled and
  bold, pressed buttons bold and underlined, received/sent have a legend and
  arrows.
- **Neutral greys, olive green and yellow.** Olive is the accent, yellow a fill;
  attention is an amber tint with words, never a coloured outline.
- **Only draw what is visible.** The packet list renders about forty rows no
  matter how many it holds.

### Lessons

A lesson is one HTML file in `web/learn/`, listed in `learn/index.json`
(set `"ready": true` when the file exists). Lessons are part of the app, so
their HTML is trusted, but they contain no scripts: behaviour comes from
attributes that `js/learn.js` reads.

Every lesson has the same five parts, and `tests/test_learn.py` checks them:

| Part | Markup |
|---|---|
| The idea in one sentence | `<p class="lead">` |
| A diagram | `<figure class="diagram">` holding an inline `<svg role="img">` with `<title>` and `<desc>`. Use the `dg-*` classes in `style.css` so it follows the theme. |
| How it works | `<ol class="steps">`, one idea per step |
| A practical | `<section class="practical">` with buttons and tasks |
| Checks | at least three `<details class="quiz">` |

- **Buttons** say what they do in `data-do`: `scenario:web-visit` plays
  practice traffic and shows it, `filter:-is:lab` sets the Traffic filter,
  `view:ifaces` switches screen.
- **Tasks** are elements with `data-task="id"` and
  `data-match='{"lab": true, "info": "[SYN]"}'`. A task is ticked off when
  the learner opens a packet whose row matches. `data-prompt` is the short
  instruction shown on other screens, `data-hint` is shown after a wrong
  packet.
- **Practice packets** carry `lab: <run number>` in their row. The engine
  shows them in the live list and skips every accumulator, so they are
  never saved or counted.
- **Tools** are empty elements with `data-tool="dns-lookup"` (optional
  `data-name` and `data-type` set the starting values) or
  `data-tool="http-practice"`. `js/learntools.js` fills them in. A tool is
  real, not practice: it says what it will send before anything is sent, and
  tasks never depend on it, so every lesson can be finished offline.
- **A lesson says what it builds on** in `<p class="builds">`, right after
  the lead, and goes from simple to hard: the idea, how it works, then a
  "going deeper" part. A lesson with several practicals puts each in its own
  `<section class="practical">`; the hint strip follows the one whose
  button was pressed.
- **Tables** inside a lesson use `class="lesson-table"` inside a
  `<div class="tool-scroll">`, so a wide table scrolls in its own box.

## Tests

```sh
make test
```

| File | Covers |
|---|---|
| `tests/test_core.py` | decoding (including corrupt input), geo lookups, engine accounting, pcap parsing, the privileged helper's output |
| `tests/test_features.py` | labels, watchlist, new-address detection, database upgrade, demo mode, the HTTP API and its access rules |
| `tests/test_learn.py` | lesson scenarios, the packet anatomy, every field and byte a lesson points at, that every lesson file has all its parts and solvable tasks, the DNS lookup against a local stand-in server, the practice web server, the scenario, tool and progress API |
| `tests/js/*.test.mjs` | the filter language, number/time formatting, text-size steps, and lesson logic |

All test data is synthetic.

## Common changes

| I want to… | Start in |
|---|---|
| recognise another protocol | `decode.py` (`TCP_SERVICES`, `_tcp_payload`, `_l4`) |
| add a filter keyword | `web/js/filter.js` and `tests/js/filter.test.mjs` |
| add a column to the address book | `store.py` (`SCHEMA` + `MIGRATIONS`), then `web/js/addresses.js` |
| add a chart | `store.py` `stats()`, then `web/js/stats.js` |
| add a capture method | `capture.py` |
| refresh country/owner data | `tools/update_geodb.sh` |
| refresh README screenshots | `make screenshots` |
| write a lesson | `web/learn/` (see "Lessons" above) |
| add practice traffic for a lesson | `scenarios.py` (`SCENARIOS`) |
| explain another protocol's fields | `dissect.py` |
