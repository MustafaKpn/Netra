# Changelog

All notable changes are listed here. Versions follow
[Semantic Versioning](https://semver.org/).

## 2.3.0

### Added

- **Average speed over time, per interface.** The Interfaces screen has a new
  chart: pick an interface and a period (last hour, 24 hours, 7 days, 30 days,
  90 days or 1 year) and see its average receive and send speed. Hover for the
  highest speed in each point; the Table button gives the numbers.
- Speeds are read from the system's own counters once a second while Netra
  runs, so the chart works without capture permission. Time when Netra was
  closed, the computer was asleep or the interface was not connected is left
  blank, never drawn as zero, and the text under the chart says how much of
  the period was really measured.
- One year is kept in a small space: one row per interface per minute for
  8 days, then one row per hour (about 8,800 rows per interface per year).
  Interfaces you chose not to record are not logged, and "Delete all saved
  data" removes the speeds too.

### Changed

- Line charts can now show gaps instead of joining across missing data.

## 2.2.0

### Added

- **Company logos in the Addresses list.** The "Network owner" column now
  shows the owner's logo beside its name when Netra has one: 316 logos
  covering 1,010 of the 91,062 networks in the bundled owner list, among them
  Google, Cloudflare, Apple, Meta, Akamai, GitHub, Netflix, Verizon and
  Vodafone. The name is always still written, so nothing depends on the
  picture.
- The logos ship inside the app (`web/logos.svg`), like the flags. Nothing is
  fetched from the internet to show them.
- `tools/build_logos.py` rebuilds them from theSVG, a collection that gathers
  Simple Icons and others. See `THIRD_PARTY_NOTICES.md` for licences and the
  trademark note.

## 2.1.1

### Fixed

- **`netra --update` said "The newest release has no .deb file to install"**
  although the file was there. The project's page is written
  `MustafaKpn/Netra`, with a capital N, and the updater only accepted the
  name in small letters. It now ignores capitals, as GitHub does.

### Upgrading from 2.0.0 or 2.1.0

Those versions carry the fault, so their own `--update` cannot fetch this
one. Run `./install.sh` from a fresh copy of the project, or download the
`.deb` from the releases page, once. After that, `netra --update` works.

## 2.1.0

### Added

- **Module 2 of the course: five new lessons** (7 to 11), about the part of
  the network you use directly.
  - **DNS: the phone book.** Question, answer, the ID that pairs them, the
    time to live, and how a name is written in bytes.
  - **DNS in depth.** The tree of servers, the walk a resolver does for you,
    eight record types, aliases, and the pointer that saves space.
  - **HTTP: how the web talks.** Methods, status codes, and the headers
    behind redirects, cookies and "not modified".
  - **Programs and ports.** Who picks port numbers, and what comes back from
    an open, a closed and a filtered port.
  - **Other everyday protocols.** A five-question method for any protocol,
    tried on NTP, mDNS, SSDP and SSH.
- **Lessons now build on each other in the open.** Each one starts by naming
  the lessons it builds on and what is new, then goes from simple to hard.
- **Six new practice scenarios:** DNS basics, DNS records, DNS walk, HTTP
  session, open and closed, everyday protocols.
- **A DNS lookup tool inside the DNS lessons.** It asks one real question and
  shows every record of the answer, how long each may be kept, and which
  server answered. It asks the DNS server your computer already uses, and
  only when you press the button. It is switched off in demo mode.
- **A practice web server inside the HTTP lesson**, for real, readable HTTP.
  It runs on this computer only, starts when you press the button, and stops
  by itself after 20 minutes.
- **Inside this packet explains more.**
  - DNS: every flag, the authority and additional records, and mail, text,
    alias, name-server and reverse records.
  - NTP: stratum and the four timestamps.
  - mDNS and SSDP get their own boxes.
  - HTTP: what each common header is for, and the body.
  - ICMP errors: the reason, and the packet that caused the error.

### Changed

- The Details column says more: "Referral … ask ns1.lab.example", "Answer MX
  …", "NTP reply (version 4, stratum 2)", "Destination unreachable (port
  unreachable)".
- A DNS record in the packet view reads `name TYPE data`, as DNS tools write
  it (it was `name = data`).
- While you work on a practical, the hint strip follows that practical, not
  the first unfinished task of the lesson.

## 2.0.0

### Changed

- **The app is now called Netra** (it was Network Inspector). The command is
  `netra`, the package is `netra`, and the project lives at
  `github.com/MustafaKpn/netra`.
- Saved data moves by itself: the first start renames
  `~/.local/share/network-inspector` to `~/.local/share/netra`.
- Installing the `netra` package removes the old `network-inspector` package.

### Upgrading from 1.x

`network-inspector --update` in a 1.x copy cannot find this release, because
the file names changed. Download the `.deb` or wheel from the releases page,
or run `./install.sh` from a fresh copy of the project, once. After that,
`netra --update` works as before.

## 1.4.5

### Changed

- **Responses (received) are orange, requests (sent) are yellow-green,** in
  the packet list, the sidebar, every chart and every lesson diagram.
- **More colour, in light tints on the dark theme.** Each protocol has its own
  colour wherever it appears, each section icon in the sidebar has one, and
  the numbers on the Statistics tiles are drawn in their tile's colour.

- The app icon uses the new colours: a yellow-green magnifier with an orange
  pulse on a dark tile.

### Fixed

- `./install.sh` now replaces an installed copy that has the same version
  number. Before, a rebuilt package was silently skipped.

## 1.4.4

### Changed

- **Olive green is the accent; blue is gone.** The current section, selected
  rows, pressed buttons, the keyboard ring, received traffic and "connected"
  are olive green.
- **Yellow is the highlight.** The main button, the "new" marker, the bytes
  of a pressed packet field and selected text are a yellow fill with dark
  text.
- **Received is deep olive green, sent is yellow** in every chart, bar and
  arrow. The two differ in lightness as well as colour, so they are easy to
  tell apart.

## 1.4.3

### Changed

- **Neutral colours with one blue accent** replace the navy palette. Light is
  near-black text on a pale grey page with white panels; dark is near-black
  with off-white text. Every pair is still measured (text 7:1, small labels
  4.5:1, outlines and chart lines 3:1).
- The gold keyboard ring and gold outlines are gone. The focus ring is the
  blue accent, and amber notices are a soft tint with words, with no border.
- The sidebar follows the theme instead of always being dark.
- **Olive green joins the blue.** Sent traffic, "connected", finished lessons
  and the lesson progress bar are olive; received stays blue.
- **Statistics has a colour per kind of number.** Each tile has its own dot
  and a faint wash (blue, olive, violet, teal, clay, rose), and each card
  title carries a matching dot.

## 1.4.2

### Changed

- **A new look: navy ink on pale paper.** White panels with soft corners, a
  navy sidebar in both themes, one green accent for "selected" and "done",
  and amber for anything that asks for attention. The dark theme is the same
  navy turned over. The layout is unchanged.
- **Three typefaces, shipped with the app:** IBM Plex Sans for the interface,
  IBM Plex Mono for addresses and numbers, Space Grotesk for titles. Nothing
  is loaded from the internet.
- **Text sizes follow one scale of six steps.** The smallest text is now 12
  units instead of 9.5, so small labels are easier to read.
- **Attention stops at amber.** Paused, limited and demo states are amber
  with words. Red is used once, on "Delete all saved data".
- Received is blue and sent is amber in every chart, list and diagram.
- Nothing animates on a loop any more; the recording dot is steady.
- Buttons are in sentence case and show hover, pressed, focus and disabled
  states. Controls grow to 44 units on touch screens.

### Added

- A "Skip to the content" link as the first Tab stop, and moving to another
  screen puts keyboard focus at the start of that screen.
- `docs/FRONTEND.md`: the frontend standards this interface follows, with the
  colour and type tokens.
- `tests/test_frontend.py` checks them: contrast of every colour pair in both
  themes, no colour or text size outside the tokens, fonts bundled with their
  licences, nothing loaded from the internet, named controls.

### Fixed

- In a narrow window the Size column of the packet list was cut off.
- At large text sizes the Pause button could be pushed out of the top bar.

## 1.4.1

### Changed

- **New colours, with more contrast.** Dark is now a deep slate blue with
  off-white text instead of near-black; light is white panels on a pale grey
  page. Panels stand out from the page, secondary text and small labels are
  brighter, and buttons and fields have a clearly visible outline.
- Every colour pair is measured: text is at least 7:1 against its background,
  small labels and links at least 4.5:1, and control outlines, chart lines,
  icons and the focus ring at least 3:1. In the light theme the orange "sent"
  series is darker, so it no longer falls below 3:1.
- The interface follows the system's "more contrast" setting and forced
  colours (for example Windows High Contrast).
- Scrollbars have their normal width again, so they are easier to grab, and
  selected text uses the accent colour.

### Fixed

- The "Back to lesson" strip appeared on other screens after merely opening a
  lesson. It now appears only once you press a button in the lesson's
  practical.

## 1.4.0

### Added

- **Learn: a practical networking course inside the app.** A new **Learn**
  screen (key `5`) teaches networking from zero, one short lesson at a time.
  Every lesson has a diagram, numbered steps, a practical that drives the
  app, and questions to check yourself. This version ships the first two
  modules (6 lessons): how the lessons work, what you are allowed to inspect,
  packets, layers, the three kinds of address, and reading the bytes of a
  packet. The outline lists all 44 planned lessons; the rest arrive module by
  module.
- **Practice traffic.** Lesson buttons play short, scripted scenarios so the
  packet a lesson talks about is always there, even offline. Practice packets
  are built in memory, are never sent to the network, appear on an interface
  called `lab`, and are never saved or counted in Statistics.
- **Tasks that check themselves.** "Open the packet that starts the
  connection": the lesson ticks the task off when you open the right packet,
  and gives a hint when you do not. Progress is remembered.
- **Inside this packet.** The packet details now take the packet apart layer
  by layer (link, IPv4/IPv6, ARP, TCP with options, UDP, ICMP, DNS, TLS, HTTP)
  with a plain-language note on each field. Press a field and its bytes light
  up in the hex view.
- The sender's hardware (MAC) address is kept for each packet and shown in
  the link layer.
- Filters: `is:lab` (or `-is:lab` to hide practice traffic) and `lab:3` for
  one practice run.

## 1.3.0

### Added

- **Text size.** Choose Small, Normal, Large, Larger or Largest under
  Settings, or press `+` and `-` anywhere (`0` returns to Normal). The whole
  interface grows with the text, including rows, buttons and charts, and the
  choice is remembered.
- The interface also follows your browser's and operating system's own
  text-size setting.

### Changed

- When the packet list runs out of room (a small window or large text) it
  drops its least important columns first: Interface, then Program, then
  Details. Clicking a row still shows everything.

## 1.2.1

### Fixed

- Demo mode shows traffic immediately instead of sometimes starting empty.
- A test that depended on that timing no longer fails at random.

## 1.2.0

### Added

- **`--update`:** downloads and installs the newest published version, after
  verifying its checksum and asking first. **`--check-update`** only reports.
  The app still never contacts the internet on its own.

### Changed

- **New look:** a quiet instrument-panel style. Boxes are flat panels with
  hairline outlines and corner marks; buttons are square with small uppercase
  labels; addresses, sizes and times use a monospace font. Works in both the
  light and dark theme.
- The top bar shows live counters for connections, addresses and new
  addresses in this session.
- The Pause button shows a pause or play mark.
- Statistics and interface boxes are built as `<article>` elements with a
  header (and footer for actions), and adapt to their own width.

### Fixed

- The details panel no longer dims the page behind it.
- Interface cards no longer overflow at window widths where they are at
  their narrowest.
- Link speeds of 1000 Mbit/s and above are shown in Gbit/s.

## 1.1.0

### Added

- **Connections view** on the Traffic screen: one row per connection with
  totals and live speed, sortable.
- **Labels and a watchlist** for addresses. Labels appear everywhere the
  address does; watched addresses get a star.
- **New-address detection:** addresses never seen before are marked "New".
  Filter with `is:new`.
- **Demo mode** (`--demo`): sample traffic for trying the app without
  permissions. Nothing is saved.
- **Setup check** (`--doctor`): explains which capture mode you will get and
  how to fix what is missing.
- **Keyboard shortcuts:** `/`, `1`–`4`, `P`, `C`, arrows, `Enter`, `Esc`.
- One-click filters in the details panel (address, program, protocol, country).
- New filter keywords: `is:new`, `is:watched`, `is:labeled`, `label:`.
- `install.sh`, a `Makefile`, continuous integration and a release workflow.
- Setup guide, architecture guide, contributing and security documents.

### Changed

- The interface code is split into small ES modules, one per screen.
- The theme follows the system by default; Light/Dark/System is chosen in
  Settings.
- Navigation uses real links, so the back button and bookmarks work.
- Dialogs use the native `<dialog>` element; tables have keyboard-reachable,
  sortable headers.
- Sizes use decimal units (kB, MB) consistently.
- Databases from 1.0.0 are upgraded automatically.

### Fixed

- A refused POST request could leave its body to be read as a second request.

## 1.0.0

- First version: live traffic with country flags, saved address book with
  call history, statistics, interfaces, `.deb` and wheel packaging.
