# Changelog

All notable changes are listed here. Versions follow
[Semantic Versioning](https://semver.org/).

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
