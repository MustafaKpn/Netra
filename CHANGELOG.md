# Changelog

All notable changes are listed here. Versions follow
[Semantic Versioning](https://semver.org/).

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
