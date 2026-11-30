# Contributing

Thanks for wanting to help. Bug reports, ideas and pull requests are welcome.

## Reporting a problem

Open an issue at <https://github.com/MustafaKpn/network-inspector/issues> with:

1. What you did.
2. What you expected.
3. What happened instead.
4. The output of `network-inspector --doctor`.

**Do not paste real traffic.** Replace addresses and host names you would not
want public with examples such as `203.0.113.5` and `example.com`. To report a
security problem, follow [SECURITY.md](SECURITY.md) instead of opening an issue.

## Working on the code

```sh
git clone https://github.com/MustafaKpn/network-inspector.git
cd network-inspector
sudo apt install python3-psutil     # the only runtime dependency
make demo                           # runs from this folder with sample data
make test                           # Python and JavaScript tests
```

There is no build step. Edit a file under `src/network_inspector/`, restart
`make demo`, and reload.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains where everything lives.

## Before you open a pull request

- `make test` passes.
- New behaviour has a test.
- Anything from the network or the user goes through `esc()` before it
  reaches HTML.
- No new runtime dependencies without discussing it in an issue first. The
  project runs on the Python standard library plus `psutil`, and plain
  browser JavaScript, on purpose.
- `capture_helper.py` stays tiny and standard-library only. It is the one file
  that can run as administrator.
- Test data is synthetic. Never commit capture files, databases or
  screenshots of real traffic. Screenshots come from `make screenshots`
  (demo mode).

## Style

- Python: clear names, docstrings that say why, lines up to about 90 characters.
- JavaScript: ES modules, one screen per file, screens talk through the
  message bus in `js/state.js`.
- Words in the interface are plain language: "Received", not "RX".

## Making a release (maintainers)

1. Update `__version__` in `src/network_inspector/__init__.py`.
2. Add the version to `CHANGELOG.md`.
3. Commit, then tag and push:

   ```sh
   git tag v1.2.0
   git push origin main v1.2.0
   ```

The release workflow builds the `.deb` and wheel and attaches them to a
GitHub Release.

Every change that reaches `main` gets its own version and release, so
`network-inspector --update` always offers the newest code. Use a patch number
(1.2.0 → 1.2.1) for fixes and a minor number (1.2.1 → 1.3.0) for new features.
