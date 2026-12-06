# Security

## Reporting a vulnerability

Please report security problems privately, not in a public issue.

Use GitHub's private reporting: on the repository page open
**Security → Report a vulnerability**
(<https://github.com/MustafaKpn/netra/security/advisories/new>).

Include what you found, how to reproduce it, and which version you used
(`netra --version`). Use made-up addresses in examples.

## What the app is designed to protect

Netra shows which addresses your computer talks to. That is
sensitive, so the design goals are:

| Goal | How |
|---|---|
| Only you can see your traffic | The interface listens on `127.0.0.1` only. Every request needs a private session cookie, and the saved database is readable only by your user (`0600`). |
| Other websites cannot read it | Requests with a foreign `Host` header are refused (protects against DNS rebinding). Changes need a custom request header that other sites cannot send. The cookie is `HttpOnly` and `SameSite=Strict`. |
| Hostile traffic cannot attack the interface | Everything taken from packets is escaped before display, and the page's Content-Security-Policy forbids inline scripts and outside resources. |
| As little as possible runs as administrator | Only `capture_helper.py` (standard library only) may run elevated. It opens one packet socket, writes packets to its output, and exits when the app closes. It never writes files or opens connections. |
| Nothing leaves the computer unasked | No telemetry, no automatic update checks, no online lookups. "Look up name" and the lessons' DNS lookup tool ask your own DNS server (the one in `/etc/resolv.conf`), one question per click, and only when you click. The lookup tool is switched off in demo mode. `--update` and `--check-update` contact GitHub, and only when you run them. |
| The practice web server stays on this computer | The HTTP lesson can start a second, tiny web server. It runs only after you press Start, listens on `127.0.0.1` only, serves five fixed pages, reads no files, keeps nothing, and stops by itself after 20 minutes. It needs no cookie, so any program on this computer can read those fixed pages while it runs. It never serves your traffic or your data. |
| Updates cannot be swapped for something else | `--update` only downloads this project's own release files over HTTPS, checks them against the SHA-256 that GitHub publishes, and shows the install command before running it. |
| Packet contents are not kept | The first bytes of recent packets are held in memory for the details panel and are never written to disk. |

## Known limits

- Anyone who can run programs **as your user** can read your saved history,
  just like your other files.
- Running the whole app with `sudo` works but gives the web server
  administrator rights too. Prefer the `wireshark` group or the
  **Enable full capture** button.
- The app observes traffic; it does not block anything.

## Use it responsibly

Only inspect networks and computers you own or are allowed to monitor.
