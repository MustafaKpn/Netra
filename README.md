# Network Inspector

[![CI](https://github.com/MustafaKpn/network-inspector/actions/workflows/ci.yml/badge.svg)](https://github.com/MustafaKpn/network-inspector/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**See what your Linux computer is talking to, live, in a friendly window.**

Every connection gets a country flag, a name, the program that made it, and a
place in a saved address book that remembers when each address was called.
Everything stays on your computer.

![The Traffic screen showing live packets with country flags](docs/screenshots/traffic.png)

## What you get

| Screen | What it shows |
|---|---|
| **Traffic** | Every packet as a row: time, request or response, flag, who, protocol, size, program. Or switch to **Connections** for one row per connection with live speed. Filter as you type. |
| **Addresses** | Every unique address ever contacted, with country, network owner, names, programs, ports, totals, and a log of **when it was called**. Add your own labels and a watchlist. |
| **Statistics** | Totals and charts for the last hour up to all time: speed, data over time, countries, addresses, protocols, programs, interfaces. |
| **Interfaces** | Each network connection (Wi-Fi, Ethernet, VPN, virtual) with live speed and a switch to record it or not. |
| **Learn** | A practical networking course. Short lessons with diagrams, and practicals that play practice traffic for you to take apart. |

<table>
<tr>
<td><img src="docs/screenshots/statistics.png" alt="Statistics screen with charts"></td>
<td><img src="docs/screenshots/address-details.png" alt="Details of one saved address"></td>
</tr>
<tr>
<td><img src="docs/screenshots/connections.png" alt="Connections view"></td>
<td><img src="docs/screenshots/statistics-light.png" alt="Statistics screen in the light theme"></td>
</tr>
</table>

Screenshots are from demo mode, which uses made-up data.

## Learn networking with it

![A lesson about layers, with a diagram of nested envelopes](docs/screenshots/learn.png)

The **Learn** screen is a networking course that uses the app as its lab.

- **From zero.** It starts at "what is a packet". No background needed.
- **One idea per lesson**, 10 to 15 minutes, always in the same five parts:
  the idea in one sentence, a diagram, how it works, a practical, checks.
- **Practicals drive the app.** A button plays a few made-up practice
  packets. You open them, look inside, and the lesson ticks the task off
  when you find the right one.
- **Safe.** Practice packets are never sent to any network, never saved,
  and never counted in your statistics.

Click any packet and scroll to **Inside this packet** to see it taken apart
layer by layer. Press a field to light up its bytes.

This version has the first 6 of 44 planned lessons. The topic order follows
Kurose and Ross, *Computer Networking: A Top-Down Approach*, with ideas from
Beej's *Guide to Network Concepts* and Peterson and Davie, *Computer
Networks: A Systems Approach*. All lesson text and diagrams are original.

## Quick start

You need Linux and Python 3.10 or newer.

```sh
git clone https://github.com/MustafaKpn/network-inspector.git
cd network-inspector
./install.sh
```

Then open **Network Inspector** from your applications menu, or run
`network-inspector`.

Just want to look first? This needs no installation and no permissions:

```sh
git clone https://github.com/MustafaKpn/network-inspector.git
cd network-inspector
PYTHONPATH=src python3 -m network_inspector --demo
```

(`--demo` shows sample traffic. It needs the `psutil` Python package:
`sudo apt install python3-psutil`.)

**The full step-by-step guide, including permissions and troubleshooting, is
in [docs/SETUP.md](docs/SETUP.md).**

## Seeing packets needs permission

Linux only lets privileged programs read raw packets. Network Inspector picks
the best option available and tells you which one is active.

| Mode | How you get it | What you see |
|---|---|---|
| **Full capture, no password** | Wireshark's `dumpcap` installed and your user in the `wireshark` group | everything |
| **Full capture, with password** | click **Enable full capture** in the app, or start with `sudo` | everything |
| **Limited mode** | nothing set up | which addresses are contacted and when, without sizes or packet details |
| **Demo mode** | `network-inspector --demo` | made-up sample traffic |

Not sure where you stand? Ask the app:

```sh
network-inspector --doctor
```

It checks your computer and prints the exact command to fix anything missing.

## Filtering

Type in the filter box on the Traffic screen. Words are combined with AND.

| You type | You get |
|---|---|
| `google` | rows mentioning google anywhere |
| `port:443` | either port is 443 |
| `country:US` or `country:germany` | by country code or name |
| `proto:dns` or `proto:udp` | by protocol |
| `ip:192.168.` | address contains |
| `host:github` `proc:firefox` `iface:wlan0` `dir:out` | name, program, interface, direction |
| `is:new` | addresses never seen before this session |
| `is:watched` `label:nas` | your watchlist and labels |
| `-is:lab` | hide practice packets from lessons (`is:lab` shows only those) |
| `-proto:dns` | a leading minus excludes |

Click any row for details. The details panel has one-click filters for that
address, program, protocol or country.

Keyboard: `/` filter, `1`–`5` screens, `P` pause, `C` packets/connections,
`↑` `↓` `Enter` select and open, `Esc` close, `+` `-` `0` text size.

**Text too small?** Press `+` to make everything bigger, or pick a size
under **Settings → Text size**. The choice is remembered.

## Privacy and safety

- **Nothing leaves your computer.** Country and owner lookups use bundled
  offline tables. There is no telemetry and no automatic update check. The
  app contacts GitHub only when you run `--update` or `--check-update`.
- **Packet contents are never saved.** Only addresses, names, sizes and times
  are stored, in `~/.local/share/network-inspector/` (readable only by you).
  Choose how long to keep history, or delete it all, under **Settings**.
- **Only you can open it.** The interface is served on `127.0.0.1` only and
  needs a private session cookie.
- **Very little runs with administrator rights:** one small file
  ([`capture_helper.py`](src/network_inspector/capture_helper.py), standard
  library only) that reads packets and passes them on.

Only inspect networks and computers you are allowed to. See
[SECURITY.md](SECURITY.md) for the security model and how to report a problem.

## Good to know

- **Flags show where an address is registered**, which is not always where
  the server physically is (for example `1.1.1.1` shows Australia).
- **VPN on?** The same data appears twice: once inside the tunnel and once,
  encrypted, on Wi-Fi/Ethernet. Untick one interface on the Interfaces screen,
  or pick one interface in Statistics.
- **Program names are best effort.** Very short connections can finish before
  the program is identified.
- **Names** come from DNS answers and TLS/HTTP handshakes seen while the app
  runs. Encrypted DNS in a browser hides them.
- **Very fast transfers** can outrun the decoder; totals for that burst then
  read low. The Interfaces screen uses the kernel's own counters and stays
  exact.

## Command line

```
network-inspector [--demo] [--doctor] [--update] [--check-update]
                  [--browser] [--no-open] [--port N] [--data-dir DIR]
                  [--backend auto|dumpcap|helper|connections]
```

| Option | Meaning |
|---|---|
| `--demo` | sample traffic; needs no permissions and saves nothing |
| `--doctor` | check the setup and explain how to fix problems |
| `--check-update` | say whether a newer version has been published |
| `--update` | download and install the newest version (add `--yes` to skip the question) |
| `--browser` | open in your web browser instead of an app window |
| `--no-open` | start without a window and print the private link |
| `--port N` | local port for the interface (default 8642; `0` picks a free one) |
| `--data-dir DIR` | keep the saved data somewhere else |

## For developers

Python standard library plus `psutil`. Plain HTML, CSS and JavaScript modules
with no build step and no dependencies.

```sh
make run      # start from the source folder
make demo     # start with sample data
make test     # Python and JavaScript tests
make deb      # build the .deb package
```

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains how the code is organised.
- [CONTRIBUTING.md](CONTRIBUTING.md) explains how to propose a change.
- [CHANGELOG.md](CHANGELOG.md) lists what changed in each version.

## License

[MIT](LICENSE). Bundled data and flag images have their own licenses, listed
in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md): country data from
ip-location-db (CC0), network-owner data from
[DB-IP](https://db-ip.com) and RouteViews (CC BY 4.0), flags from flag-icons (MIT), typefaces IBM Plex
and Space Grotesk (SIL Open Font License 1.1).
