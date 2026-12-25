# Netra

[![CI](https://github.com/MustafaKpn/netra/actions/workflows/ci.yml/badge.svg)](https://github.com/MustafaKpn/netra/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**See what your Linux computer is talking to, live, and learn how networks
work by taking that traffic apart.**

![The Traffic screen showing live packets with country flags](docs/screenshots/traffic.png)

[Why](#why-this-exists) ·
[What you get](#what-you-get) ·
[The course](#the-course) ·
[Quick start](#quick-start) ·
[Permissions](#seeing-packets-needs-permission) ·
[Filtering](#filtering) ·
[Privacy](#privacy-and-safety) ·
[Command line](#command-line) ·
[Developers](#for-developers)

## Why this exists

I built Netra to teach myself networking.

- **The viewer is the lab.** It shows every packet my own computer sends and
  receives, with nothing hidden.
- **The course is the textbook.** I write it one module at a time, as I learn
  each topic.
- **They grow together.** When a lesson needs to show something the app
  cannot show yet, that feature gets built first.

It is published in case it helps someone else learn the same way.

## What you get

| Screen | What it shows |
|---|---|
| **Traffic** | Every packet as a row: time, direction, flag, who, protocol, size, program. Switch to **Connections** for one row per connection with live speed. Filter as you type. |
| **Addresses** | Every address ever contacted: country, network owner, names, programs, ports, totals, and a log of when it was called. Add labels and a watchlist. |
| **Statistics** | Totals and charts from the last hour up to all time: speed, countries, addresses, protocols, programs, interfaces. |
| **Interfaces** | Each network connection (Wi-Fi, Ethernet, VPN, virtual) with live speed and a switch to record it or not. A chart shows the average speed of one interface over time, from the last hour up to a year. |
| **Learn** | A practical networking course that uses the other four screens as its lab. |

Click any packet to see it taken apart layer by layer. Press a field and its
bytes light up.

<table>
<tr>
<td><img src="docs/screenshots/packet-details.png" alt="A packet taken apart layer by layer in the details panel"></td>
<td><img src="docs/screenshots/connections.png" alt="Connections view with one row per connection"></td>
</tr>
<tr>
<td><img src="docs/screenshots/addresses.png" alt="Addresses screen: the saved address book"></td>
<td><img src="docs/screenshots/address-details.png" alt="Details of one saved address"></td>
</tr>
<tr>
<td><img src="docs/screenshots/statistics.png" alt="Statistics screen with charts"></td>
<td><img src="docs/screenshots/statistics-light.png" alt="Statistics screen in the light theme"></td>
</tr>
<tr>
<td><img src="docs/screenshots/interfaces.png" alt="Interfaces screen: average speed of one interface over the last 24 hours, and one card per network connection"></td>
<td><img src="docs/screenshots/interfaces-year.png" alt="The same speed chart showing a whole year, with gaps where nothing was measured"></td>
</tr>
</table>

All screenshots are from demo mode, which uses made-up data.

## The course

![A lesson about DNS, with a diagram of a question and its answer](docs/screenshots/learn-lesson.png)

**11 of 44 planned lessons are written.**

| Module | Lessons | Status |
|---|---|---|
| 0. Start here | Your lab · Rules of the road | Written |
| 1. The big picture | What a network is · Layers · Three kinds of address · Reading a packet | Written |
| 2. Applications | DNS · DNS in depth · HTTP · Programs and ports · Other everyday protocols | Written |
| 3. Transport | UDP, TCP, loss, flow control, congestion control | Planned |
| 4. The network layer | IP, subnets, routing, ping, NAT, DHCP, IPv6 | Planned |
| 5. The link layer | Ethernet, ARP, switches, WiFi | Planned |
| 6. Security and privacy | TLS, certificates, what leaks, firewalls | Planned |
| 7. The modern internet | HTTP/2, QUIC, who owns the networks, CDNs | Planned |
| 8. Troubleshooting | "Is it DNS?", slow is not broken, a capstone | Planned |
| 9. Build it yourself | Sockets, decoding by hand, a DNS query by hand | Planned |

**How every lesson works**

- **From zero.** The course starts at "what is a packet".
- **One idea per lesson,** 10 to 15 minutes.
- **Always the same five parts:** the idea in one sentence, a diagram, how it
  works, a practical, checks.
- **Each lesson builds on the ones before.** It opens by naming what it
  builds on, starts simple, and ends with a "going deeper" part.
- **Practicals drive the app.** A button plays a few practice packets. You
  open them, and the lesson ticks a task off when you find the right one.
- **Practice is safe.** Practice packets are made up. They are never sent to
  any network, never saved, and never counted in your statistics.

<table>
<tr>
<td><img src="docs/screenshots/learn-practical.png" alt="A practical under way: practice packets in the list, a hint strip, and a DNS answer taken apart"></td>
<td><img src="docs/screenshots/learn-tool.png" alt="The HTTP lesson with its practice web server running"></td>
</tr>
</table>

**Two real tools, for when you are ready**

- **A DNS lookup** that shows every record of the answer.
- **A practice web server** on your own computer, for real, readable HTTP.
- Both say what they will send before they send it, and only when you press
  the button.

The topic order follows Kurose and Ross, *Computer Networking: A Top-Down
Approach*, with ideas from Beej's *Guide to Network Concepts* and Peterson
and Davie, *Computer Networks: A Systems Approach*. All lesson text and
diagrams are original.

## Quick start

You need Linux and Python 3.10 or newer.

**Install it**

```sh
git clone https://github.com/MustafaKpn/netra.git
cd netra
./install.sh
```

Then open **Netra** from your applications menu, or run `netra`.

**Or just look first.** This needs no installation and no permissions:

```sh
git clone https://github.com/MustafaKpn/netra.git
cd netra
PYTHONPATH=src python3 -m netra --demo
```

`--demo` shows sample traffic. It needs the `psutil` Python package
(`sudo apt install python3-psutil`).

The full step-by-step guide, including permissions and troubleshooting, is in
[docs/SETUP.md](docs/SETUP.md).

## Seeing packets needs permission

Linux only lets privileged programs read raw packets. Netra picks the best
option available and tells you which one is active.

| Mode | How you get it | What you see |
|---|---|---|
| **Full capture, no password** | Wireshark's `dumpcap` installed and your user in the `wireshark` group | everything |
| **Full capture, with password** | click **Enable full capture** in the app, or start with `sudo` | everything |
| **Limited mode** | nothing set up | which addresses are contacted and when, without sizes or packet details |
| **Demo mode** | `netra --demo` | made-up sample traffic |

Not sure where you stand? Ask the app. It checks your computer and prints the
exact command to fix anything missing.

```sh
netra --doctor
```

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

**Keyboard**

| Key | Does |
|---|---|
| `/` | go to the filter box |
| `1` to `5` | switch screen |
| `P` | pause or resume |
| `C` | packets or connections |
| `↑` `↓` `Enter` | select a row and open it |
| `Esc` | close the panel |
| `+` `-` `0` | text bigger, smaller, normal |

The text size is also under **Settings → Text size**, and is remembered.

## Privacy and safety

- **Nothing leaves your computer unasked.** Country and owner lookups use
  bundled offline tables. There is no telemetry and no automatic update
  check. The app contacts GitHub only when you run `--update` or
  `--check-update`, and asks your own DNS server only when you press a
  lookup button.
- **Packet contents are never saved.** Only addresses, names, sizes and times
  are stored, in `~/.local/share/netra/` (readable only by you). Choose how
  long to keep history, or delete it all, under **Settings**.
- **Only you can open it.** The interface is served on `127.0.0.1` only and
  needs a private session cookie.
- **Very little runs with administrator rights:** one small file
  ([`capture_helper.py`](src/netra/capture_helper.py), standard library
  only) that reads packets and passes them on.

Only inspect networks and computers you are allowed to. See
[SECURITY.md](SECURITY.md) for the security model and how to report a problem.

## Good to know

- **Flags show where an address is registered.** That is not always where
  the server physically is (for example `1.1.1.1` shows Australia).
- **VPN on?** The same data appears twice: once inside the tunnel and once,
  encrypted, on Wi-Fi or Ethernet. Untick one interface on the Interfaces
  screen, or pick one interface in Statistics.
- **Program names are best effort.** Very short connections can finish before
  the program is identified.
- **Names come from what the app sees:** DNS answers and TLS or HTTP
  handshakes. Encrypted DNS in a browser hides them.
- **Very fast transfers can outrun the decoder.** Totals for that burst then
  read low. The Interfaces screen uses the kernel's own counters and stays
  exact.

## Command line

```
netra [--demo] [--doctor] [--update] [--check-update]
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
make run          # start from the source folder
make demo         # start with sample data
make test         # Python and JavaScript tests
make deb          # build the .deb package
make screenshots  # regenerate docs/screenshots from demo mode
```

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains how the code is organised.
- [docs/FRONTEND.md](docs/FRONTEND.md) holds the rules for the interface.
- [CONTRIBUTING.md](CONTRIBUTING.md) explains how to propose a change.
- [CHANGELOG.md](CHANGELOG.md) lists what changed in each version.

## License

[MIT](LICENSE). Bundled data and flag images have their own licenses, listed
in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md):

- country data from ip-location-db (CC0)
- network-owner data from [DB-IP](https://db-ip.com) and RouteViews (CC BY 4.0)
- flags from flag-icons (MIT)
- company logos from theSVG, which gathers Simple Icons and others (CC0-1.0, MIT or Apache-2.0 per logo; the logos remain trademarks of their owners)
- typefaces IBM Plex and Space Grotesk (SIL Open Font License 1.1)
