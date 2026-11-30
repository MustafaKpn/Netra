# Network Inspector

See what your Linux computer is talking to, live, in a friendly window.

- **Traffic** – every packet as a row: time, request or response, country flag,
  who it went to, protocol, size, program. Filter as you type.
- **Addresses** – every unique address ever contacted is saved with what is
  known about it (country, network owner, names, programs, ports, totals) and
  a log of **when it was called**.
- **Statistics** – totals and charts: speed right now, data over time,
  countries, addresses, protocols, programs, interfaces.
- **Interfaces** – each network connection (Wi-Fi, Ethernet, VPN, virtual…)
  with live speed, addresses, and a switch to record it or not.

Everything stays on your computer. Country and owner lookups use bundled
offline data; nothing is sent anywhere. Packet contents are never saved.

## Install

Debian / Ubuntu / Linux Mint (recommended, gives you a menu entry and an app window):

```sh
./packaging/build-deb.sh                      # makes dist/network-inspector_1.0.0_all.deb
sudo apt install ./dist/network-inspector_1.0.0_all.deb
network-inspector                             # or open it from the applications menu
```

Any Linux with Python 3.10+ (opens in your browser instead of an app window):

```sh
pipx install dist/network_inspector-1.0.0-py3-none-any.whl   # or: pip install .
network-inspector
```

Run from the source folder without installing (needs `python3-psutil`):

```sh
PYTHONPATH=src python3 -m network_inspector
```

## Seeing packets needs permission

Linux only lets privileged programs read raw packets. The app picks the best
option it can, and tells you which one is active (top of the window):

| Mode | When | What you get |
|---|---|---|
| Full capture (dumpcap) | Wireshark's `dumpcap` is installed and you are in the `wireshark` group | everything, no password |
| Full capture (administrator helper) | you click **Enable full capture** and enter your password, or start with `sudo` | everything |
| Limited mode | none of the above | which addresses are contacted and when, but no sizes or packet details |

To set up the no-password option once:

```sh
sudo apt install wireshark-common
sudo dpkg-reconfigure wireshark-common     # answer "Yes"
sudo usermod -aG wireshark "$USER"         # then log out and back in
```

Only one small file runs with administrator rights
(`capture_helper.py`, about 80 lines, standard library only). It reads packets
and passes them on; the web server and everything else run as you.

## Filtering

Type in the filter box on the Traffic tab. Words are combined with AND.

| You type | You get |
|---|---|
| `google` | rows mentioning google anywhere |
| `port:443` | either port is 443 |
| `country:US` or `country:germany` | by country code or name |
| `proto:dns`, `proto:udp` | by protocol |
| `ip:192.168.` | address starts with / contains |
| `host:github` `proc:firefox` `iface:wlp2s0` `dir:out` | name, program, interface, direction |
| `-proto:dns` | a leading minus excludes |

The dropdowns next to the box do the same for interface, protocol, direction
and country. Click any row for details; **Show only this address** filters to it.

## Options

```
network-inspector [--browser] [--no-open] [--port N] [--data-dir DIR]
                  [--backend auto|dumpcap|helper|connections]
```

- `--browser` open in the web browser even when an app window is available
- `--no-open` start in the background and print the private link
- `--port 0` pick any free port (default 8642)

Saved data lives in `~/.local/share/network-inspector/inspector.db` (SQLite,
readable only by you). Change how long history is kept, or delete it all, under
**Settings**.

## Good to know

- **Flags show where an address is registered**, not always where the server
  physically is (for example `1.1.1.1` shows Australia).
- **VPN on?** The same data appears twice: once inside the tunnel and once,
  encrypted, on Wi-Fi/Ethernet. Untick one interface on the Interfaces tab, or
  pick one interface in Statistics.
- **Program names are best effort.** Very short connections can finish before
  the program is identified.
- **Names** come from DNS answers and TLS/HTTP handshakes seen while the app is
  running. Encrypted DNS in a browser hides them.
- **Very fast transfers** can outrun the decoder; the capture tool then drops
  packets, so byte totals for that burst read low. The Interfaces tab uses the
  kernel's own counters and stays exact. (In a synthetic test the decoder
  handled about 118,000 packets per second on the development laptop; the
  ceiling with real capture has not been measured.)
- The loopback interface `lo` is not recorded by default (it is noisy). Turn it
  on in Interfaces.

## How it is built

Python standard library plus `psutil`; plain HTML/CSS/JS with no build step.

```
src/network_inspector/
  capture.py         swappable capture backends (dumpcap, helper, connections)
  capture_helper.py  the only privileged code: packet socket -> pcap on stdout
  decode.py          IPv4/IPv6/TCP/UDP/ICMP/ARP + DNS, TLS SNI, HTTP summaries
  engine.py          rows, connections, address book, per-minute statistics
  store.py           SQLite: addresses, calls, buckets
  ifaces.py          interface inventory, live rates, port -> program map
  geo.py             offline IP -> country / network owner
  server.py          local web server (127.0.0.1 only) + JSON API + event stream
  app.py             command line, app window
  web/               the user interface and flag images
  data/              offline lookup tables
tools/build_geodb.py refresh the lookup tables
packaging/           .deb builder and desktop entry
tests/               python3 -m unittest discover -s tests
```

The UI is reachable only from this computer, only with a private session
cookie, and rejects requests with a foreign `Host` header.

Bundled data and assets are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
No license has been chosen for this project's own code yet.
