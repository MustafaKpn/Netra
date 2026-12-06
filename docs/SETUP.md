# Setup guide

This guide takes you from nothing to a working Network Inspector, one step at
a time. It takes about five minutes.

1. [Check what you need](#1-check-what-you-need)
2. [Get the code](#2-get-the-code)
3. [Install](#3-install)
4. [Start it](#4-start-it)
5. [Turn on full capture](#5-turn-on-full-capture)
6. [Check that everything works](#6-check-that-everything-works)
7. [Update or remove](#7-update-or-remove)
8. [Troubleshooting](#8-troubleshooting)

## 1. Check what you need

- **Linux.** Built and tested on Linux Mint 22 (Ubuntu 24.04 base). Other
  distributions work through the "any Linux" install in step 3.
- **Python 3.10 or newer.** Check with:

  ```sh
  python3 --version
  ```

- **git**, to download the code. On Debian, Ubuntu or Mint:

  ```sh
  sudo apt install git
  ```

Nothing else is required. Two things are optional but recommended, and the
installer tells you if they are missing:

| Optional | What it gives you | Package (Debian/Ubuntu/Mint) |
|---|---|---|
| Wireshark's `dumpcap` | full capture without typing a password | `wireshark-common` |
| GTK + WebKit | the app opens in its own window instead of your browser | `python3-gi gir1.2-webkit2-4.1` |

## 2. Get the code

```sh
git clone https://github.com/MustafaKpn/network-inspector.git
cd network-inspector
```

**Only want to look first?** You can skip installing and run it with sample
data straight from this folder:

```sh
sudo apt install python3-psutil      # the one required library
PYTHONPATH=src python3 -m network_inspector --demo
```

## 3. Install

Pick **one** of these.

### A. Debian, Ubuntu, Linux Mint (recommended)

```sh
./install.sh
```

What it does:

1. Builds a `.deb` package in the `dist/` folder.
2. Installs it with `apt`, which asks for your password.
3. Runs a setup check and prints the result.

You get a menu entry, an icon, and the `network-inspector` command.

### B. Any Linux, without administrator rights

```sh
./install.sh --user
```

What it does:

1. Installs into your home folder with `pipx` (or `pip --user` if you do not
   have pipx).
2. Adds a menu entry for your user only.

If the `network-inspector` command is not found afterwards, `~/.local/bin` is
not on your PATH yet. Log out and back in.

### C. No install at all

```sh
PYTHONPATH=src python3 -m network_inspector
```

This runs from the folder you downloaded. You need the `psutil` library
(`sudo apt install python3-psutil` or `pip install psutil`).

### A ready-made package

Tagged versions are published on the
[Releases page](https://github.com/MustafaKpn/network-inspector/releases) with
a `.deb` file attached. Download it and run:

```sh
sudo apt install ./network-inspector_*_all.deb
```

## 4. Start it

- Open **Network Inspector** from your applications menu, **or**
- run `network-inspector` in a terminal.

The window opens on the **Traffic** screen. Look at the pill next to the
title: it tells you which capture mode is active.

| The pill says | Meaning | What to do |
|---|---|---|
| **Recording · full capture** | everything works | nothing, you are done |
| **Limited mode** | connections are listed, but without sizes or packet details | do step 5 |
| **Demo mode · sample data** | you started it with `--demo` | start it without `--demo` for real traffic |

## 5. Turn on full capture

Linux only lets privileged programs read raw network packets. You have three
ways to allow it. Pick one.

### Option 1: once, no password afterwards (recommended)

This uses `dumpcap`, the small capture tool that ships with Wireshark.

```sh
sudo apt install wireshark-common
sudo dpkg-reconfigure wireshark-common     # choose "Yes"
sudo usermod -aG wireshark "$USER"
```

Then **log out and log back in**. Group changes only apply to new logins.

On other distributions the package is usually called `wireshark-cli` and the
group is usually `wireshark` (Fedora: `sudo dnf install wireshark-cli`, Arch:
`sudo pacman -S wireshark-cli`). These have not been tested by this project;
`network-inspector --doctor` tells you the group name it finds on your system.

### Option 2: type your password each time

Start the app and click **Enable full capture** in the yellow bar. A system
dialog asks for your password. This lasts until you close the app.

### Option 3: start the whole app as administrator

```sh
sudo network-inspector
```

This works everywhere but is the least tidy: the saved data then belongs to
the administrator account, not to you.

## 6. Check that everything works

```sh
network-inspector --doctor
```

Example of a healthy result:

```
[info] Network Inspector 1.4.3, Python 3.12.3
[ ok ] psutil 5.9.8 is installed
[ ok ] dumpcap is installed and you may run it (/usr/bin/dumpcap): full capture works without a password
[info] pkexec is available: the "Enable full capture" button can ask for your password
[ ok ] App window support is installed (GTK + WebKit)

Result: ready. You get full packet capture.
```

Every `[warn]` line comes with a `Fix:` line underneath. Run that command and
try again.

Then, in the app:

1. Open any website in your browser.
2. On the **Traffic** screen, rows with country flags should appear.
3. On the **Addresses** screen, the addresses you just contacted are listed.
4. Click one to see when it was called.

## 7. Update or remove

**Update** to the newest version with one command:

```sh
network-inspector --update
```

What it does:

1. Asks GitHub which published version is the newest.
2. Stops if you already have it.
3. Downloads the right file for how you installed (`.deb` or wheel) and
   checks it against the checksum GitHub publishes.
4. Shows the install command and asks before running it. The system package
   needs your password.

Only want to know if there is something new?

```sh
network-inspector --check-update
```

The app never checks on its own. These two commands are the only time it
contacts the internet.

If you run the app straight from a downloaded folder, update that folder
instead:

```sh
cd network-inspector
git pull
./install.sh              # only if you installed from this folder
```

**Remove** the app:

```sh
./install.sh --uninstall
```

Your saved history is kept in `~/.local/share/network-inspector/`. Delete that
folder too if you want everything gone:

```sh
rm -r ~/.local/share/network-inspector
```

## 8. Troubleshooting

| What you see | Why | Fix |
|---|---|---|
| Text is too small or too large | the default size does not suit your screen | Press `+` or `-`, or use **Settings → Text size** |
| The pill says **Limited mode** | no permission to read packets | Do [step 5](#5-turn-on-full-capture), or run `network-inspector --doctor` |
| Still limited after joining the `wireshark` group | group changes need a new login | Log out and back in (or reboot). Check with `groups` |
| `network-inspector: command not found` | `~/.local/bin` is not on your PATH (user install) | Log out and back in, or run `~/.local/bin/network-inspector` |
| It opens in the browser, not in its own window | GTK/WebKit Python bindings are missing | `sudo apt install python3-gi gir1.2-webkit2-4.1` |
| "Open Network Inspector from its launcher" page | you opened the address by hand without the private link | Start the app from the menu or with `network-inspector` |
| `--update` says "No published release was found yet" | no version has been published on the Releases page | Update from the source folder with `git pull` |
| `cannot start on port 8642` | another program uses that port | `network-inspector --port 0` picks a free one |
| No program names | the connection ended too quickly, or it belongs to another user | Normal. Longer connections get names |
| No names, only numbers | your browser uses encrypted DNS | Normal. The address, country and owner still show |
| Totals look doubled | a VPN is on, so traffic is seen inside and outside the tunnel | Untick one interface on the **Interfaces** screen |
| Nothing on the `lo` interface | loopback is not recorded by default | Tick **Record this interface** on the `lo` card |
| The list says "packets were not listed" | a very busy network; the list shows a sample | Normal. Statistics still count everything |

Still stuck? Open an issue at
<https://github.com/MustafaKpn/network-inspector/issues> and include the
output of `network-inspector --doctor`. Do not paste real addresses or host
names you would not want public.
