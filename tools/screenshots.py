#!/usr/bin/env python3
"""Take the README screenshots from demo mode (made-up data only).

Usage:
    python3 tools/screenshots.py [output-dir]          # default: docs/screenshots

It starts `netra --demo` on a spare port, renders each screen
off-screen with WebKitGTK (no window appears), and writes PNG files.
Needs: python3-gi, gir1.2-gtk-3.0, gir1.2-webkit2-4.1.
"""
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("WebKit2", "4.1")
from gi.repository import GLib, Gtk, WebKit2  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SIZE = (1440, 900)
WARM_UP_MS = 9000      # let sample traffic build up before the first picture
SETTLE_MS = 2500       # wait after each step before taking the picture

# (file name, JavaScript to run before the picture). A step without a file
# name only runs its JavaScript: use it when a picture needs two moves.
STEPS = [
    ("traffic", "1"),
    ("connections", "document.querySelector('[data-mode=connections]').click()"),
    ("packet-details",
     "document.querySelector('[data-mode=packets]').click();"
     "const q = document.querySelector('#f-q'); q.value = 'info:hello';"
     "q.dispatchEvent(new Event('input'));"
     "setTimeout(() => document.querySelector('#vwin .trow')?.click(), 700)"),
    ("statistics", "document.querySelector('#d-close').click(); location.hash = 'stats'"),
    ("addresses", "location.hash = 'addresses'"),
    ("address-details", "document.querySelector('#a-table tbody tr').click()"),
    ("interfaces", "document.querySelector('#d-close').click(); location.hash = 'ifaces'"),
    # the same screen with the speed chart stretched to a whole year
    ("interfaces-year", "document.querySelector('#sp-range [data-range=\"1y\"]').click()"),
    ("learn-lesson", "location.hash = 'learn/dns'"),
    # the practice web server of the HTTP lesson, started and scrolled into view
    ("learn-tool",
     "location.hash = 'learn/http';"
     "setTimeout(() => document.querySelector('[data-practice=start]')?.click(), 900);"
     "setTimeout(() => document.querySelectorAll('.practical')[1]?.scrollIntoView(), 1700)"),
    # a practical under way: practice traffic, the hint strip, and a packet taken apart
    (None,
     "location.hash = 'learn/dns-in-depth';"
     "setTimeout(() => document.querySelector('[data-do=\"scenario:dns-walk\"]')?.click(), 900)"),
    ("learn-practical",
     "document.querySelectorAll('#vwin .trow')[1]?.click();"
     "setTimeout(() => [...document.querySelectorAll('.layer')].pop()?.scrollIntoView(), 900)"),
    ("statistics-light",
     "document.querySelector('#d-close').click();"
     "document.querySelector('meta[name=color-scheme]').content = 'light';"
     "location.hash = 'stats'"),
]


def start_demo():
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONUNBUFFERED="1")
    proc = subprocess.Popen(
        [sys.executable, "-m", "netra", "--demo", "--no-open", "--port", "0"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    deadline = time.time() + 20
    while time.time() < deadline:
        line = proc.stdout.readline()
        found = re.search(r"http://\S+", line)
        if found:
            return proc, found.group(0)
    proc.terminate()
    raise SystemExit("demo mode did not start")


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "docs" / "screenshots"
    out.mkdir(parents=True, exist_ok=True)
    proc, url = start_demo()
    window = Gtk.OffscreenWindow()
    window.set_default_size(*SIZE)
    view = WebKit2.WebView()
    view.get_settings().set_enable_write_console_messages_to_stdout(True)
    # dark pictures by default; the last step switches to light
    Gtk.Settings.get_default().set_property("gtk-application-prefer-dark-theme", True)
    window.add(view)
    window.show_all()
    steps = list(STEPS)

    def take(name):
        def done(v, result):
            v.get_snapshot_finish(result).write_to_png(str(out / f"{name}.png"))
            print("wrote", out / f"{name}.png")
            next_step()
        view.get_snapshot(WebKit2.SnapshotRegion.VISIBLE, WebKit2.SnapshotOptions.NONE,
                          None, done)

    def next_step():
        if not steps:
            Gtk.main_quit()
            return
        name, script = steps.pop(0)
        view.evaluate_javascript(script, -1, None, None, None, None)
        after = (lambda: take(name) and False) if name else (lambda: next_step() and False)
        GLib.timeout_add(SETTLE_MS, after)

    started = []

    def on_load(v, event):
        if event == WebKit2.LoadEvent.FINISHED and v.get_uri().endswith("/") and not started:
            started.append(1)
            GLib.timeout_add(WARM_UP_MS, lambda: next_step() and False)

    view.connect("load-changed", on_load)
    view.load_uri(url)
    GLib.timeout_add(120000, Gtk.main_quit)
    try:
        Gtk.main()
    finally:
        proc.terminate()
        proc.wait(timeout=10)


if __name__ == "__main__":
    main()
