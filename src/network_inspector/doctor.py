"""``network-inspector --doctor``: check the setup and say what to do.

Prints one line per check, in plain language, and exits 0 when full packet
capture is available without a password.
"""
from __future__ import annotations

import grp
import os
import shutil
import sys

from . import __version__
from .capture import dumpcap_path, helper_can_run_directly

OK, WARN, INFO = "[ ok ]", "[warn]", "[info]"


def run_doctor(out=sys.stdout) -> int:
    def say(mark, text, fix=""):
        print(f"{mark} {text}", file=out)
        if fix:
            for line in fix.splitlines():
                print(f"         {line}", file=out)

    say(INFO, f"Network Inspector {__version__}, Python {sys.version.split()[0]}")

    try:
        import psutil
        say(OK, f"psutil {psutil.__version__} is installed")
    except ImportError:
        say(WARN, "psutil is missing (required)",
            "Fix: sudo apt install python3-psutil    or    pip install psutil")
        return 2

    full = False
    if helper_can_run_directly():
        say(OK, "Running with administrator rights: full capture works")
        full = True

    dumpcap = shutil.which("dumpcap")
    if dumpcap_path():
        say(OK, f"dumpcap is installed and you may run it ({dumpcap}):"
                " full capture works without a password")
        full = True
    elif dumpcap:
        try:
            group = grp.getgrgid(os.stat(dumpcap).st_gid).gr_name
        except (KeyError, OSError):
            group = "wireshark"
        say(WARN, f"dumpcap is installed but your user may not run it ({dumpcap})",
            f"Fix: sudo usermod -aG {group} \"$USER\"   then log out and back in")
    else:
        say(WARN, "dumpcap (from Wireshark) is not installed",
            "Fix: sudo apt install wireshark-common\n"
            "     sudo dpkg-reconfigure wireshark-common   (answer Yes)\n"
            "     sudo usermod -aG wireshark \"$USER\"       then log out and back in")

    if shutil.which("pkexec"):
        say(OK if not full else INFO,
            "pkexec is available: the \"Enable full capture\" button can ask for"
            " your password")
    elif not full:
        say(WARN, "pkexec is not installed, so the app cannot ask for your password",
            "Fix: sudo apt install pkexec    or start with: sudo network-inspector")

    try:
        import gi
        gi.require_version("Gtk", "3.0")
        try:
            gi.require_version("WebKit2", "4.1")
        except ValueError:
            gi.require_version("WebKit2", "4.0")
        say(OK, "App window support is installed (GTK + WebKit)")
    except (ImportError, ValueError):
        say(INFO, "No app-window support: the app will open in your web browser",
            "Optional: sudo apt install python3-gi gir1.2-webkit2-4.1")

    print(file=out)
    if full:
        print("Result: ready. You get full packet capture.", file=out)
        return 0
    print("Result: the app will start in limited mode (connections only).\n"
          "        Follow a Fix above for full capture, or try: network-inspector --demo",
          file=out)
    return 1
