"""Command-line entry point: wires the pieces together and opens the UI."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import signal
import sys
import tempfile
import threading
import urllib.request
import webbrowser
from pathlib import Path

from . import __version__

DEFAULT_PORT = 8642
WEB_DIR = Path(__file__).parent / "web"


def data_dir() -> Path:
    base = Path(os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share"))
    folder = base / "netra"
    # The app was called Network Inspector before 2.0. Carry its saved data
    # over once, by renaming the folder, so nothing is lost and nothing is
    # left behind. If that fails the old folder stays where it is, untouched.
    old = base / "network-inspector"
    if not folder.exists() and old.is_dir() and not old.is_symlink():
        try:
            old.rename(folder)
        except OSError:
            pass
    return folder


def load_token(folder: Path) -> str:
    """A stable secret for this user, so only they can open the UI."""
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "session-token"
    try:
        token = path.read_text().strip()
        if len(token) >= 32:
            return token
    except OSError:
        pass
    token = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(token)
    return token


def already_running(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/ping", timeout=1) as r:
            return json.load(r).get("app") == "netra"
    except Exception:  # noqa: BLE001
        return False


class App:
    def __init__(self, args):
        from .capture import CaptureManager
        from .engine import Engine
        from .ifaces import SystemMonitor
        from .server import make_server
        from .store import Store

        self.demo = bool(args.demo)
        self._temp_dir = None
        if self.demo:
            # sample data never mixes with (or overwrites) the real database
            self._temp_dir = tempfile.mkdtemp(prefix="netra-demo-")
            folder = Path(self._temp_dir)
        else:
            folder = Path(args.data_dir) if args.data_dir else data_dir()
        self.token = load_token(folder)
        self.stopping = threading.Event()
        self.can_quit = True
        self._quit_hooks = []
        self.store = Store(folder / "inspector.db")
        if self.demo:
            from .demo import DemoCapture, DemoMonitor, seed_history
            seed_history(self.store)
            self.monitor = DemoMonitor()
        else:
            self.monitor = SystemMonitor()
        self.server = make_server(self, args.port)
        self.port = self.server.server_address[1]
        self.engine = Engine(self.store, self.monitor, own_port=self.port)
        if self.demo:
            self.capture = DemoCapture(self.engine, self.monitor)
        else:
            self.capture = CaptureManager(self.engine, self.port, prefer=args.backend)
        from .practice import PracticeServer
        self.practice = PracticeServer()      # started only when a lesson asks
        self.url = f"http://127.0.0.1:{self.port}/?token={self.token}"

    def start(self):
        self.monitor.start()
        self.engine.start()
        threading.Thread(target=self.server.serve_forever, daemon=True,
                         name="http").start()
        self.capture.start()

    def request_quit(self):
        for hook in self._quit_hooks:
            hook()
        self.stopping.set()

    def shutdown(self):
        self.stopping.set()
        self.practice.stop()
        self.capture.stop()
        self.monitor.stop()
        self.engine.stop()
        self.server.shutdown()
        if self._temp_dir:
            shutil.rmtree(self._temp_dir, ignore_errors=True)


def run_window(app: App) -> bool:
    """Show the UI in its own desktop window. Returns False if not possible."""
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    try:
        import gi
        gi.require_version("Gtk", "3.0")
        try:
            gi.require_version("WebKit2", "4.1")
        except ValueError:
            gi.require_version("WebKit2", "4.0")
        from gi.repository import GLib, Gtk, WebKit2
    except (ImportError, ValueError):
        return False
    if not Gtk.init_check()[0]:
        return False

    GLib.set_prgname("netra")
    GLib.set_application_name("Netra")
    win = Gtk.Window(title="Netra")
    win.set_default_size(1400, 880)
    try:
        win.set_icon_from_file(str(WEB_DIR / "icon.svg"))
    except Exception:  # noqa: BLE001
        pass
    view = WebKit2.WebView()
    settings = view.get_settings()
    settings.set_enable_developer_extras(False)
    settings.set_enable_smooth_scrolling(True)

    def on_policy(_view, decision, kind):
        # keep the app in its window; send outside links to the real browser
        if kind in (WebKit2.PolicyDecisionType.NAVIGATION_ACTION,
                    WebKit2.PolicyDecisionType.NEW_WINDOW_ACTION):
            uri = decision.get_navigation_action().get_request().get_uri()
            if not uri.startswith(f"http://127.0.0.1:{app.port}/"):
                decision.ignore()
                if uri.startswith("https://"):
                    webbrowser.open(uri)
                return True
        return False

    view.connect("decide-policy", on_policy)
    win.add(view)
    win.connect("destroy", lambda *_: Gtk.main_quit())
    app.can_quit = False
    app._quit_hooks.append(lambda: GLib.idle_add(Gtk.main_quit))
    for sig in (signal.SIGINT, signal.SIGTERM):
        GLib.unix_signal_add(GLib.PRIORITY_HIGH, sig, lambda *_: Gtk.main_quit() or False)
    view.load_uri(app.url)
    win.show_all()
    Gtk.main()
    return True


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="netra",
        description="See what your computer is talking to, live.")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help=f"local port for the UI (default {DEFAULT_PORT})")
    parser.add_argument("--browser", action="store_true",
                        help="open in your web browser instead of an app window")
    parser.add_argument("--no-open", action="store_true",
                        help="start without opening any window (prints the link)")
    parser.add_argument("--backend", default="auto",
                        choices=["auto", "dumpcap", "helper", "connections"],
                        help="how to capture traffic (default: best available)")
    parser.add_argument("--data-dir", help="where to keep the saved data")
    parser.add_argument("--demo", action="store_true",
                        help="show made-up sample traffic (needs no permissions,"
                             " saves nothing)")
    parser.add_argument("--doctor", action="store_true",
                        help="check this computer's setup and explain any problem")
    parser.add_argument("--check-update", action="store_true",
                        help="say whether a newer version has been published")
    parser.add_argument("--update", action="store_true",
                        help="download and install the newest version")
    parser.add_argument("--yes", action="store_true",
                        help="with --update: install without asking first")
    parser.add_argument("--version", action="version",
                        version=f"netra {__version__}")
    args = parser.parse_args(argv)

    if args.doctor:
        from .doctor import run_doctor
        return run_doctor()
    if args.check_update or args.update:
        # The only code that contacts the internet, and only when asked.
        from . import updater
        return updater.run_update(args.yes) if args.update else updater.check_update()

    if not args.demo and already_running(args.port):
        folder = Path(args.data_dir) if args.data_dir else data_dir()
        url = f"http://127.0.0.1:{args.port}/?token={load_token(folder)}"
        print("Netra is already running; opening it.")
        if not args.no_open:
            webbrowser.open(url)
        else:
            print(url)
        return 0

    try:
        app = App(args)
    except OSError as exc:
        print(f"netra: cannot start on port {args.port}: {exc}\n"
              f"Try: netra --port 0   (picks a free port)",
              file=sys.stderr)
        return 1
    app.start()
    status = app.capture.status()
    print(f"Netra {__version__}  -  {status['label']}")
    if status["message"]:
        print(f"  note: {status['message']}")
    if not app.demo:
        print(f"  data: {app.store.path}")
    try:
        if args.no_open:
            print(f"  open: {app.url}")
            _wait(app)
        elif args.browser or not run_window(app):
            print(f"  open: {app.url}")
            webbrowser.open(app.url)
            _wait(app)
    finally:
        app.shutdown()
    return 0


def _wait(app: App):
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: app.stopping.set())
    while not app.stopping.wait(0.5):
        pass


if __name__ == "__main__":
    raise SystemExit(main())
