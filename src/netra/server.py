"""Local web server: static UI files, a small JSON API, and a live event stream.

It only ever listens on 127.0.0.1. Every request must carry the session cookie
(set by opening the app's own link) and a matching Host header, so other
websites and other users on the machine cannot read the captured data.
"""
from __future__ import annotations

import csv
import hmac
import io
import json
import mimetypes
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__, geo, lookup, scenarios
from .dissect import dissect

WEB_DIR = Path(__file__).parent / "web"
COOKIE = "ni_session"
STREAM_INTERVAL = 0.3     # seconds between batches on the live stream
MAX_POST_BYTES = 65536


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Netra"
    app = None  # set by make_server

    def log_message(self, *args):  # quiet
        pass

    # -- helpers ----------------------------------------------------------
    def _host_ok(self) -> bool:
        host = self.headers.get("Host", "")
        port = self.server.server_address[1]
        return host in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _authed(self) -> bool:
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == COOKIE and hmac.compare_digest(value, self.app.token):
                return True
        return False

    def _send(self, code, body: bytes, ctype="application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, separators=(",", ":")).encode(),
                   extra={"Cache-Control": "no-store"})

    def _error(self, code, message):
        self._json({"error": message}, code)

    # -- routing ----------------------------------------------------------
    def do_GET(self):
        if not self._host_ok():
            return self._error(403, "bad host")
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        path = url.path
        if path == "/api/ping":
            return self._json({"app": "netra", "version": __version__})
        if path == "/" and "token" in q:
            if hmac.compare_digest(q["token"], self.app.token):
                return self._send(302, b"", extra={
                    "Location": "/",
                    "Set-Cookie": f"{COOKIE}={self.app.token}; Path=/; HttpOnly;"
                                  f" SameSite=Strict; Max-Age=31536000"})
            return self._locked()
        if not self._authed():
            if path.startswith("/api/"):
                return self._error(401, "not signed in")
            return self._locked()
        if path.startswith("/api/"):
            fn = getattr(self, "api_get_" + path[5:].replace("/", "_"), None)
            if fn is None:
                return self._error(404, "unknown endpoint")
            try:
                return fn(q)
            except (BrokenPipeError, ConnectionResetError):
                return None
            except (ValueError, KeyError) as exc:
                return self._error(400, str(exc))
        return self._static(path)

    do_HEAD = do_GET

    def do_POST(self):
        # Refusals close the connection, so an unread body is never mistaken
        # for the start of another request.
        self.close_connection = True
        if not self._host_ok() or not self._authed():
            return self._error(403, "forbidden")
        if self.headers.get("X-Requested-With") != "netra":
            return self._error(403, "missing request header")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._error(400, "bad length")
        if not 0 <= length <= MAX_POST_BYTES:
            return self._error(413, "too large")
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self._error(400, "bad json")
        if not isinstance(body, dict):
            return self._error(400, "expected a JSON object")
        self.close_connection = False
        path = urlsplit(self.path).path
        fn = getattr(self, "api_post_" + path[5:].replace("/", "_"), None) \
            if path.startswith("/api/") else None
        if fn is None:
            return self._error(404, "unknown endpoint")
        try:
            return fn(body)
        except (ValueError, KeyError, TypeError) as exc:
            return self._error(400, str(exc))

    def _locked(self):
        page = (WEB_DIR / "locked.html").read_bytes()
        self._send(401, page, "text/html; charset=utf-8")

    def _static(self, path):
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        target = (WEB_DIR / rel).resolve()
        if WEB_DIR.resolve() not in target.parents or not target.is_file():
            return self._error(404, "not found")
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype.endswith(("javascript", "json")):
            ctype += "; charset=utf-8"
        extra = {"Cache-Control": "max-age=86400" if "/flags/" in path or rel == "logos.svg"
                 else "no-cache"}
        if rel == "index.html":
            extra["Content-Security-Policy"] = (
                "default-src 'self'; img-src 'self' data:; style-src 'self'"
                " 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none';"
                " form-action 'none'")
        self._send(200, target.read_bytes(), ctype, extra)

    # -- GET endpoints ------------------------------------------------------
    def api_get_state(self, q):
        app = self.app
        self._json({
            "version": __version__,
            "capture": app.capture.status(),
            "settings": app.engine.settings,
            "interfaces": app.monitor.snapshot(),
            "live": app.engine.live(),
            "countries": geo.country_names(),
            "data_path": app.store.path,
            "hostname": socket.gethostname(),
            "can_quit": app.can_quit,
            "demo": app.demo,
            "learn": _progress(app.store.get_meta("learn", None)),
        })

    def api_get_interfaces(self, q):
        self._json({"interfaces": self.app.monitor.snapshot(),
                    "ignored": self.app.engine.settings["ignored_ifaces"]})

    def api_get_packet(self, q):
        found = self.app.engine.packet(int(q["id"]))
        if not found:
            return self._error(404, "This packet is no longer in memory")
        row, raw, frame = found
        row["hex"] = raw.hex()
        if frame:
            ethertype, pkttype, link = frame
            row["layers"] = dissect(ethertype, raw, link, pkttype, row["if"])
            row["cut"] = row["len"] > len(raw)   # the capture kept only the start
        row["src_geo"] = geo.lookup(row["src"])
        row["dst_geo"] = geo.lookup(row["dst"])
        row["address"] = self.app.store.address(row["rip"])
        self._json(row)

    def api_get_addresses(self, q):
        self._json(self.app.store.addresses(
            q=q.get("q", ""), scope=q.get("scope", ""), country=q.get("country", ""),
            sort=q.get("sort", "last_seen"), order=q.get("order", "desc"),
            limit=int(q.get("limit", 200)), offset=int(q.get("offset", 0)),
            since=self.app.engine.started_at))

    def api_get_flows(self, q):
        """Current connections, for the Connections view."""
        self._json({"flows": self.app.engine.flows_snapshot(int(q.get("limit", 500))),
                    "now": time.time()})

    def api_get_address(self, q):
        row = self.app.store.address(q["ip"])
        if row is None:
            return self._error(404, "Address not saved yet")
        row["country_name"] = geo.country_name(row["country"])
        self._json(row)

    def api_get_stats(self, q):
        self._json(self.app.store.stats(q.get("range", "24h"), q.get("iface", "")))

    def api_get_speeds(self, q):
        self._json(self.app.store.speeds(q.get("range", "24h"), q.get("iface", "")))

    def api_get_stream(self, q):
        """Server-sent events: batches of new packets plus a once-a-second tick."""
        engine, app = self.app.engine, self.app
        cursor = int(q.get("cursor", 0))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        first = True
        last_tick = 0.0
        write = self.wfile.write
        dumps = json.dumps
        try:
            while not app.stopping.is_set():
                rows, cursor, skipped = engine.packets_after(
                    cursor, 5000 if first else 500)
                if first:
                    skipped = 0
                    first = False
                out = b""
                if rows:
                    out += b"event: packets\ndata: " + dumps(
                        {"rows": rows, "skipped": skipped},
                        separators=(",", ":")).encode() + b"\n\n"
                now = time.time()
                if now - last_tick >= 1.0:
                    last_tick = now
                    tick = engine.tick()
                    tick["capture"] = app.capture.status()
                    out += b"event: tick\ndata: " + dumps(
                        tick, separators=(",", ":")).encode() + b"\n\n"
                if out:
                    write(out)
                    self.wfile.flush()
                time.sleep(STREAM_INTERVAL)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    # -- POST endpoints -----------------------------------------------------
    def api_post_capture(self, body):
        app, action = self.app, body.get("action")
        if action == "pause":
            app.engine.paused = True
        elif action == "resume":
            app.engine.paused = False
        elif action == "elevate":
            ok = app.capture.elevate()
            return self._json({"ok": ok, "capture": app.capture.status()})
        elif action == "restart":
            app.capture.start()
        else:
            raise ValueError("unknown action")
        self._json({"ok": True, "paused": app.engine.paused,
                    "capture": app.capture.status()})

    def api_post_settings(self, body):
        self.app.engine.update_settings(body)
        self._json({"ok": True, "settings": self.app.engine.settings})

    def api_post_mark(self, body):
        """Label an address and/or put it on the watchlist."""
        ok = self.app.engine.set_mark(str(body["ip"]), body.get("label", ""),
                                      bool(body.get("watched")))
        if not ok:
            return self._error(404, "Address not saved yet")
        self._json({"ok": True})

    def api_post_clear(self, body):
        if body.get("what") == "saved":
            self.app.engine.clear_saved()
        else:
            self.app.engine.clear_live()
        self._json({"ok": True})

    def api_post_resolve(self, body):
        ip = str(body["ip"])
        result = {}

        def work():
            try:
                result["name"] = socket.gethostbyaddr(ip)[0]
            except OSError:
                result["name"] = ""

        t = threading.Thread(target=work, daemon=True)
        t.start()
        t.join(4)
        name = result.get("name", "")
        if name and name != ip:
            self.app.store.add_hostname(ip, name.lower())
        self._json({"ok": bool(name), "name": name})

    def api_post_export(self, body):
        what = "calls" if body.get("what") == "calls" else "addresses"
        fmt = "json" if body.get("format") == "json" else "csv"
        self.app.engine.flush()
        rows = (self.app.store.export_calls() if what == "calls"
                else self.app.store.export_addresses())
        stamp = time.strftime("%Y-%m-%d-%H%M%S")
        folder = _downloads_dir()
        path = folder / f"netra-{what}-{stamp}.{fmt}"
        if fmt == "json":
            text = json.dumps(rows, indent=1)
        else:
            buf = io.StringIO()
            if rows:
                writer = csv.DictWriter(buf, fieldnames=list(rows[0]))
                writer.writeheader()
                for r in rows:
                    flat = dict(r)
                    for k, v in flat.items():
                        if isinstance(v, list):
                            flat[k] = "; ".join(str(x) for x in v)
                        elif k in ("first_seen", "last_seen", "started", "ended"):
                            flat[k] = time.strftime("%Y-%m-%d %H:%M:%S",
                                                    time.localtime(v))
                    writer.writerow(flat)
            text = buf.getvalue()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        self._json({"ok": True, "path": str(path), "rows": len(rows)})

    def api_post_scenario(self, body):
        """Play one lesson scenario (made-up practice traffic)."""
        name = str(body.get("name", ""))
        if name not in scenarios.SCENARIOS:
            return self._error(404, "Unknown scenario")
        run, count = scenarios.play(self.app.engine, name)
        self._json({"ok": True, "name": name, "run": run, "packets": count})

    def api_post_lookup(self, body):
        """The lessons' DNS lookup tool: one real question to this computer's
        own DNS server."""
        if self.app.demo:
            return self._error(409, "Lookups are off in demo mode, because a "
                                    "lookup sends a real question to the network.")
        try:
            self._json({"ok": True, **lookup.lookup(body.get("name", ""),
                                                    body.get("type", "A"))})
        except lookup.LookupError_ as exc:
            self._error(422, str(exc))

    def api_post_practice(self, body):
        """Start, stop or ask about the practice web server of the HTTP lesson."""
        action = body.get("action", "status")
        practice = self.app.practice
        if action == "start":
            state = practice.start()
        elif action == "stop":
            state = practice.stop()
        elif action == "status":
            state = practice.status()
        else:
            raise ValueError("unknown action")
        self._json({"ok": True, **state})

    def api_post_learn(self, body):
        """Remember that a lesson or a lesson task is done (or not)."""
        kind = "tasks" if "task" in body else "lessons"
        key = str(body["task" if kind == "tasks" else "lesson"])[:80]
        progress = self.app.store.get_meta("learn", None) or {}
        done = set(progress.get(kind, []))
        if body.get("done", True):
            done.add(key)
        else:
            done.discard(key)
        progress[kind] = sorted(done)[:2000]
        self.app.store.set_meta("learn", progress)
        self._json({"ok": True, "learn": _progress(progress)})

    def api_post_quit(self, body):
        self._json({"ok": True})
        threading.Thread(target=self.app.request_quit, daemon=True).start()


def _progress(saved) -> dict:
    saved = saved or {}
    return {"lessons": list(saved.get("lessons", [])),
            "tasks": list(saved.get("tasks", []))}


def _downloads_dir() -> Path:
    home = Path.home()
    cfg = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config")) / "user-dirs.dirs"
    try:
        for line in cfg.read_text().splitlines():
            if line.startswith("XDG_DOWNLOAD_DIR="):
                value = line.split("=", 1)[1].strip().strip('"')
                folder = Path(value.replace("$HOME", str(home)))
                if folder.is_dir():
                    return folder
    except OSError:
        pass
    folder = home / "Downloads"
    return folder if folder.is_dir() else home


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        # A browser closing a connection early is normal, not an error.
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


def make_server(app, port: int) -> Server:
    handler = type("BoundHandler", (Handler,), {"app": app})
    return Server(("127.0.0.1", port), handler)
