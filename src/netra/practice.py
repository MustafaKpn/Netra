"""A tiny plain-HTTP server to practise on, for the HTTP lesson.

Almost every real website is encrypted now, so real HTTP can no longer be
read in a capture. This server gives the learner real, readable HTTP: it
runs on this computer only (127.0.0.1), on a port the system picks, and
stops by itself after a while.

It serves a handful of fixed pages that each show one idea of the lesson.
It reads no files and keeps nothing.
"""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RUN_SECONDS = 20 * 60          # stop by itself after this long
MAX_BODY = 4096
ETAG = '"v1"'
PAGES = {
    "/": ("text/html; charset=utf-8",
          "<h1>Netra practice server</h1>\n"
          "<p>Try /old, /missing and a POST to /notes.</p>\n"),
    "/new": ("text/plain; charset=utf-8", "This page moved here.\n"),
}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "netra-practice"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return self.server_version

    def _send(self, code, ctype="text/plain; charset=utf-8", body="", headers=()):
        data = body.encode()
        self.send_response(code)
        for key, value in headers:
            self.send_header(key, value)
        if data:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/old":
            return self._send(301, headers=[("Location", "/new")])
        if path not in PAGES:
            return self._send(404, body="No such page.\n")
        if path == "/" and self.headers.get("If-None-Match") == ETAG:
            return self._send(304, headers=[("ETag", ETAG)])
        ctype, body = PAGES[path]
        extra = [("ETag", ETAG), ("Cache-Control", "max-age=60"),
                 ("Set-Cookie", "session=practice; HttpOnly; SameSite=Strict")] \
            if path == "/" else []
        return self._send(200, ctype, body, extra)

    do_HEAD = do_GET

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            self.close_connection = True
            return self._send(413, body="Too large for the practice server.\n")
        self.rfile.read(length)
        if self.path.split("?", 1)[0] != "/notes":
            return self._send(404, body="No such page.\n")
        return self._send(201, body=f"Saved nothing, but received {length} bytes.\n",
                          headers=[("Location", "/notes/1")])


class PracticeServer:
    """Starts and stops the practice server. Safe to call from any thread."""

    def __init__(self, run_seconds: float = RUN_SECONDS):
        self._lock = threading.Lock()
        self._server = None
        self._until = 0.0
        self.run_seconds = run_seconds

    def status(self) -> dict:
        with self._lock:
            if self._server is None:
                return {"running": False}
            port = self._server.server_address[1]
            return {"running": True, "port": port, "url": f"http://127.0.0.1:{port}",
                    "minutes_left": max(0, round((self._until - time.time()) / 60))}

    def start(self) -> dict:
        with self._lock:
            self._until = time.time() + self.run_seconds
            if self._server is None:
                server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
                server.daemon_threads = True
                self._server = server
                threading.Thread(target=server.serve_forever, daemon=True,
                                 name="practice-http").start()
                threading.Thread(target=self._watch, args=(server,), daemon=True,
                                 name="practice-timer").start()
        return self.status()

    def stop(self) -> dict:
        with self._lock:
            server, self._server = self._server, None
        if server is not None:
            server.shutdown()
            server.server_close()
        return self.status()

    def _watch(self, server):
        while True:
            time.sleep(min(5.0, max(0.05, self.run_seconds / 4)))
            with self._lock:
                if self._server is not server:
                    return
                expired = time.time() >= self._until
            if expired:
                self.stop()
                return
