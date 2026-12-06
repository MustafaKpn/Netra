"""Capture backends.

Every backend is swappable and feeds the same two engine callbacks:
    engine.on_packet(ts, ifname, pkttype, ethertype, data, wire_len)
    engine.on_connection(ts, transport, lip, lport, rip, rport)

Backends, in order of preference:
  dumpcap      Wireshark's capture tool (works without root for members of
               the "wireshark" group).
  helper       our own tiny reader (capture_helper.py); used directly when
               running as root, or through pkexec after the user approves.
  connections  no privileges at all: polls the kernel's connection table.
               Shows who is being talked to, but not packet sizes.
"""
from __future__ import annotations

import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

HELPER = Path(__file__).with_name("capture_helper.py")
SNAPLEN = 1024
LINKTYPE_SLL = 113
LINKTYPE_SLL2 = 276
LINKTYPE_RAW = 101

MODES = {
    "dumpcap": "Full packet capture (dumpcap)",
    "helper": "Full packet capture (administrator helper)",
    "connections": "Limited mode: connections only",
    "stopped": "Stopped",
}


def helper_can_run_directly() -> bool:
    if os.geteuid() == 0:
        return True
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
        s.close()
        return True
    except OSError:
        return False


def dumpcap_path() -> str | None:
    path = shutil.which("dumpcap")
    return path if path and os.access(path, os.X_OK) else None


class PcapStreamBackend(threading.Thread):
    """Run a child process that emits a pcap stream on stdout and parse it."""

    def __init__(self, engine, mode: str, cmd: list[str], on_exit=None):
        super().__init__(daemon=True, name=f"capture-{mode}")
        self.engine, self.mode, self.cmd, self.on_exit = engine, mode, cmd, on_exit
        self.proc: subprocess.Popen | None = None
        self.error = ""
        self.got_header = threading.Event()
        self._stopping = False

    def run(self):
        try:
            self.proc = subprocess.Popen(
                self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, start_new_session=False)
        except OSError as exc:
            self.error = str(exc)
            self._finish()
            return
        try:
            self._pump(self.proc.stdout)
        except Exception as exc:  # noqa: BLE001 - report, never crash the app
            self.error = f"{type(exc).__name__}: {exc}"
        finally:
            if not self.error and not self._stopping:
                err = b""
                try:
                    self.proc.wait(timeout=2)
                    err = self.proc.stderr.read() or b""
                except Exception:  # noqa: BLE001
                    pass
                tail = err.decode("utf-8", "replace").strip().splitlines()[-1:]
                self.error = (tail[0] if tail else
                              f"capture process ended (exit {self.proc.returncode})")
            self._finish()

    def _finish(self):
        self.stop()
        if self.on_exit and not self._stopping_requested:
            self.on_exit(self)

    _stopping_requested = False

    def _pump(self, stream):
        head = _read_exact(stream, 24)
        if head is None:
            return
        magic = struct.unpack("<I", head[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            endian = "<"
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
            endian = ">"
        else:
            raise ValueError("capture stream is not pcap")
        nano = struct.unpack(endian + "I", head[:4])[0] == 0xA1B23C4D
        frac = 1e-9 if nano else 1e-6
        linktype = struct.unpack(endian + "I", head[20:24])[0]
        if linktype not in (LINKTYPE_SLL, LINKTYPE_SLL2, LINKTYPE_RAW):
            raise ValueError(f"unsupported link type {linktype}")
        self.got_header.set()
        rec = struct.Struct(endian + "IIII")
        on_packet = self.engine.on_packet
        ifnames: dict[int, str] = {}
        while True:
            h = _read_exact(stream, 16)
            if h is None:
                return
            sec, sub, caplen, wirelen = rec.unpack(h)
            if caplen > 262144:
                raise ValueError("corrupt capture stream")
            data = _read_exact(stream, caplen)
            if data is None:
                return
            ts = sec + sub * frac
            if linktype == LINKTYPE_SLL2:
                if caplen < 20:
                    continue
                proto, _, idx, _hatype, pkttype, halen = struct.unpack_from(
                    "!HHIHBB", data)
                name = ifnames.get(idx)
                if name is None:
                    try:
                        name = socket.if_indextoname(idx)
                    except OSError:
                        name = ""
                    ifnames[idx] = name
                on_packet(ts, name, pkttype, proto, data[20:], wirelen - 20,
                          data[12:12 + min(halen, 8)])
            elif linktype == LINKTYPE_SLL:
                if caplen < 16:
                    continue
                pkttype, = struct.unpack_from("!H", data)
                proto, = struct.unpack_from("!H", data, 14)
                on_packet(ts, "", pkttype, proto, data[16:], wirelen - 16)
            else:
                proto = 0x86DD if data[:1] and data[0] >> 4 == 6 else 0x0800
                on_packet(ts, "", 0, proto, data, wirelen)

    def stop(self):
        self._stopping = True
        proc = self.proc
        if proc and proc.poll() is None:
            for closer in (proc.stdin,):
                try:
                    closer.close()
                except Exception:  # noqa: BLE001
                    pass
            try:
                proc.terminate()
            except (PermissionError, ProcessLookupError):
                pass  # root-owned helper: it exits when its pipes close
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except (PermissionError, ProcessLookupError):
                    pass
        if proc:
            for stream in (proc.stdout, proc.stderr):
                try:
                    stream.close()
                except Exception:  # noqa: BLE001
                    pass

    def request_stop(self):
        self._stopping_requested = True
        self.stop()


def _read_exact(stream, n):
    buf = stream.read(n)
    if buf is None or len(buf) < n:
        return None
    return buf


class ConnectionsBackend(threading.Thread):
    """Unprivileged fallback: watch the kernel connection table."""

    mode = "connections"
    error = ""

    def __init__(self, engine, interval=1.0):
        super().__init__(daemon=True, name="capture-connections")
        self.engine, self.interval = engine, interval
        self._stop_evt = threading.Event()

    def run(self):
        import psutil
        seen: set = set()
        first = True
        while not self._stop_evt.is_set():
            now = time.time()
            current = set()
            try:
                conns = psutil.net_connections(kind="inet")
            except (psutil.Error, OSError):
                conns = []
            for c in conns:
                if not c.raddr:
                    continue
                transport = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
                key = (transport, c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port)
                current.add(key)
                if key not in seen:
                    self.engine.on_connection(now, *key, existing=first)
            for key in seen - current:
                self.engine.on_connection(now, *key, closed=True)
            seen = current
            first = False
            self._stop_evt.wait(self.interval)

    def request_stop(self):
        self._stop_evt.set()


class CaptureManager:
    """Chooses, starts, stops and reports on the capture backend."""

    def __init__(self, engine, own_port: int, prefer: str = "auto"):
        self.engine, self.own_port, self.prefer = engine, own_port, prefer
        self.backend = None
        self.mode = "stopped"
        self.message = ""
        self.lock = threading.RLock()

    # -- commands -------------------------------------------------------
    def _dumpcap_cmd(self, sll2=True):
        path = dumpcap_path()
        if not path:
            return None
        port = self.own_port
        bpf = f"not (tcp port {port} and (host 127.0.0.1 or host ::1))"
        # "cooked v2" framing carries the interface of every packet; older
        # libpcap versions only offer v1, where we infer it from the addresses.
        link = ["-y", "LINUX_SLL2"] if sll2 else []
        return [path, "-i", "any", *link, "-P", "-q", "-s", str(SNAPLEN),
                "-f", bpf, "-w", "-"]

    def _helper_cmd(self, elevate: bool):
        cmd = [sys.executable, "-I", str(HELPER), str(SNAPLEN)]
        if elevate:
            pk = shutil.which("pkexec")
            if not pk:
                return None
            return [pk] + cmd
        return cmd

    def can_elevate(self) -> bool:
        return bool(shutil.which("pkexec")) and self.mode == "connections"

    # -- lifecycle ------------------------------------------------------
    def start(self):
        with self.lock:
            self.stop()
            order = (["helper", "dumpcap", "connections"]
                     if self.prefer == "auto" else [self.prefer, "connections"])
            for mode in order:
                if mode == "helper" and not helper_can_run_directly():
                    continue
                if self._try(mode):
                    return
            self._try("connections")

    def elevate(self) -> bool:
        """Ask for administrator rights (polkit prompt) and switch to full capture."""
        with self.lock:
            cmd = self._helper_cmd(elevate=True)
            if not cmd:
                self.message = "pkexec is not installed"
                return False
            old = self.backend
            backend = PcapStreamBackend(self.engine, "helper", cmd, self._on_exit)
            backend.start()
            # The polkit dialog can take a while; wait for the stream header.
            deadline = time.time() + 120
            while time.time() < deadline:
                if backend.got_header.wait(0.25):
                    if old:
                        old.request_stop()
                    self.backend, self.mode, self.message = backend, "helper", ""
                    return True
                if not backend.is_alive():
                    break
            backend.request_stop()
            self.message = "Administrator access was not granted"
            return False

    def _try(self, mode: str) -> bool:
        if mode == "connections":
            backend = ConnectionsBackend(self.engine)
            backend.start()
            self.backend, self.mode = backend, "connections"
            return True
        if mode == "dumpcap":
            cmds = [self._dumpcap_cmd(True), self._dumpcap_cmd(False)]
        else:
            cmds = [self._helper_cmd(False)]
        for cmd in cmds:
            if not cmd:
                return False
            backend = PcapStreamBackend(self.engine, mode, cmd, self._on_exit)
            backend.start()
            if backend.got_header.wait(4.0):
                self.backend, self.mode, self.message = backend, mode, ""
                return True
            backend.request_stop()
            self.message = backend.error or f"{mode} did not start"
        return False

    def _on_exit(self, backend):
        """A packet backend died on its own: fall back so the UI keeps working."""
        with self.lock:
            if backend is not self.backend:
                return
            self.message = f"Packet capture stopped: {backend.error}"
            self._try("connections")

    def stop(self):
        with self.lock:
            if self.backend:
                self.backend.request_stop()
            self.backend, self.mode = None, "stopped"

    def status(self) -> dict:
        return {
            "mode": self.mode,
            "label": MODES.get(self.mode, self.mode),
            "full": self.mode in ("dumpcap", "helper"),
            "message": self.message,
            "can_elevate": self.can_elevate(),
        }
