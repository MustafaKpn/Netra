"""Network interface inventory, live rates, and the local-port -> program map."""
from __future__ import annotations

import os
import socket
import threading
import time
from collections import deque

import psutil

HISTORY = 60  # seconds of per-interface rate history kept for sparklines
# A reading longer than this is not one second of traffic: the computer slept
# or the clock jumped. It is left out of the speed log, not averaged in.
MAX_SAMPLE_SECONDS = 5.0


class SpeedLog:
    """Adds up per-interface readings into one row per interface per minute.

    A row is (minute, interface, seconds measured, bytes received, bytes
    sent, highest receive speed, highest send speed). The average speed of a
    period is bytes / seconds measured, so time when nothing was measuring
    (app closed, computer asleep) never counts as "zero speed".
    """

    def __init__(self):
        self.lock = threading.Lock()
        self._rows: dict[tuple, list] = {}

    def add(self, now: float, name: str, seconds: float, received: int, sent: int):
        if not 0 < seconds <= MAX_SAMPLE_SECONDS:
            return
        key = (int(now) // 60 * 60, name)
        with self.lock:
            row = self._rows.get(key)
            if row is None:
                if len(self._rows) > 20000:      # nobody is collecting: start over
                    self._rows.clear()
                row = self._rows[key] = [0.0, 0, 0, 0.0, 0.0]
            row[0] += seconds
            row[1] += received
            row[2] += sent
            row[3] = max(row[3], received / seconds)
            row[4] = max(row[4], sent / seconds)

    def take(self, now: float | None = None) -> list[tuple]:
        """Remove and return the rows of minutes that are over (all, if now is None)."""
        current = None if now is None else int(now) // 60 * 60
        with self.lock:
            done = [k for k in self._rows if current is None or k[0] < current]
            return [(*k, *self._rows.pop(k)) for k in sorted(done)]


def kind_of(name: str) -> str:
    if name == "lo":
        return "Loopback"
    if os.path.isdir(f"/sys/class/net/{name}/wireless") or name.startswith("wl"):
        return "Wi-Fi"
    if name.startswith(("tun", "tap", "wg", "ppp", "tailscale", "nordlynx", "proton")):
        return "VPN / tunnel"
    if name.startswith(("docker", "br-", "veth", "virbr", "vbox", "vmnet", "lxc",
                        "cni", "flannel", "podman")):
        return "Virtual"
    if name.startswith(("en", "eth")):
        return "Ethernet"
    if name.startswith(("ww", "usb")):
        return "Mobile / USB"
    return "Other"


def default_route_ifaces() -> set[str]:
    out = set()
    try:
        with open("/proc/net/route") as fh:
            next(fh, None)
            for line in fh:
                parts = line.split()
                if len(parts) > 2 and parts[1] == "00000000":
                    out.add(parts[0])
    except OSError:
        pass
    try:
        with open("/proc/net/ipv6_route") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 10 and parts[0] == "0" * 32 and parts[1] == "00" \
                        and parts[9] != "lo":
                    out.add(parts[9])
    except OSError:
        pass
    return out


class SystemMonitor(threading.Thread):
    """Polls interfaces once a second and the socket table every 1.5 s."""

    def __init__(self):
        super().__init__(daemon=True, name="system-monitor")
        self.lock = threading.Lock()
        self.interfaces: dict[str, dict] = {}
        self.local_ips: dict[str, str] = {}       # ip -> interface name
        self.port_procs: dict[tuple, str] = {}    # (transport, local port) -> name
        self._prev: dict[str, tuple] = {}
        self._prev_t = 0.0
        self._hist: dict[str, deque] = {}
        self._pid_names: dict[int, str] = {}
        self.speeds = SpeedLog()
        self._stop_evt = threading.Event()
        self.refresh_interfaces()
        self.refresh_procs()

    def run(self):
        n = 0
        while not self._stop_evt.wait(0.5):
            n += 1
            try:
                if n % 2 == 0:
                    self.refresh_interfaces()
                if n % 3 == 0:
                    self.refresh_procs()
            except Exception:  # noqa: BLE001 - monitoring must not die
                pass

    def stop(self):
        self._stop_evt.set()

    def refresh_interfaces(self):
        now = time.time()
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        counters = psutil.net_io_counters(pernic=True)
        defaults = default_route_ifaces()
        dt = now - self._prev_t if self._prev_t else 0
        out, local = {}, {}
        for name in sorted(set(addrs) | set(stats)):
            st = stats.get(name)
            ip4, ip6, mac = [], [], ""
            for a in addrs.get(name, ()):
                if a.family == socket.AF_INET:
                    ip4.append(a.address)
                    local[a.address] = name
                elif a.family == socket.AF_INET6:
                    addr = a.address.split("%")[0]
                    ip6.append(addr)
                    local[addr] = name
                elif a.family == psutil.AF_LINK:
                    mac = a.address
            c = counters.get(name)
            rx_rate = tx_rate = 0.0
            if c:
                prev = self._prev.get(name)
                if prev and dt > 0:
                    # a counter that went backwards was reset: count it as 0
                    received = max(0, c.bytes_recv - prev[0])
                    sent = max(0, c.bytes_sent - prev[1])
                    rx_rate, tx_rate = received / dt, sent / dt
                    if st and st.isup:
                        self.speeds.add(now, name, dt, received, sent)
                self._prev[name] = (c.bytes_recv, c.bytes_sent)
            hist = self._hist.setdefault(name, deque(maxlen=HISTORY))
            if dt > 0:
                hist.append((round(rx_rate), round(tx_rate)))
            out[name] = {
                "name": name, "kind": kind_of(name),
                "up": bool(st and st.isup),
                "speed": st.speed if st else 0, "mtu": st.mtu if st else 0,
                "mac": mac if mac and mac != "00:00:00:00:00:00" else "",
                "ipv4": ip4, "ipv6": ip6,
                "default": name in defaults,
                "rx_rate": rx_rate, "tx_rate": tx_rate,
                "rx_bytes": c.bytes_recv if c else 0,
                "tx_bytes": c.bytes_sent if c else 0,
                "rx_packets": c.packets_recv if c else 0,
                "tx_packets": c.packets_sent if c else 0,
                "errors": (c.errin + c.errout) if c else 0,
                "drops": (c.dropin + c.dropout) if c else 0,
                "history": list(hist),
            }
        for gone in set(self._hist) - set(out):
            self._hist.pop(gone, None)
            self._prev.pop(gone, None)
        self._prev_t = now
        with self.lock:
            self.interfaces, self.local_ips = out, local

    def refresh_procs(self):
        mapping = {}
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.Error, OSError):
            return
        for c in conns:
            if not c.pid or not c.laddr:
                continue
            name = self._pid_names.get(c.pid)
            if name is None:
                try:
                    name = psutil.Process(c.pid).name()
                except (psutil.Error, OSError):
                    name = ""
                if len(self._pid_names) > 4096:
                    self._pid_names.clear()
                self._pid_names[c.pid] = name
            if name:
                transport = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
                mapping[(transport, c.laddr.port)] = name
        # keep recently seen ports a little longer: short connections vanish
        # from the table before their last packets are processed
        merged = dict(self.port_procs)
        if len(merged) > 20000:
            merged = {}
        merged.update(mapping)
        self.port_procs = merged

    def snapshot(self) -> list[dict]:
        with self.lock:
            return list(self.interfaces.values())
