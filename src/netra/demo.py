"""Demo mode: realistic made-up traffic, so the app can be tried (and
screenshotted) without capture permissions and without showing real activity.

Nothing here touches the network. Packets are built in memory and handed to
the engine exactly like captured ones, so the whole pipeline is exercised.

The remote addresses are well-known public DNS and registry servers, chosen
only because they are registered in different countries. The host names use
the reserved ``.example`` ending and the program names are generic.
"""
from __future__ import annotations

import math
import random
import socket
import struct
import threading
import time
from collections import deque

LOCAL_IP = "192.168.1.20"
ROUTER_IP = "192.168.1.1"
PRINTER_IP = "192.168.1.40"
MDNS_GROUP = "224.0.0.251"
IFACE = "wlan0"

# (address, host name, kind, program, relative weight)
SITES = [
    ("8.8.8.8", "search.example", "https", "browser", 10),
    ("1.1.1.1", "cdn.example", "https", "browser", 9),
    ("193.0.14.129", "news.example", "https", "browser", 6),
    ("192.36.148.17", "music.example", "quic", "music", 6),
    ("202.12.27.33", "video.example", "quic", "browser", 7),
    ("168.126.63.1", "games.example", "https", "games", 3),
    ("194.0.1.1", "mail.example", "imaps", "mail", 4),
    ("200.160.0.10", "shop.example", "https", "browser", 3),
    ("196.216.2.6", "maps.example", "https", "browser", 2),
    ("94.140.14.14", "updates.example", "http", "updater", 2),
    ("101.101.101.101", "chat.example", "https", "chat", 4),
    ("200.1.122.10", "photos.example", "https", "sync", 2),
    ("9.9.9.9", "time.example", "ntp", "timesync", 1),
    ("2001:4860:4860::8888", "docs.example", "https", "browser", 3),
]
PORTS = {"https": ("TCP", 443), "quic": ("UDP", 443), "imaps": ("TCP", 993),
         "http": ("TCP", 80), "ntp": ("UDP", 123)}
LOCAL_IP6 = "2001:db8:1::20"
UNSEEN_SITE = "photos.example"     # not in the seeded history


# ---------------------------------------------------------------- packet builders
def ip_packet(src: str, dst: str, proto: int, payload: bytes) -> tuple[int, bytes]:
    """Build an IPv4 or IPv6 packet. Returns (ethertype, bytes)."""
    if ":" in src:
        head = struct.pack("!IHBB", 6 << 28, len(payload), proto, 64)
        return 0x86DD, (head + socket.inet_pton(socket.AF_INET6, src)
                        + socket.inet_pton(socket.AF_INET6, dst) + payload)
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, proto,
                       0, socket.inet_aton(src), socket.inet_aton(dst))
    return 0x0800, head + payload


def tcp_segment(sport, dport, flags=0x18, payload=b"") -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 65535,
                       0, 0) + payload


def udp_datagram(sport, dport, payload=b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def _dns_name(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def dns_query(name: str, qtype: int = 1) -> bytes:
    return (struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + _dns_name(name)
            + struct.pack("!HH", qtype, 1))


def dns_answer(name: str, ip: str) -> bytes:
    v6 = ":" in ip
    qtype = 28 if v6 else 1
    rdata = socket.inet_pton(socket.AF_INET6 if v6 else socket.AF_INET, ip)
    question = _dns_name(name) + struct.pack("!HH", qtype, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(rdata)) + rdata
    return struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + question + answer


def tls_client_hello(host: str) -> bytes:
    name = host.encode()
    sni = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    ext = struct.pack("!HH", 0, len(sni)) + sni
    body = (b"\x03\x03" + b"\0" * 32 + b"\0" + struct.pack("!H", 2) + b"\x13\x01"
            + b"\x01\0" + struct.pack("!H", len(ext)) + ext)
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


TLS_SERVER_HELLO = b"\x16\x03\x03\x00\x30\x02" + b"\0" * 47
TLS_DATA = b"\x17\x03\x03\x04\x00" + b"\0" * 24


# ---------------------------------------------------------------- fake system
class DemoMonitor:
    """Stands in for ifaces.SystemMonitor with a made-up set of interfaces."""

    def __init__(self):
        self.lock = threading.Lock()
        self.local_ips = {LOCAL_IP: IFACE, LOCAL_IP6: IFACE, "127.0.0.1": "lo"}
        self.port_procs: dict[tuple, str] = {}
        self._history = deque([(0, 0)] * 30, maxlen=60)
        self._second = [0, 0]
        self._totals = [0, 0, 0, 0]
        from .ifaces import SpeedLog
        self.speeds = SpeedLog()
        self._stop_evt = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name="demo-monitor")

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop_evt.set()

    def _run(self):
        while not self._stop_evt.wait(1.0):
            with self.lock:
                self._history.append(tuple(self._second))
                self.speeds.add(time.time(), IFACE, 1.0, *self._second)
                self._second = [0, 0]

    def account(self, received: int, sent: int):
        with self.lock:
            self._second[0] += received
            self._second[1] += sent
            self._totals[0] += received
            self._totals[1] += sent
            self._totals[2] += 1 if received else 0
            self._totals[3] += 1 if sent else 0

    def snapshot(self) -> list[dict]:
        with self.lock:
            history = list(self._history)
            rx, tx, rxp, txp = self._totals
        last = history[-1]

        def card(name, kind, up, **extra):
            base = {"name": name, "kind": kind, "up": up, "speed": 0, "mtu": 1500,
                    "mac": "", "ipv4": [], "ipv6": [], "default": False,
                    "rx_rate": 0, "tx_rate": 0, "rx_bytes": 0, "tx_bytes": 0,
                    "rx_packets": 0, "tx_packets": 0, "errors": 0, "drops": 0,
                    "history": [(0, 0)] * len(history)}
            base.update(extra)
            return base

        return [
            card(IFACE, "Wi-Fi", True, speed=866, mac="02:00:00:00:00:20",
                 ipv4=[LOCAL_IP], ipv6=[LOCAL_IP6], default=True,
                 rx_rate=last[0], tx_rate=last[1],
                 rx_bytes=1_840_000_000 + rx, tx_bytes=212_000_000 + tx,
                 rx_packets=1_500_000 + rxp, tx_packets=900_000 + txp,
                 history=history),
            card("eth0", "Ethernet", False, mac="02:00:00:00:00:21", speed=1000),
            card("lo", "Loopback", True, mtu=65536, ipv4=["127.0.0.1"], ipv6=["::1"],
                 rx_bytes=48_000_000, tx_bytes=48_000_000),
        ]


# ---------------------------------------------------------------- traffic generator
class DemoBackend(threading.Thread):
    """Generates a steady, varied stream of sample traffic."""

    mode = "demo"
    error = ""

    def __init__(self, engine, monitor: DemoMonitor, seed: int | None = None):
        super().__init__(daemon=True, name="capture-demo")
        self.engine, self.monitor = engine, monitor
        self.rnd = random.Random(seed)
        self._stop_evt = threading.Event()
        self._next_port = 40000

    def request_stop(self):
        self._stop_evt.set()

    def run(self):
        weights = [s[4] for s in SITES]
        # start with one visit under way, so the list is never empty at first
        first = self.rnd.choices(SITES, weights)[0]
        sessions = [self._background(), self._session(*first[:4])]
        while not self._stop_evt.wait(0.04):
            if len(sessions) < 9 and self.rnd.random() < 0.10:
                site = self.rnd.choices(SITES, weights)[0]
                sessions.append(self._session(*site[:4]))
            for session in self.rnd.sample(sessions, k=min(3, len(sessions))):
                try:
                    for _ in range(self.rnd.randint(1, 3)):
                        step = next(session)
                        if step is not None:        # None = stay quiet this turn
                            self._emit(*step)
                except StopIteration:
                    sessions.remove(session)

    def _emit(self, outgoing: bool, ethertype: int, data: bytes, wire_len: int = 0):
        wire_len = wire_len or len(data)
        self.engine.on_packet(time.time(), IFACE, 4 if outgoing else 0, ethertype,
                              data, wire_len)
        self.monitor.account(0 if outgoing else wire_len, wire_len if outgoing else 0)

    def _port(self, transport: str, program: str) -> int:
        self._next_port = 40000 + (self._next_port - 39999) % 20000
        self.monitor.port_procs[(transport, self._next_port)] = program
        return self._next_port

    def _session(self, ip, host, kind, program):
        """One visit to a site: DNS lookup, handshake, data, goodbye."""
        rnd = self.rnd
        transport, rport = PORTS[kind]
        local = LOCAL_IP6 if ":" in ip else LOCAL_IP
        out = lambda proto, seg, size=0: (True, *ip_packet(local, ip, proto, seg), size)
        back = lambda proto, seg, size=0: (False, *ip_packet(ip, local, proto, seg), size)

        dns_port = self._port("UDP", "resolver")
        yield True, *ip_packet(LOCAL_IP, ROUTER_IP, 17,
                               udp_datagram(dns_port, 53, dns_query(host))), 0
        yield False, *ip_packet(ROUTER_IP, LOCAL_IP, 17,
                                udp_datagram(53, dns_port, dns_answer(host, ip))), 0

        lport = self._port(transport, program)
        if kind == "ntp":
            yield out(17, udp_datagram(lport, rport, b"\x23" + b"\0" * 47))
            yield back(17, udp_datagram(rport, lport, b"\x24" + b"\0" * 47))
            return
        if kind == "quic":
            yield out(17, udp_datagram(lport, rport, b"\xc0" + b"\0" * 40), 1250)
            yield back(17, udp_datagram(rport, lport, b"\xc0" + b"\0" * 40), 1250)
            for _ in range(rnd.randint(15, 90)):
                yield back(17, udp_datagram(rport, lport, b"\x40" + b"\0" * 30),
                           rnd.randint(900, 1350))
                if rnd.random() < 0.3:
                    yield out(17, udp_datagram(lport, rport, b"\x40" + b"\0" * 20),
                              rnd.randint(60, 120))
            return

        yield out(6, tcp_segment(lport, rport, 0x02))
        yield back(6, tcp_segment(rport, lport, 0x12))
        yield out(6, tcp_segment(lport, rport, 0x10))
        if kind == "http":
            request = f"GET /releases/latest.json HTTP/1.1\r\nHost: {host}\r\n\r\n"
            yield out(6, tcp_segment(lport, rport, 0x18, request.encode()))
            yield back(6, tcp_segment(rport, lport, 0x18, b"HTTP/1.1 200 OK\r\n\r\n"),
                       rnd.randint(400, 1400))
        else:
            yield out(6, tcp_segment(lport, rport, 0x18, tls_client_hello(host)), 517)
            yield back(6, tcp_segment(rport, lport, 0x18, TLS_SERVER_HELLO), 1400)
            upload = rnd.random() < 0.12          # now and then we send more
            for _ in range(rnd.randint(6, 60)):
                big, small = rnd.randint(700, 1400), rnd.randint(70, 180)
                yield back(6, tcp_segment(rport, lport, 0x18, TLS_DATA),
                           small if upload else big)
                if upload or rnd.random() < 0.4:
                    yield out(6, tcp_segment(lport, rport, 0x18, TLS_DATA),
                              big if upload else small)
                else:
                    yield out(6, tcp_segment(lport, rport, 0x10))
        yield out(6, tcp_segment(lport, rport, 0x11))
        yield back(6, tcp_segment(rport, lport, 0x11))

    def _background(self):
        """Never-ending local chatter: device discovery and the printer."""
        rnd = self.rnd
        port = self._port("TCP", "printing")
        while True:
            for _ in range(rnd.randint(40, 160)):
                yield None             # stay quiet most of the time
            choice = rnd.random()
            if choice < 0.6:
                yield True, *ip_packet(LOCAL_IP, MDNS_GROUP, 17, udp_datagram(
                    5353, 5353, dns_query("_ipp._tcp.local", 12))), 0
                yield False, *ip_packet(PRINTER_IP, MDNS_GROUP, 17, udp_datagram(
                    5353, 5353, dns_query("printer.local", 1))), 0
            else:
                yield True, *ip_packet(LOCAL_IP, PRINTER_IP, 6,
                                       tcp_segment(port, 631, 0x18, b"\0" * 20)), 0
                yield False, *ip_packet(PRINTER_IP, LOCAL_IP, 6,
                                        tcp_segment(631, port, 0x10)), 0


class DemoCapture:
    """Same interface as capture.CaptureManager, backed by DemoBackend."""

    def __init__(self, engine, monitor: DemoMonitor):
        self.engine, self.monitor = engine, monitor
        self.backend: DemoBackend | None = None

    def start(self):
        self.stop()
        self.backend = DemoBackend(self.engine, self.monitor)
        self.backend.start()

    def stop(self):
        if self.backend:
            self.backend.request_stop()
            self.backend = None

    def elevate(self) -> bool:
        return False

    def status(self) -> dict:
        return {"mode": "demo", "label": "Demo mode: sample data", "full": True,
                "message": "", "can_elevate": False}


def seed_speeds(store, now: float, rnd: random.Random):
    """A made-up year of interface speeds: busy evenings, nights switched off,
    a holiday with nothing measured, and a cable used in the first months."""
    def reading(t, seconds, scale):
        hour = time.localtime(t).tm_hour
        if hour < 7:                                   # computer off at night
            return None
        busy = 0.2 + 0.8 * max(0.0, math.sin((hour - 7) / 17 * math.pi))
        rx = scale * busy * rnd.uniform(0.4, 1.6)      # average bytes per second
        tx = rx * rnd.uniform(0.06, 0.14)
        used = seconds * rnd.uniform(0.7, 1.0)
        return (used, int(rx * used), int(tx * used),
                rx * rnd.uniform(4, 12), tx * rnd.uniform(3, 8))

    hours, minutes = [], []
    first_hour = int(now - 365 * 86400) // 3600 * 3600
    recent = int(now - 7 * 86400) // 3600 * 3600
    for t in range(first_hour, recent, 3600):
        day = (now - t) / 86400
        if 200 < day < 214:                            # away: nothing measured
            continue
        cable = day > 250                              # used a cable back then
        row = reading(t, 3600, 1_400_000 if cable else 620_000)
        if row:
            hours.append((t, "eth0" if cable else IFACE, *row))
    for t in range(recent, int(now) // 60 * 60, 60):
        row = reading(t, 60, 620_000)
        if row:
            minutes.append((t, IFACE, *row))
    store.add_speeds(hours, span=3600)
    store.add_speeds(minutes)


def seed_history(store, days: int = 7, seed: int = 7):
    """Fill the database with a plausible past so charts are not empty."""
    from . import geo

    rnd = random.Random(seed)
    now = time.time()
    start = now - days * 86400
    buckets: dict[tuple, list] = {}
    calls, addresses = [], {}
    for ip, host, kind, program, weight in SITES:
        if host == UNSEEN_SITE:
            continue             # left out so the demo shows a "New" address
        where = geo.lookup(ip)
        transport, rport = PORTS[kind]
        service = {"https": "HTTPS", "quic": "QUIC", "imaps": "IMAPS",
                   "http": "HTTP", "ntp": "NTP"}[kind]
        first = start + rnd.random() * 86400 * 2
        total = {"calls": 0, "in": 0, "out": 0, "pin": 0, "pout": 0, "last": first}
        t = first
        while t < now - 120:
            # busier in the evening, quiet at night
            hour = time.localtime(t).tm_hour
            activity = 0.15 + 0.85 * max(0.0, math.sin((hour - 7) / 17 * math.pi))
            t += rnd.expovariate(weight * activity / 2600)
            if t >= now - 120:
                break
            received = int(rnd.lognormvariate(11.5, 1.3)) if kind != "ntp" else 76
            sent = int(received * rnd.uniform(0.03, 0.2)) if kind != "ntp" else 76
            pkts_in, pkts_out = max(1, received // 1200), max(1, sent // 300)
            duration = rnd.uniform(0.5, 90)
            calls.append((ip, t, t + duration, IFACE, transport, service,
                          rnd.randint(40000, 60000), rport, "out", program, host,
                          received, sent, pkts_in, pkts_out))
            key = (int(t) // 60 * 60, IFACE, transport, service,
                   where["country"] or "ZZ", program)
            bucket = buckets.setdefault(key, [0, 0, 0, 0])
            bucket[0] += received
            bucket[1] += sent
            bucket[2] += pkts_in
            bucket[3] += pkts_out
            total["calls"] += 1
            total["in"] += received
            total["out"] += sent
            total["pin"] += pkts_in
            total["pout"] += pkts_out
            total["last"] = t + duration
        addresses[ip] = {
            "ip": ip, "version": 6 if ":" in ip else 4, "scope": where["scope"],
            "country": where["country"], "asn": where["asn"], "org": where["org"],
            "hostnames": [host], "ports": [rport], "services": [service],
            "procs": [program], "ifaces": [IFACE], "first_seen": first,
            "last_seen": total["last"], "calls": total["calls"],
            "bytes_in": total["in"], "bytes_out": total["out"],
            "pkts_in": total["pin"], "pkts_out": total["pout"],
        }
    for ip, service, port in ((ROUTER_IP, "DNS", 53), (PRINTER_IP, "IPP", 631),
                              (MDNS_GROUP, "mDNS", 5353)):
        addresses[ip] = {
            "ip": ip, "version": 4, "scope": geo.lookup(ip)["scope"], "country": "",
            "asn": 0, "org": "", "hostnames": [], "ports": [port],
            "services": [service], "procs": [], "ifaces": [IFACE],
            "first_seen": start, "last_seen": now - 60, "calls": 40,
            "bytes_in": 52_000, "bytes_out": 31_000, "pkts_in": 400, "pkts_out": 380,
        }
    store.flush(list(addresses.values()), calls, [], buckets)
    seed_speeds(store, now, rnd)
    store.set_mark("194.0.1.1", "My mail provider", True)
    store.set_mark("192.36.148.17", "Music streaming", False)
