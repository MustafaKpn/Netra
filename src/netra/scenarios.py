"""Lesson scenarios: short, scripted pieces of practice traffic.

Real traffic is unpredictable, which makes it a poor teacher: the packet a
lesson talks about may never show up. A scenario plays the same few packets
every time, so every practical in the Learn tab works, even offline.

Nothing here touches the network. Packets are built in memory, with correct
lengths, checksums and sequence numbers, and handed to the engine marked as
``lab`` traffic: they appear in the live list (on a made-up interface called
"lab") but are never counted in statistics or saved to the database.

Every address is reserved for documentation or private use, and every name
ends in the reserved ``.example``.
"""
from __future__ import annotations

import socket
import struct
import threading
import time

from .demo import dns_answer, dns_query, tls_client_hello

IFACE = "lab"
LAPTOP = "192.168.50.10"         # "this computer" in every scenario
ROUTER = "192.168.50.1"          # also the DNS server, as in most homes
SERVER = "203.0.113.10"          # lab.example (a documentation address)
OTHER = "203.0.113.20"
HOST = "lab.example"
MAC = {LAPTOP: "02:00:00:00:50:10", ROUTER: "02:00:00:00:50:01"}
STEP_SECONDS = 0.3               # pause between packets, so you can watch them

SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01


# ---------------------------------------------------------------- packet builders
def checksum(data: bytes) -> int:
    """The Internet checksum (RFC 1071): one's-complement sum of 16-bit words."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4(src: str, dst: str, proto: int, payload: bytes, ttl: int = 64,
         ident: int = 0) -> bytes:
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0x4000,
                       ttl, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + payload


def _pseudo_header(src: str, dst: str, proto: int, length: int) -> bytes:
    return socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, proto,
                                                                       length)


def tcp(src, dst, sport, dport, seq, ack, flags, payload=b"", window=64240,
        mss=0) -> bytes:
    """A TCP segment with a real checksum. ``mss`` adds the option used in SYNs."""
    options = struct.pack("!BBH", 2, 4, mss) if mss else b""
    offset = (20 + len(options)) // 4
    head = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, offset << 4, flags,
                       window, 0, 0) + options
    total = checksum(_pseudo_header(src, dst, 6, len(head) + len(payload))
                     + head + payload)
    return head[:16] + struct.pack("!H", total) + head[18:] + payload


def udp(src, dst, sport, dport, payload=b"") -> bytes:
    head = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    total = checksum(_pseudo_header(src, dst, 17, len(head) + len(payload))
                     + head + payload) or 0xFFFF
    return head[:6] + struct.pack("!H", total) + payload


# ---------------------------------------------------------------- scripts
class _Script:
    """Builds the packet list of one scenario."""

    def __init__(self):
        self.packets: list[tuple[str, bytes]] = []      # (sender, IPv4 packet)
        self._ident = 0x1c40

    def send(self, src, dst, proto, segment):
        self._ident += 1
        # Packets from far away have crossed routers, so their hop limit is lower.
        ttl = 64 if src.startswith("192.168.") else 52
        self.packets.append((src, ipv4(src, dst, proto, segment, ttl, self._ident)))

    def dns(self, name, ip, port, ident=0x1234):
        query = struct.pack("!H", ident) + dns_query(name)[2:]
        answer = struct.pack("!H", ident) + dns_answer(name, ip)[2:]
        self.send(LAPTOP, ROUTER, 17, udp(LAPTOP, ROUTER, port, 53, query))
        self.send(ROUTER, LAPTOP, 17, udp(ROUTER, LAPTOP, 53, port, answer))


class _Conversation:
    """One TCP connection inside a script. Keeps the sequence numbers right."""

    def __init__(self, script: _Script, port: int, rport: int, server: str = SERVER,
                 seq: int = 1000, rseq: int = 5000):
        self.script, self.port, self.rport, self.server = script, port, rport, server
        self.seq, self.rseq = seq, rseq

    def _out(self, flags, payload=b"", mss=0):
        ack = self.rseq if flags & ACK else 0
        self.script.send(LAPTOP, self.server, 6, tcp(
            LAPTOP, self.server, self.port, self.rport, self.seq, ack, flags,
            payload, mss=mss))
        self.seq += len(payload) + (1 if flags & (SYN | FIN) else 0)

    def _back(self, flags, payload=b"", mss=0):
        self.script.send(self.server, LAPTOP, 6, tcp(
            self.server, LAPTOP, self.rport, self.port, self.rseq, self.seq, flags,
            payload, window=65160, mss=mss))
        self.rseq += len(payload) + (1 if flags & (SYN | FIN) else 0)

    def open(self):
        self._out(SYN, mss=1460)
        self._back(SYN | ACK, mss=1460)
        self._out(ACK)

    def ask(self, payload: bytes):
        self._out(PSH | ACK, payload)
        self._back(ACK)

    def reply(self, payload: bytes):
        self._back(PSH | ACK, payload)
        self._out(ACK)

    def close(self):
        self._out(FIN | ACK)
        self._back(FIN | ACK)
        self._out(ACK)


def _http_request(path="/") -> bytes:
    return (f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: lesson-browser\r\n"
            f"Accept: text/html\r\n\r\n").encode()


def _http_response(body: str) -> bytes:
    return (f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            f"Content-Length: {len(body)}\r\n\r\n{body}").encode()


def web_visit() -> _Script:
    """Opening one plain web page: look up the name, connect, ask, answer, close."""
    script = _Script()
    script.dns(HOST, SERVER, 53001)
    page = _Conversation(script, 51000, 80)
    page.open()
    page.ask(_http_request("/"))
    page.reply(_http_response("Hello from the lab!\n"))
    page.close()
    return script


def two_programs() -> _Script:
    """Two programs talking to the same server at once, told apart by ports."""
    script = _Script()
    script.dns(HOST, SERVER, 53002, 0x2b01)
    web = _Conversation(script, 51000, 80, seq=1000, rseq=5000)
    secure = _Conversation(script, 51001, 443, seq=7000, rseq=9000)
    web.open()
    secure.open()
    web.ask(_http_request("/news"))
    secure.ask(tls_client_hello(HOST))
    web.reply(_http_response("Today: nothing happened.\n"))
    secure.reply(b"\x16\x03\x03\x00\x30\x02" + b"\0" * 47)
    web.close()
    secure.close()
    return script


def hello_bytes() -> _Script:
    """The smallest useful packet: five letters, and a two-letter reply."""
    script = _Script()
    script.send(LAPTOP, OTHER, 17, udp(LAPTOP, OTHER, 40000, 9999, b"HELLO"))
    script.send(OTHER, LAPTOP, 17, udp(OTHER, LAPTOP, 9999, 40000, b"HI"))
    return script


SCENARIOS = {
    "web-visit": web_visit,
    "two-programs": two_programs,
    "hello-bytes": hello_bytes,
}


# ---------------------------------------------------------------- playing
def build(name: str) -> list[tuple[bool, bytes, bytes]]:
    """The packets of a scenario as (outgoing, sender MAC, IPv4 packet)."""
    packets = []
    for sender, data in SCENARIOS[name]().packets:
        # On the local link a packet from the internet arrives from the router.
        mac = MAC.get(sender, MAC[ROUTER])
        packets.append((sender == LAPTOP, bytes.fromhex(mac.replace(":", "")), data))
    return packets


_runs = iter(range(1, 1 << 30))


def play(engine, name: str, step: float = STEP_SECONDS) -> tuple[int, int]:
    """Feed a scenario to the engine, one packet at a time.

    Returns (run number, packet count). Each play gets its own run number,
    so the page can show just this run with the filter ``lab:<number>``.
    """
    packets = build(name)
    run_id = next(_runs)

    def run():
        for outgoing, mac, data in packets:
            engine.on_packet(time.time(), IFACE, 4 if outgoing else 0, 0x0800, data,
                             len(data), link=mac, lab=run_id)
            if step:
                time.sleep(step)

    if step:
        threading.Thread(target=run, daemon=True, name=f"scenario-{name}").start()
    else:
        run()
    return run_id, len(packets)
