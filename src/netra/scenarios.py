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
PRINTER = "192.168.50.20"        # another device on the home network
SERVER = "203.0.113.10"          # lab.example (a documentation address)
SERVER6 = "2001:db8::10"
OTHER = "203.0.113.20"
MAIL = "203.0.113.25"            # mail.lab.example
TIME = "203.0.113.123"           # time.lab.example
ROOT_NS = "198.51.100.1"         # stands in for a root name server
TLD_NS = "198.51.100.2"          # stands in for the name server of "example"
ZONE_NS = "203.0.113.53"         # ns1.lab.example, the source for lab.example
MDNS_GROUP = "224.0.0.251"       # the real multicast address of mDNS
SSDP_GROUP = "239.255.255.250"   # the real multicast address of SSDP
HOST = "lab.example"
MAC = {LAPTOP: "02:00:00:00:50:10", ROUTER: "02:00:00:00:50:01",
       PRINTER: "02:00:00:00:50:20"}
STEP_SECONDS = 0.3               # pause between packets, so you can watch them

SYN, ACK, PSH, FIN, RST = 0x02, 0x10, 0x08, 0x01, 0x04
A, NS, CNAME, SOA, PTR, MX, TXT, AAAA = 1, 2, 5, 6, 12, 15, 16, 28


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


def icmp_unreachable(code: int, original: bytes) -> bytes:
    """An ICMP "destination unreachable" error about ``original`` (an IPv4
    packet). It quotes that packet's header and first 8 bytes, as real ones do."""
    body = struct.pack("!BBHI", 3, code, 0, 0) + original[:28]
    return body[:2] + struct.pack("!H", checksum(body)) + body[4:]


# ---------------------------------------------------------------- DNS messages
def _labels(name: str) -> bytes:
    out = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".") if part)
    return out + b"\0"


def _record_data(rtype: int, value) -> bytes:
    if rtype == A:
        return socket.inet_aton(value)
    if rtype == AAAA:
        return socket.inet_pton(socket.AF_INET6, value)
    if rtype in (NS, CNAME, PTR):
        return _labels(value)
    if rtype == MX:
        return struct.pack("!H", value[0]) + _labels(value[1])
    if rtype == TXT:
        return bytes([len(value)]) + value.encode()
    if rtype == SOA:                    # (primary server, contact, seconds to keep a "no")
        return (_labels(value[0]) + _labels(value[1])
                + struct.pack("!IIIII", 2026120601, 7200, 900, 1209600, value[2]))
    raise ValueError(rtype)


def dns_message(ident: int, flags: int, name: str, qtype: int, answers=(),
                authority=(), additional=()) -> bytes:
    """A DNS message. Each record is (owner name, type, seconds to live, value).

    A record about the name that was asked points back at the question
    (the two bytes ``c0 0c``), as real servers do to save space.
    """
    def record(owner, rtype, ttl, value):
        data = _record_data(rtype, value)
        start = b"\xc0\x0c" if owner == name else _labels(owner)
        return start + struct.pack("!HHIH", rtype, 1, ttl, len(data)) + data

    sections = [b"".join(record(*r) for r in part)
                for part in (answers, authority, additional)]
    head = struct.pack("!HHHHHH", ident, flags, 1, len(answers), len(authority),
                       len(additional))
    return head + _labels(name) + struct.pack("!HH", qtype, 1) + b"".join(sections)


Q_RECURSE, Q_ITERATE = 0x0100, 0x0000          # "do the work for me" / "only what you know"
R_OK, R_NO_NAME = 0x8180, 0x8183               # answers from a resolver
R_REFERRAL, R_SOURCE = 0x8000, 0x8400          # answers from the servers a resolver asks


# ---------------------------------------------------------------- scripts
class _Script:
    """Builds the packet list of one scenario."""

    def __init__(self):
        self.packets: list[tuple[str, bytes]] = []      # (sender, IPv4 packet)
        self._ident = 0x1c40

    def send(self, src, dst, proto, segment, ttl=0):
        self._ident += 1
        # Packets from far away have crossed routers, so their hop limit is lower.
        ttl = ttl or (64 if src.startswith("192.168.") else 52)
        packet = ipv4(src, dst, proto, segment, ttl, self._ident)
        self.packets.append((src, packet))
        return packet

    def ask_dns(self, port, ident, name, qtype, server=ROUTER, flags=Q_RECURSE):
        """Send one DNS question (the answer is sent with ``answer_dns``)."""
        query = dns_message(ident, flags, name, qtype)
        self.send(LAPTOP, server, 17, udp(LAPTOP, server, port, 53, query))

    def answer_dns(self, port, ident, name, qtype, flags=R_OK, server=ROUTER, **records):
        answer = dns_message(ident, flags, name, qtype, **records)
        self.send(server, LAPTOP, 17, udp(server, LAPTOP, 53, port, answer))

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

    def exchange(self, request: bytes, response: bytes):
        """A request and its response with no separate confirmations: each
        side confirms what it received on its next data packet, as busy
        connections do."""
        self._out(PSH | ACK, request)
        self._back(PSH | ACK, response)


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


def dns_basics() -> _Script:
    """Three lookups: two that overlap and are told apart by their ID, and one
    for a name that does not exist."""
    script = _Script()
    address = [(HOST, A, 300, SERVER)]
    address6 = [(HOST, AAAA, 300, SERVER6)]
    # A program asks for both kinds of address at once. The answers come back
    # in the other order, so only the transaction ID says which is which.
    script.ask_dns(53101, 0x1a01, HOST, A)
    script.ask_dns(53102, 0x1a02, HOST, AAAA)
    script.answer_dns(53102, 0x1a02, HOST, AAAA, answers=address6)
    script.answer_dns(53101, 0x1a01, HOST, A, answers=address)
    script.ask_dns(53103, 0x1a03, "nosuch.example", A)
    script.answer_dns(53103, 0x1a03, "nosuch.example", A, R_NO_NAME, authority=[
        ("example", SOA, 900, ("a.nic.example", "hostmaster.nic.example", 900))])
    return script


def dns_records() -> _Script:
    """One question for each common record type."""
    script = _Script()
    www, reverse, cdn = "www." + HOST, "10.113.0.203.in-addr.arpa", "cdn." + HOST
    lookups = (
        (www, A, {"answers": [(www, CNAME, 3600, HOST), (HOST, A, 300, SERVER)]}),
        (HOST, MX, {"answers": [(HOST, MX, 3600, (10, "mail." + HOST)),
                                (HOST, MX, 3600, (20, "backup." + HOST))],
                    "additional": [("mail." + HOST, A, 3600, MAIL)]}),
        (HOST, TXT, {"answers": [(HOST, TXT, 3600, "v=spf1 mx -all")]}),
        (reverse, PTR, {"answers": [(reverse, PTR, 86400, HOST)]}),
        (cdn, A, {"answers": [(cdn, A, 30, "203.0.113.31"), (cdn, A, 30, "203.0.113.32"),
                              (cdn, A, 30, "203.0.113.33")]}),
    )
    for index, (name, qtype, records) in enumerate(lookups):
        script.ask_dns(53201 + index, 0x2b01 + index, name, qtype)
        script.answer_dns(53201 + index, 0x2b01 + index, name, qtype, **records)
    return script


def dns_walk() -> _Script:
    """What a resolver does for you: ask the root, then the server for
    "example", then the server that holds lab.example itself."""
    script = _Script()
    name, port = "www." + HOST, 53301
    steps = (
        (ROOT_NS, R_REFERRAL, {
            "authority": [("example", NS, 172800, "a.nic.example")],
            "additional": [("a.nic.example", A, 172800, TLD_NS)]}),
        (TLD_NS, R_REFERRAL, {
            "authority": [(HOST, NS, 86400, "ns1." + HOST)],
            "additional": [("ns1." + HOST, A, 86400, ZONE_NS)]}),
        (ZONE_NS, R_SOURCE, {
            "answers": [(name, CNAME, 3600, HOST), (HOST, A, 300, SERVER)]}),
    )
    for index, (server, flags, records) in enumerate(steps):
        script.ask_dns(port + index, 0x3c01 + index, name, A, server, Q_ITERATE)
        script.answer_dns(port + index, 0x3c01 + index, name, A, flags, server, **records)
    return script


def _request(method: str, path: str, headers=(), body: str = "") -> bytes:
    lines = [f"{method} {path} HTTP/1.1", f"Host: {HOST}", "User-Agent: lesson-browser"]
    lines += list(headers)
    if body:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n" + body).encode()


def _response(status: str, headers=(), body: str = "") -> bytes:
    lines = [f"HTTP/1.1 {status}", *headers, f"Content-Length: {len(body)}"]
    return ("\r\n".join(lines) + "\r\n\r\n" + body).encode()


def http_session() -> _Script:
    """Six requests on one connection: a page, a redirect, a form, a missing
    page, and a page the browser already has."""
    script = _Script()
    script.dns(HOST, SERVER, 53401, 0x4d01)
    cookie = "Cookie: session=abc123"
    page = _Conversation(script, 51400, 80)
    page.open()
    page.exchange(_request("GET", "/", ["Accept: text/html"]),
                  _response("200 OK", ["Content-Type: text/html",
                                       "Cache-Control: max-age=60", 'ETag: "v1"',
                                       "Set-Cookie: session=abc123"],
                            "<h1>Lab</h1>\n"))
    page.exchange(_request("GET", "/old", [cookie]),
                  _response("301 Moved Permanently", ["Location: /new"]))
    page.exchange(_request("GET", "/new", [cookie]),
                  _response("200 OK", ["Content-Type: text/plain"],
                            "This page moved here.\n"))
    page.exchange(_request("POST", "/notes", [cookie,
                           "Content-Type: application/x-www-form-urlencoded"],
                           "title=Hello&text=First+note"),
                  _response("201 Created", ["Location: /notes/1"]))
    page.exchange(_request("GET", "/missing", [cookie]),
                  _response("404 Not Found", ["Content-Type: text/plain"],
                            "No such page.\n"))
    page.exchange(_request("GET", "/", [cookie, 'If-None-Match: "v1"']),
                  _response("304 Not Modified", ['ETag: "v1"']))
    page.close()
    return script


def open_and_closed() -> _Script:
    """Knocking on four ports: one open, one closed (TCP), one closed (UDP),
    and one that never answers."""
    script = _Script()
    # 1. open: a program is listening on port 22, so the connection opens
    shell = _Conversation(script, 51500, 22)
    shell.open()
    shell.reply(b"SSH-2.0-OpenSSH_9.6\r\n")
    shell.close()
    # 2. closed: no program on port 8081, so the system itself refuses
    script.send(LAPTOP, SERVER, 6, tcp(LAPTOP, SERVER, 51501, 8081, 3000, 0, SYN, mss=1460))
    script.send(SERVER, LAPTOP, 6, tcp(SERVER, LAPTOP, 8081, 51501, 0, 3001, RST | ACK,
                                       window=0))
    # 3. closed, UDP: there is no "refuse" in UDP, so the answer is an ICMP error
    knock = script.send(LAPTOP, SERVER, 17, udp(LAPTOP, SERVER, 51502, 33434, b"knock"))
    script.send(SERVER, LAPTOP, 1, icmp_unreachable(3, knock))
    # 4. filtered: a firewall throws the packet away. The sender waits, then retries.
    for _ in range(3):
        script.send(LAPTOP, SERVER, 6, tcp(LAPTOP, SERVER, 51503, 23, 4000, 0, SYN,
                                           mss=1460))
    return script


def _ntp(mode: int, stratum: int, stamps: tuple) -> bytes:
    """A 48-byte NTP message. ``stamps`` are (reference, origin, receive,
    transmit), each in milliseconds since 1900; 0 leaves one unset."""
    head = struct.pack("!BBbb", (4 << 3) | mode, stratum, 6, -20) + bytes(8)
    head += b"\0\0\0\0" if stratum < 2 else socket.inet_aton("198.51.100.123")
    # a timestamp is 4 bytes of seconds, then 4 bytes of fractions of a second
    return head + b"".join(
        struct.pack("!II", ms // 1000, -(-(ms % 1000) * 2 ** 32 // 1000))
        for ms in stamps)


def everyday() -> _Script:
    """Four protocols a computer uses without being asked: setting the clock
    (NTP), finding a printer (mDNS), finding the router (SSDP), and a remote
    login (SSH)."""
    script = _Script()
    # NTP. The laptop's clock is 0.25 s slow; the trip takes 0.02 s each way.
    # The reply arrives when the laptop's clock says :20.041 (lesson 11 uses that).
    t1 = 3_974_000_000_000                   # 2025-12-06 08:53:20 UTC, in ms since 1900
    script.send(LAPTOP, TIME, 17, udp(LAPTOP, TIME, 41123, 123, _ntp(3, 0, (0, 0, 0, t1))))
    script.send(TIME, LAPTOP, 17, udp(TIME, LAPTOP, 123, 41123, _ntp(
        4, 2, (t1 - 40_000, t1, t1 + 270, t1 + 271))))
    # mDNS: a DNS question sent to everyone nearby; the printer answers for itself.
    service, printer = "_ipp._tcp.local", "Lab-Printer._ipp._tcp.local"
    script.send(LAPTOP, MDNS_GROUP, 17, udp(LAPTOP, MDNS_GROUP, 5353, 5353, dns_message(
        0, 0x0000, service, PTR)), ttl=255)
    script.send(PRINTER, MDNS_GROUP, 17, udp(PRINTER, MDNS_GROUP, 5353, 5353, dns_message(
        0, 0x8400, service, PTR, answers=[(service, PTR, 4500, printer)],
        additional=[("lab-printer.local", A, 120, PRINTER)])), ttl=255)
    # SSDP: the same idea, written as HTTP text.
    search = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
              "MAN: \"ssdp:discover\"\r\nMX: 2\r\nST: upnp:rootdevice\r\n\r\n").encode()
    found = ("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nST: upnp:rootdevice\r\n"
             "SERVER: lab-router UPnP/1.1\r\n"
             "LOCATION: http://192.168.50.1:5000/desc.xml\r\n\r\n").encode()
    script.send(LAPTOP, SSDP_GROUP, 17, udp(LAPTOP, SSDP_GROUP, 50600, 1900, search), ttl=2)
    script.send(ROUTER, LAPTOP, 17, udp(ROUTER, LAPTOP, 1900, 50600, found))
    # SSH: two readable greetings, then nothing readable ever again.
    shell = _Conversation(script, 51600, 22)
    shell.open()
    shell.reply(b"SSH-2.0-OpenSSH_9.6\r\n")
    shell.ask(b"SSH-2.0-lesson-client\r\n")
    shell.ask(bytes((i * 37 + 11) % 256 for i in range(96)))
    shell.reply(bytes((i * 91 + 5) % 256 for i in range(128)))
    shell.close()
    return script


SCENARIOS = {
    "web-visit": web_visit,
    "two-programs": two_programs,
    "hello-bytes": hello_bytes,
    "dns-basics": dns_basics,
    "dns-records": dns_records,
    "dns-walk": dns_walk,
    "http-session": http_session,
    "open-and-closed": open_and_closed,
    "everyday": everyday,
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
