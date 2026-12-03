"""Take one packet apart, layer by layer, for the "Inside this packet" view.

``decode.py`` makes the one-line summary for every packet and has to be fast.
This module runs only when someone opens a packet, so it can afford to explain
every field.

The result is a list of layers, outermost first::

    [{"name": "IPv4", "title": "Internet Protocol version 4",
      "about": "Carries the packet from one computer to another.",
      "start": 0, "end": 20,
      "fields": [{"name": "Hop limit (TTL)", "value": "64",
                  "note": "Each router lowers this by one...",
                  "start": 8, "end": 9}, ...]}, ...]

``start`` and ``end`` are byte positions in the packet as the app keeps it
(from the network layer onward), so the page can light up a field's bytes in
the hex view. A field without bytes has ``start == end``.

Packets are cut short by the capture, and anything on a network may be
malformed, so a layer that cannot be read is simply left out. Nothing here
raises.
"""
from __future__ import annotations

import struct

from .decode import (DNS_PORTS, DNS_TYPES, ETH_ARP, ETH_IP4, ETH_IP6, ICMP6_TYPES,
                     ICMP_TYPES, IP_PROTOCOLS, TCP_SERVICES, UDP_SERVICES, _dns_name,
                     _ip4, _ip6, _sni)

PACKET_TYPES = {0: "sent to this computer", 1: "broadcast to everyone on the link",
                2: "sent to a group (multicast)", 3: "sent to another device",
                4: "sent by this computer"}
TCP_FLAG_NOTES = (
    (0x02, "SYN", "asks to open a connection"),
    (0x10, "ACK", "confirms data received so far"),
    (0x08, "PSH", "hand this data to the program now"),
    (0x01, "FIN", "this side has finished sending"),
    (0x04, "RST", "abort the connection immediately"),
    (0x20, "URG", "urgent data (rarely used)"),
    (0x40, "ECE", "congestion was signalled"),
    (0x80, "CWR", "sender slowed down after congestion"),
)
TCP_OPTIONS = {0: "End of options", 1: "Padding", 2: "Largest segment (MSS)",
               3: "Window scale", 4: "Selective ACK allowed", 5: "Selective ACK",
               8: "Timestamps"}
DNS_RCODES = {0: "No error", 1: "Format error", 2: "Server failure",
              3: "No such name (NXDOMAIN)", 4: "Not implemented", 5: "Refused"}
TLS_RECORDS = {20: "Change cipher spec", 21: "Alert", 22: "Handshake",
               23: "Application data (encrypted)"}
TLS_HANDSHAKES = {1: "Client Hello", 2: "Server Hello", 4: "New session ticket",
                  11: "Certificate", 12: "Server key exchange",
                  14: "Server Hello done", 16: "Client key exchange", 20: "Finished"}
TLS_VERSIONS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2",
                0x0304: "TLS 1.3"}


class _Layer:
    """Collects the fields of one layer. Positions are absolute packet offsets."""

    def __init__(self, name: str, title: str, about: str, start: int):
        self.name, self.title, self.about = name, title, about
        self.start = self.end = start
        self.fields: list[dict] = []

    def add(self, name, value, note="", start=None, length=0):
        start = self.start if start is None else self.start + start
        self.fields.append({"name": name, "value": str(value), "note": note,
                            "start": start, "end": start + length})
        self.end = max(self.end, start + length)

    def as_dict(self) -> dict:
        return {"name": self.name, "title": self.title, "about": self.about,
                "start": self.start, "end": self.end, "fields": self.fields}


def dissect(ethertype: int, data: bytes, link: bytes = b"", pkttype: int = -1,
            ifname: str = "") -> list[dict]:
    """Return the layers of one packet, outermost first. Never raises."""
    layers: list[_Layer] = []
    try:
        _link(layers, ethertype, link, pkttype, ifname)
        if ethertype == ETH_IP4:
            _ipv4(layers, data)
        elif ethertype == ETH_IP6:
            _ipv6(layers, data)
        elif ethertype == ETH_ARP:
            _arp(layers, data)
    except (IndexError, struct.error, ValueError, OSError):
        pass          # keep the layers that were read before the packet ran out
    return [layer.as_dict() for layer in layers if layer.fields]


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


# ---------------------------------------------------------------- link
def _link(layers, ethertype, link, pkttype, ifname):
    """What the capture tells us about the link layer.

    Linux hands the app a summary of the link header, not its raw bytes, so
    these fields have no position in the hex view.
    """
    layer = _Layer("Link", "Link layer (the local hop)",
                   "Moves the packet one step: between this computer and the next "
                   "device, such as your router.", 0)
    if ifname:
        layer.add("Interface", ifname, "The network connection the packet used.")
    if pkttype in PACKET_TYPES:
        layer.add("Delivery", PACKET_TYPES[pkttype])
    if link and any(link):
        layer.add("Sender hardware address", _mac(link),
                  "The MAC address of the device that put this packet on the "
                  "link. For packets from the internet this is your router, "
                  "not the far-away server.")
    names = {ETH_IP4: "IPv4", ETH_IP6: "IPv6", ETH_ARP: "ARP"}
    layer.add("Carries", f"{names.get(ethertype, 'unknown')} (0x{ethertype:04x})",
              "The type number that says which protocol is inside.")
    layers.append(layer)


def _arp(layers, d):
    layer = _Layer("ARP", "Address Resolution Protocol",
                   "Finds the hardware (MAC) address that belongs to an IP "
                   "address on the local network.", 0)
    op = (d[6] << 8) | d[7]
    layer.add("Operation", {1: "1 (request: who has this address?)",
                            2: "2 (reply: it is at this hardware address)"}
              .get(op, op), "", 6, 2)
    layer.add("Sender hardware address", _mac(d[8:14]), "", 8, 6)
    layer.add("Sender IP address", _ip4(d[14:18]), "", 14, 4)
    layer.add("Target hardware address", _mac(d[18:24]),
              "All zeros in a request: this is what is being asked for.", 18, 6)
    layer.add("Target IP address", _ip4(d[24:28]), "", 24, 4)
    layers.append(layer)


# ---------------------------------------------------------------- network
def _ipv4(layers, d):
    if len(d) < 20 or d[0] >> 4 != 4:
        return
    layer = _Layer("IPv4", "Internet Protocol version 4",
                   "Carries the packet from one computer to another, across as "
                   "many networks as it takes.", 0)
    ihl = (d[0] & 0x0F) * 4
    total, ident, frag = struct.unpack_from("!HHH", d, 2)
    proto = d[9]
    layer.add("Version", 4, "", 0, 1)
    layer.add("Header length", f"{ihl} bytes",
              "20 bytes unless options are present.", 0, 1)
    layer.add("Total length", f"{total} bytes", "Header plus everything inside.", 2, 2)
    layer.add("Identification", ident,
              "Lets the receiver put the pieces of a split packet back together.", 4, 2)
    flags = []
    if frag & 0x4000:
        flags.append("do not split (DF)")
    if frag & 0x2000:
        flags.append("more pieces follow (MF)")
    layer.add("Flags", ", ".join(flags) or "none", "", 6, 1)
    layer.add("Fragment offset", (frag & 0x1FFF) * 8,
              "Where this piece belongs in the original packet. 0 = the start.", 6, 2)
    layer.add("Hop limit (TTL)", d[8],
              "Every router lowers this by one. At zero the packet is thrown "
              "away, so a lost packet cannot circle forever.", 8, 1)
    layer.add("Protocol", f"{proto} ({IP_PROTOCOLS.get(proto, 'unknown')})",
              "Which protocol is inside this packet.", 9, 1)
    layer.add("Header checksum", f"0x{(d[10] << 8) | d[11]:04x}",
              "A sum routers use to detect a damaged header.", 10, 2)
    layer.add("Source address", _ip4(d[12:16]), "Who sent it.", 12, 4)
    layer.add("Destination address", _ip4(d[16:20]), "Who it is for.", 16, 4)
    if ihl > 20:
        layer.add("Options", f"{ihl - 20} bytes", "", 20, ihl - 20)
    layers.append(layer)
    if frag & 0x1FFF:
        return                       # a later piece: no transport header here
    _transport(layers, proto, d, ihl)


def _ipv6(layers, d):
    if len(d) < 40 or d[0] >> 4 != 6:
        return
    layer = _Layer("IPv6", "Internet Protocol version 6",
                   "The newer Internet Protocol, with much longer addresses.", 0)
    first, = struct.unpack_from("!I", d)
    layer.add("Version", 6, "", 0, 1)
    layer.add("Flow label", f"0x{first & 0xFFFFF:05x}",
              "Marks packets that belong together.", 1, 3)
    layer.add("Payload length", f"{(d[4] << 8) | d[5]} bytes", "", 4, 2)
    layer.add("Next header", f"{d[6]} ({IP_PROTOCOLS.get(d[6], 'extension')})",
              "Which protocol follows this header.", 6, 1)
    layer.add("Hop limit", d[7],
              "Every router lowers this by one. At zero the packet is thrown away.",
              7, 1)
    layer.add("Source address", _ip6(d[8:24]), "Who sent it.", 8, 16)
    layer.add("Destination address", _ip6(d[24:40]), "Who it is for.", 24, 16)
    nxt, off = d[6], 40
    for _ in range(6):
        if nxt in (0, 43, 60):
            size = (d[off + 1] + 1) * 8
            layer.add("Extension header", {0: "Hop-by-hop options", 43: "Routing",
                                           60: "Destination options"}[nxt],
                      "", off, size)
            nxt, off = d[off], off + size
        elif nxt == 44:
            frag_off = ((d[off + 2] << 8) | d[off + 3]) >> 3
            layer.add("Extension header", f"Fragment (offset {frag_off * 8})",
                      "", off, 8)
            nxt, off = d[off], off + 8
            if frag_off:
                layers.append(layer)
                return
        else:
            break
    layers.append(layer)
    _transport(layers, nxt, d, off)


# ---------------------------------------------------------------- transport
def _transport(layers, proto, d, off):
    if proto == 6:
        _tcp(layers, d, off)
    elif proto == 17:
        _udp(layers, d, off)
    elif proto in (1, 58):
        _icmp(layers, d, off, proto == 58)


def _port_note(port: int, table: dict) -> str:
    if port in table:
        return f"Port {port} is the usual port for {table[port]}."
    if port >= 32768:
        return "A temporary port, picked by the system for this one conversation."
    return ""


def _tcp(layers, d, off):
    if len(d) < off + 20:
        return
    layer = _Layer("TCP", "Transmission Control Protocol",
                   "Makes a reliable, ordered stream between two programs: lost "
                   "data is sent again.", off)
    sport, dport, seq, ack = struct.unpack_from("!HHII", d, off)
    hlen = (d[off + 12] >> 4) * 4
    flags = d[off + 13]
    layer.add("Source port", sport, _port_note(sport, TCP_SERVICES), 0, 2)
    layer.add("Destination port", dport, _port_note(dport, TCP_SERVICES), 2, 2)
    layer.add("Sequence number", seq,
              "The position of this packet's first data byte in the stream.", 4, 4)
    layer.add("Acknowledgement number", ack if flags & 0x10 else "not used",
              "The next byte this side expects: everything before it arrived.", 8, 4)
    layer.add("Header length", f"{hlen} bytes", "", 12, 1)
    names = [f"{name} ({note})" for bit, name, note in TCP_FLAG_NOTES if flags & bit]
    layer.add("Flags", "; ".join(names) or "none",
              "One-bit signals that steer the connection.", 13, 1)
    layer.add("Window", f"{(d[off + 14] << 8) | d[off + 15]} bytes",
              "How much more data this side can accept right now.", 14, 2)
    layer.add("Checksum", f"0x{(d[off + 16] << 8) | d[off + 17]:04x}",
              "Detects damage to the header or data.", 16, 2)
    _tcp_options(layer, d, off + 20, off + min(hlen, len(d) - off))
    layers.append(layer)
    payload_at = off + hlen
    if hlen >= 20 and len(d) > payload_at:
        _tcp_payload(layers, d, payload_at, sport, dport)


def _tcp_options(layer, d, pos, end):
    count = 0
    while pos < end and count < 12:
        kind = d[pos]
        if kind == 0:
            break
        if kind == 1:
            pos += 1
            continue
        size = d[pos + 1]
        if size < 2 or pos + size > end:
            break
        body = d[pos + 2:pos + size]
        name = TCP_OPTIONS.get(kind, f"Option {kind}")
        value = body.hex() or "yes"
        if kind == 2 and len(body) == 2:
            value = f"{(body[0] << 8) | body[1]} bytes"
        elif kind == 3 and len(body) == 1:
            value = f"multiply the window by {1 << min(body[0], 14)}"
        elif kind == 8 and len(body) == 8:
            value = "sent %d, echo %d" % struct.unpack("!II", body)
        layer.add(f"Option: {name}", value, "", pos - layer.start, size)
        pos += size
        count += 1


def _udp(layers, d, off):
    if len(d) < off + 8:
        return
    layer = _Layer("UDP", "User Datagram Protocol",
                   "Sends single messages between two programs, with no "
                   "connection and no resending.", off)
    sport, dport, length, checksum = struct.unpack_from("!HHHH", d, off)
    layer.add("Source port", sport, _port_note(sport, UDP_SERVICES), 0, 2)
    layer.add("Destination port", dport, _port_note(dport, UDP_SERVICES), 2, 2)
    layer.add("Length", f"{length} bytes", "This header plus the data.", 4, 2)
    layer.add("Checksum", f"0x{checksum:04x}" if checksum else "0 (not used)",
              "Detects damage. Optional over IPv4.", 6, 2)
    layers.append(layer)
    if len(d) <= off + 8:
        return
    if sport in DNS_PORTS or dport in DNS_PORTS:
        _dns(layers, d, off + 8)
    else:
        _data(layers, d, off + 8, UDP_SERVICES.get(dport) or UDP_SERVICES.get(sport))


def _icmp(layers, d, off, v6):
    if len(d) < off + 4:
        return
    name = "ICMPv6" if v6 else "ICMP"
    layer = _Layer(name, "Internet Control Message Protocol",
                   "The network's own messages: tests such as ping, and error "
                   "reports.", off)
    kind = d[off]
    table = ICMP6_TYPES if v6 else ICMP_TYPES
    layer.add("Type", f"{kind} ({table.get(kind, 'other')})", "", 0, 1)
    layer.add("Code", d[off + 1], "A more exact reason, within the type.", 1, 1)
    layer.add("Checksum", f"0x{(d[off + 2] << 8) | d[off + 3]:04x}", "", 2, 2)
    if kind in ((128, 129) if v6 else (0, 8)) and len(d) >= off + 8:
        ident, seq = struct.unpack_from("!HH", d, off + 4)
        layer.add("Identifier", ident, "Matches replies to the program that asked.",
                  4, 2)
        layer.add("Sequence number", seq, "Counts the pings: 1, 2, 3...", 6, 2)
        if len(d) > off + 8:
            layer.add("Data", f"{len(d) - off - 8} bytes",
                      "Filler that the other side copies back.", 8, len(d) - off - 8)
    layers.append(layer)


# ---------------------------------------------------------------- application
def _data(layers, d, off, label=None):
    layer = _Layer("Data", f"{label} data" if label else "Data",
                   "What the program is actually sending.", off)
    layer.add("Bytes", len(d) - off,
              "Shown in the hex view below. The capture keeps only the start "
              "of large packets.", 0, len(d) - off)
    layers.append(layer)


def _dns(layers, d, off):
    msg = d[off:]
    if len(msg) < 12:
        return _data(layers, d, off, "DNS")
    layer = _Layer("DNS", "Domain Name System",
                   "Turns a name such as example.org into an address.", off)
    ident, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", msg)
    response = bool(flags & 0x8000)
    layer.add("Transaction ID", f"0x{ident:04x}",
              "The answer repeats this number, so it can be matched to its "
              "question.", 0, 2)
    layer.add("Message", "answer" if response else "question", "", 2, 1)
    if response:
        layer.add("Result", DNS_RCODES.get(flags & 0x0F, flags & 0x0F), "", 3, 1)
    layer.add("Questions", qd, "", 4, 2)
    layer.add("Answers", an, "", 6, 2)
    pos = 12
    try:
        for _ in range(min(qd, 4)):
            start = pos
            name, pos = _dns_name(msg, pos)
            qtype, = struct.unpack_from("!H", msg, pos)
            pos += 4
            layer.add("Question", f"{name}  type {DNS_TYPES.get(qtype, qtype)}",
                      "Type A asks for an IPv4 address, AAAA for an IPv6 address.",
                      start, pos - start)
        for _ in range(min(an, 16)):
            start = pos
            owner, pos = _dns_name(msg, pos)
            rtype, _cls, ttl, rdlen = struct.unpack_from("!HHIH", msg, pos)
            pos += 10
            rdata = msg[pos:pos + rdlen]
            if len(rdata) < rdlen:
                break
            pos += rdlen
            layer.add("Answer", f"{owner} = {_dns_rdata(msg, rtype, rdata, pos - rdlen)}",
                      f"Type {DNS_TYPES.get(rtype, rtype)}. May be reused for "
                      f"{ttl} seconds before asking again.", start, pos - start)
    except (IndexError, struct.error, ValueError):
        pass
    layers.append(layer)
    return None


def _dns_rdata(msg, rtype, rdata, at) -> str:
    if rtype == 1 and len(rdata) == 4:
        return _ip4(bytes(rdata))
    if rtype == 28 and len(rdata) == 16:
        return _ip6(bytes(rdata))
    if rtype in (2, 5, 12):                      # NS, CNAME, PTR: another name
        return _dns_name(msg, at)[0]
    if rtype == 16 and rdata:                    # TXT
        return rdata[1:1 + rdata[0]].decode("ascii", "replace")
    return f"{len(rdata)} bytes"


def _tcp_payload(layers, d, off, sport, dport):
    body = d[off:]
    first = body[0]
    if first in TLS_RECORDS and len(body) >= 5 and body[1] == 3:
        return _tls(layers, d, off)
    if body[:5] in (b"HTTP/", b"GET /", b"POST ", b"PUT /", b"HEAD ") or \
            body[:7] in (b"DELETE ", b"OPTIONS", b"PATCH /", b"CONNECT"):
        return _http(layers, d, off)
    return _data(layers, d, off, TCP_SERVICES.get(dport) or TCP_SERVICES.get(sport))


def _http(layers, d, off):
    layer = _Layer("HTTP", "Hypertext Transfer Protocol",
                   "The language of the web, sent here as readable text.", off)
    head = d[off:].split(b"\r\n\r\n", 1)[0]
    pos = 0
    for index, line in enumerate(head.split(b"\r\n")[:24]):
        text = line.decode("ascii", "replace")
        if index == 0:
            request = not text.startswith("HTTP/")
            layer.add("Request line" if request else "Status line", text,
                      "Method, path and version." if request
                      else "Version, status code and its meaning.", pos, len(line))
        elif ":" in text:
            key, value = text.split(":", 1)
            layer.add(key.strip(), value.strip(), "", pos, len(line))
        pos += len(line) + 2
    layers.append(layer)


def _tls(layers, d, off):
    body = d[off:]
    layer = _Layer("TLS", "Transport Layer Security",
                   "Encrypts the conversation. Only the first greetings are "
                   "readable.", off)
    layer.add("Record type", f"{body[0]} ({TLS_RECORDS[body[0]]})", "", 0, 1)
    version = (body[1] << 8) | body[2]
    layer.add("Record version", TLS_VERSIONS.get(version, f"0x{version:04x}"),
              "Kept old on purpose for compatibility. The real version is "
              "agreed inside the greeting.", 1, 2)
    layer.add("Length", f"{(body[3] << 8) | body[4]} bytes", "", 3, 2)
    if body[0] == 22 and len(body) > 5:
        layer.add("Handshake message", TLS_HANDSHAKES.get(body[5], body[5]), "", 5, 1)
        if body[5] == 1:
            name = _sni(body)
            if name:
                where = bytes(body).find(name.encode())
                layer.add("Server name (SNI)", name,
                          "Sent unencrypted, so the network can see which site "
                          "you are opening.", max(where, 0),
                          len(name) if where >= 0 else 0)
    layers.append(layer)
