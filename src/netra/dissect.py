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

import time

from . import dnsmsg
from .decode import (DNS_PORTS, ETH_ARP, ETH_IP4, ETH_IP6, ICMP6_TYPES, ICMP_TYPES,
                     ICMP_UNREACHABLE, IP_PROTOCOLS, NTP_MODES, TCP_SERVICES,
                     UDP_SERVICES, _ip4, _ip6, _sni)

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
DNS_RCODES = dnsmsg.RCODES
DNS_TYPE_NOTES = {
    "A": "An IPv4 address.", "AAAA": "An IPv6 address.",
    "CNAME": "An alias: this name is really another name. Look that one up instead.",
    "NS": "A name server that holds the records for this part of the tree.",
    "MX": "A mail server for this name. The lowest number is tried first.",
    "TXT": "Free text. Used for proving ownership and for mail rules.",
    "PTR": "A pointer to another name. Used to find the name that belongs to "
           "an address, and to list the devices that offer a service.",
    "SOA": "Start of authority: who runs this part of the tree, and how long a "
           "\"no\" may be remembered.",
    "SRV": "The server and port of a service.",
    "HTTPS": "Hints for opening an encrypted web connection faster.",
    "CAA": "Which certificate authorities may issue certificates for this name.",
    "OPT": "Not a real record. It carries extension settings (EDNS).",
}
HTTP_HEADER_NOTES = {
    "host": "Which site is wanted. One server can hold many sites on one address.",
    "user-agent": "The program that is asking.",
    "accept": "The kinds of content the program can use.",
    "content-type": "What kind of data the body is.",
    "content-length": "The size of the body in bytes, so the reader knows where "
                      "it ends.",
    "location": "Where to go instead. Sent with a redirect (3xx).",
    "set-cookie": "The server asks the program to remember this value and send "
                  "it back.",
    "cookie": "A value the server handed out earlier, sent back to it.",
    "etag": "A fingerprint of this version of the content.",
    "if-none-match": "\"Send it only if its fingerprint is no longer this one.\"",
    "cache-control": "How long a saved copy may be reused, in seconds.",
    "connection": "Whether to keep the connection open for the next request.",
    "server": "The program that is answering.",
}
NTP_EPOCH = 2208988800            # seconds from 1900 (NTP) to 1970 (Unix)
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
    service = UDP_SERVICES.get(dport) or UDP_SERVICES.get(sport)
    if sport in DNS_PORTS or dport in DNS_PORTS:
        _dns(layers, d, off + 8, local=5353 in (sport, dport))
    elif service == "NTP" and len(d) >= off + 8 + 48:
        _ntp(layers, d, off + 8)
    elif service == "SSDP" and d[off + 8:off + 9].isalpha():
        _http(layers, d, off + 8, "SSDP")
    else:
        _data(layers, d, off + 8, service)


def _icmp(layers, d, off, v6):
    if len(d) < off + 4:
        return
    name = "ICMPv6" if v6 else "ICMP"
    layer = _Layer(name, "Internet Control Message Protocol",
                   "The network's own messages: tests such as ping, and error "
                   "reports.", off)
    kind = d[off]
    table = ICMP6_TYPES if v6 else ICMP_TYPES
    code = d[off + 1]
    layer.add("Type", f"{kind} ({table.get(kind, 'other')})", "", 0, 1)
    reason = ICMP_UNREACHABLE.get(code) if kind == 3 and not v6 else None
    layer.add("Code", f"{code} ({reason})" if reason else code,
              "A more exact reason, within the type.", 1, 1)
    layer.add("Checksum", f"0x{(d[off + 2] << 8) | d[off + 3]:04x}", "", 2, 2)
    if not v6 and kind in (3, 11) and len(d) >= off + 8 + 20:
        _icmp_quote(layer, d, off + 8)
    if kind in ((128, 129) if v6 else (0, 8)) and len(d) >= off + 8:
        ident, seq = struct.unpack_from("!HH", d, off + 4)
        layer.add("Identifier", ident, "Matches replies to the program that asked.",
                  4, 2)
        layer.add("Sequence number", seq, "Counts the pings: 1, 2, 3...", 6, 2)
        if len(d) > off + 8:
            layer.add("Data", f"{len(d) - off - 8} bytes",
                      "Filler that the other side copies back.", 8, len(d) - off - 8)
    layers.append(layer)


def _icmp_quote(layer, d, at):
    """An ICMP error carries the start of the packet that caused it."""
    ihl = (d[at] & 0x0F) * 4
    proto = d[at + 9]
    what = IP_PROTOCOLS.get(proto, f"protocol {proto}")
    text = f"{what} from {_ip4(d[at + 12:at + 16])} to {_ip4(d[at + 16:at + 20])}"
    if proto in (6, 17) and len(d) >= at + ihl + 4:
        sport, dport = struct.unpack_from("!HH", d, at + ihl)
        text += f", port {sport} to port {dport}"
    layer.add("Packet that caused this", text,
              "The error quotes the header of the packet it is about, so the "
              "sender can tell which program to inform.",
              at - layer.start, len(d) - at)


# ---------------------------------------------------------------- application
def _data(layers, d, off, label=None):
    layer = _Layer("Data", f"{label} data" if label else "Data",
                   "What the program is actually sending.", off)
    layer.add("Bytes", len(d) - off,
              "Shown in the hex view below. The capture keeps only the start "
              "of large packets.", 0, len(d) - off)
    layers.append(layer)


def _dns(layers, d, off, local=False):
    msg = dnsmsg.parse(bytes(d[off:]))
    if msg is None:
        return _data(layers, d, off, "DNS")
    if local:
        layer = _Layer("mDNS", "Multicast DNS",
                       "DNS without a server: the question goes to every device "
                       "on the local network, and the device that owns the name "
                       "answers.", off)
    else:
        layer = _Layer("DNS", "Domain Name System",
                       "Turns a name such as example.org into an address.", off)
    response = msg["response"]
    layer.add("Transaction ID", f"0x{msg['id']:04x}",
              "The answer repeats this number, so it can be matched to its "
              "question.", 0, 2)
    layer.add("Message", "answer" if response else "question",
              "The first bit of the flags: 0 is a question, 1 is an answer.", 2, 1)
    if msg["opcode"]:
        layer.add("Kind", dnsmsg.OPCODES.get(msg["opcode"], msg["opcode"]), "", 2, 1)
    if response:
        layer.add("From the source (AA)", "yes" if msg["aa"] else "no",
                  "Yes: this server holds the records itself. No: it is passing "
                  "on what it learned or remembered.", 2, 1)
    layer.add("Cut short (TC)", "yes" if msg["tc"] else "no",
              "Yes means the answer did not fit and should be asked for again "
              "over TCP.", 2, 1)
    layer.add("Please do the work (RD)", "yes" if msg["rd"] else "no",
              "Recursion desired. Yes asks the server to chase the full answer. "
              "No asks only for what it knows itself.", 2, 1)
    if response:
        layer.add("Will do the work (RA)", "yes" if msg["ra"] else "no",
                  "Recursion available: whether this server chases answers for "
                  "others.", 3, 1)
        layer.add("Result", DNS_RCODES.get(msg["rcode"], msg["rcode"]),
                  "The last four bits of the flags. 0 means it worked.", 3, 1)
    for index, name in enumerate(("Questions", "Answers", "Authority records",
                                  "Additional records")):
        layer.add(name, msg["counts"][index],
                  ("", "", "Records that say who is in charge of the name.",
                   "Extra records the server expects you to need next.")[index],
                  4 + index * 2, 2)
    for question in msg["questions"]:
        layer.add("Question", f"{question['name'] or '.'} type {question['tname']}",
                  DNS_TYPE_NOTES.get(question["tname"], ""),
                  question["start"], question["end"] - question["start"])
    labels = {"answers": "Answer", "authority": "Authority", "additional": "Additional"}
    for section in dnsmsg.SECTIONS:
        for record in msg[section]:
            if record["type"] == 41:                 # EDNS: its "TTL" is not a time
                note = DNS_TYPE_NOTES["OPT"]
            else:
                note = (f"Type {record['tname']}. "
                        f"{DNS_TYPE_NOTES.get(record['tname'], '')} May be reused "
                        f"for {dnsmsg.duration(record['ttl'])} (TTL {record['ttl']}) "
                        f"before asking again.").replace(".  ", ". ")
            layer.add(labels[section],
                      f"{record['name'] or '.'} {record['tname']} {record['data']}",
                      note, record["start"], record["end"] - record["start"])
    layers.append(layer)
    return None


def _ntp_time(d, at) -> str:
    seconds, fraction = struct.unpack_from("!II", d, at)
    if not seconds:
        return "not set"
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(seconds - NTP_EPOCH))
    return f"{stamp}.{fraction * 1000 >> 32:03d} UTC"


def _ntp(layers, d, off):
    layer = _Layer("NTP", "Network Time Protocol",
                   "Sets the computer's clock by asking a server what time it is.",
                   off)
    first, stratum = d[off], d[off + 1]
    mode = first & 7
    layer.add("Leap warning", {0: "none", 1: "last minute has 61 seconds",
                               2: "last minute has 59 seconds",
                               3: "clock not set"}[first >> 6],
              "Announces a leap second, or says the sender's clock is not set.", 0, 1)
    layer.add("Version", (first >> 3) & 7, "", 0, 1)
    layer.add("Mode", f"{mode} ({NTP_MODES.get(mode, 'other')})",
              "3 is a request from a client, 4 is a reply from a server.", 0, 1)
    if stratum == 0:
        level = "0 (not set)"
    elif stratum == 1:
        level = "1 (has its own reference clock)"
    else:
        level = f"{stratum} ({stratum - 1} step{'' if stratum == 2 else 's'} from a reference clock)"
    layer.add("Stratum", level,
              "How far the sender is from an atomic or GPS clock. Lower is closer.",
              1, 1)
    layer.add("Poll interval", f"{1 << min(d[off + 2], 17)} seconds",
              "How long the client waits before it asks again.", 2, 1)
    stamps = (("Reference time", 16, "When the sender's own clock was last set."),
              ("Origin time (T1)", 24, "When the request left the client, by the "
                                       "client's clock. The reply copies it back."),
              ("Receive time (T2)", 32, "When the request reached the server."),
              ("Transmit time (T3)", 40, "When this message left its sender."))
    for name, at, note in stamps:
        layer.add(name, _ntp_time(d, off + at), note, at, 8)
    layers.append(layer)


def _tcp_payload(layers, d, off, sport, dport):
    body = d[off:]
    first = body[0]
    if first in TLS_RECORDS and len(body) >= 5 and body[1] == 3:
        return _tls(layers, d, off)
    if body[:5] in (b"HTTP/", b"GET /", b"POST ", b"PUT /", b"HEAD ") or \
            body[:7] in (b"DELETE ", b"OPTIONS", b"PATCH /", b"CONNECT"):
        return _http(layers, d, off)
    return _data(layers, d, off, TCP_SERVICES.get(dport) or TCP_SERVICES.get(sport))


def _http(layers, d, off, name="HTTP"):
    if name == "SSDP":
        layer = _Layer("SSDP", "Simple Service Discovery Protocol",
                       "Finds devices such as routers, TVs and printers on the "
                       "local network. It borrows the text format of HTTP.", off)
    else:
        layer = _Layer("HTTP", "Hypertext Transfer Protocol",
                       "The language of the web, sent here as readable text.", off)
    head, _, body = bytes(d[off:]).partition(b"\r\n\r\n")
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
            layer.add(key.strip(), value.strip(),
                      HTTP_HEADER_NOTES.get(key.strip().lower(), ""), pos, len(line))
        pos += len(line) + 2
    if body:
        shown = "".join(chr(b) if 32 <= b < 127 else "." for b in body[:60])
        layer.add("Body", f"{len(body)} bytes: {shown}",
                  "Everything after the empty line. The headers above describe it.",
                  len(head) + 4, len(body))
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
