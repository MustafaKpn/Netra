"""Decode a captured network-layer packet into a small summary dict.

Input is the packet starting at the network layer (IPv4 / IPv6 / ARP header),
plus its ethertype. Parsing is defensive: packets are truncated by the capture
snap length, so every read is bounds-checked and failures degrade to less
detail instead of raising.
"""
from __future__ import annotations

import re
import socket
import struct
from functools import lru_cache

ETH_IP4 = 0x0800
ETH_IP6 = 0x86DD
ETH_ARP = 0x0806

TCP_SERVICES = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 587: "SMTP", 631: "IPP", 853: "DNS-over-TLS", 993: "IMAPS",
    995: "POP3S", 1883: "MQTT", 3306: "MySQL", 3389: "RDP", 5222: "XMPP",
    5228: "Google Push", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP", 8443: "HTTPS", 8883: "MQTT-TLS", 27017: "MongoDB",
}
UDP_SERVICES = {
    53: "DNS", 67: "DHCP", 68: "DHCP", 123: "NTP", 137: "NetBIOS",
    138: "NetBIOS", 161: "SNMP", 443: "QUIC", 500: "IPsec", 546: "DHCPv6",
    547: "DHCPv6", 1900: "SSDP", 3478: "STUN", 4500: "IPsec", 5353: "mDNS",
    5355: "LLMNR", 51820: "WireGuard",
}
IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6-in-IPv4",
                47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF",
                132: "SCTP"}
ICMP_TYPES = {0: "Echo reply", 3: "Destination unreachable", 5: "Redirect",
              8: "Echo request", 11: "Time exceeded"}
# Why a packet could not be delivered (ICMP type 3). The code says how far it got.
ICMP_UNREACHABLE = {0: "network unreachable", 1: "host unreachable",
                    2: "protocol unreachable", 3: "port unreachable",
                    4: "too big and may not be split", 9: "network blocked",
                    10: "host blocked", 13: "blocked by a filter"}
DNS_FAILURES = {1: "the question was malformed", 2: "the server failed",
                4: "not supported", 5: "refused"}
NTP_MODES = {1: "peer", 2: "peer", 3: "request", 4: "reply", 5: "broadcast"}
ICMP6_TYPES = {1: "Destination unreachable", 2: "Packet too big",
               3: "Time exceeded", 128: "Echo request", 129: "Echo reply",
               130: "Multicast listener query", 131: "Multicast listener report",
               133: "Router solicitation", 134: "Router advertisement",
               135: "Neighbor solicitation", 136: "Neighbor advertisement",
               143: "Multicast listener report"}
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
             16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 64: "SVCB",
             65: "HTTPS", 255: "ANY", 257: "CAA"}
DNS_PORTS = (53, 5353, 5355)
_HTTP_REQ = re.compile(
    rb"^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT) (\S{1,200}) HTTP/1\.[01]\r\n")
_HTTP_HOST = re.compile(rb"\r\nHost: *([^\r\n:]{1,253})", re.I)
_TCP_FLAGS = ((0x02, "SYN"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"),
              (0x10, "ACK"))


@lru_cache(maxsize=8192)
def _ip4(raw: bytes) -> str:
    return socket.inet_ntoa(raw)


@lru_cache(maxsize=8192)
def _ip6(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6, raw)


def decode(ethertype: int, data: bytes, wire_len: int | None = None) -> dict | None:
    """Return a summary dict, or None if the packet is not IP/ARP."""
    try:
        if ethertype == ETH_IP4:
            return _decode_ip4(data, wire_len or len(data))
        if ethertype == ETH_IP6:
            return _decode_ip6(data, wire_len or len(data))
        if ethertype == ETH_ARP:
            return _decode_arp(data, wire_len or len(data))
    except (IndexError, struct.error, ValueError, OSError):
        return None
    return None


def _base(src, dst, length):
    return {"src": src, "dst": dst, "sport": 0, "dport": 0, "transport": "",
            "service": "", "len": length, "info": "", "flags": 0,
            "host": "", "dns": None}


def _decode_arp(d, length):
    if len(d) < 28:
        return None
    op = (d[6] << 8) | d[7]
    sender, target = _ip4(d[14:18]), _ip4(d[24:28])
    p = _base(sender, target, length)
    p["transport"] = p["service"] = "ARP"
    if op == 1:
        p["info"] = f"Who has {target}? Tell {sender}"
    else:
        mac = ":".join(f"{b:02x}" for b in d[8:14])
        p["info"] = f"{sender} is at {mac}"
    return p


def _decode_ip4(d, length):
    if len(d) < 20 or d[0] >> 4 != 4:
        return None
    ihl = (d[0] & 0x0F) * 4
    p = _base(_ip4(d[12:16]), _ip4(d[16:20]), length)
    frag = ((d[6] << 8) | d[7]) & 0x1FFF
    proto = d[9]
    if frag:
        p["transport"] = IP_PROTOCOLS.get(proto, f"IP-{proto}")
        p["service"] = p["transport"]
        p["info"] = "IP fragment"
        return p
    _l4(p, proto, d[ihl:])
    return p


def _decode_ip6(d, length):
    if len(d) < 40 or d[0] >> 4 != 6:
        return None
    p = _base(_ip6(d[8:24]), _ip6(d[24:40]), length)
    nxt, off = d[6], 40
    for _ in range(6):  # skip extension headers
        if nxt in (0, 43, 60):
            nxt, off = d[off], off + (d[off + 1] + 1) * 8
        elif nxt == 44:
            frag_off = ((d[off + 2] << 8) | d[off + 3]) >> 3
            nxt, off = d[off], off + 8
            if frag_off:
                p["transport"] = IP_PROTOCOLS.get(nxt, f"IP-{nxt}")
                p["service"] = p["transport"]
                p["info"] = "IPv6 fragment"
                return p
        else:
            break
    _l4(p, nxt, d[off:])
    return p


def _l4(p, proto, seg):
    if proto == 6 and len(seg) >= 14:
        p["transport"] = "TCP"
        p["sport"], p["dport"] = struct.unpack_from("!HH", seg)
        flags = p["flags"] = seg[13]
        payload = seg[(seg[12] >> 4) * 4:]
        sport, dport = p["sport"], p["dport"]
        p["service"] = (TCP_SERVICES.get(dport) or TCP_SERVICES.get(sport)
                        or "TCP")
        names = ", ".join(n for bit, n in _TCP_FLAGS if flags & bit)
        info = f"[{names}]"
        if payload:
            app = _tcp_payload(p, payload)
            info = app or f"{info} {len(payload)} bytes of data"
        p["info"] = info
    elif proto == 17 and len(seg) >= 8:
        p["transport"] = "UDP"
        p["sport"], p["dport"] = struct.unpack_from("!HH", seg)
        sport, dport = p["sport"], p["dport"]
        p["service"] = (UDP_SERVICES.get(dport) or UDP_SERVICES.get(sport)
                        or "UDP")
        payload = seg[8:]
        if sport in DNS_PORTS or dport in DNS_PORTS:
            p["info"] = _dns(p, payload) or p["service"]
        elif p["service"] == "QUIC":
            p["info"] = ("QUIC handshake" if payload and payload[0] & 0x80
                         else "QUIC encrypted data")
        elif p["service"] == "NTP" and len(payload) >= 48:
            p["info"] = _ntp(payload)
        elif p["service"] == "SSDP" and payload[:1].isalpha():
            # SSDP borrows the text format of HTTP: the first line says it all
            line = payload.split(b"\r\n", 1)[0][:60].decode("ascii", "replace")
            p["info"] = "SSDP " + line.replace(" HTTP/1.1", "").replace("HTTP/1.1 ", "")
        else:
            p["info"] = f"{len(payload)} bytes of data"
    elif proto == 1:
        p["transport"] = p["service"] = "ICMP"
        p["info"] = ICMP_TYPES.get(seg[0], f"Type {seg[0]}") if seg else ""
        if len(seg) > 1 and seg[0] == 3 and seg[1] in ICMP_UNREACHABLE:
            p["info"] += f" ({ICMP_UNREACHABLE[seg[1]]})"
    elif proto == 58:
        p["transport"] = p["service"] = "ICMPv6"
        p["info"] = ICMP6_TYPES.get(seg[0], f"Type {seg[0]}") if seg else ""
    else:
        p["transport"] = p["service"] = IP_PROTOCOLS.get(proto, f"IP-{proto}")


def _tcp_payload(p, payload) -> str:
    first = payload[0]
    if first == 0x16 and len(payload) > 6 and payload[1] == 3:
        kind = payload[5]
        if p["service"] == "TCP":
            p["service"] = "TLS"
        if kind == 1:
            sni = _sni(payload)
            if sni:
                p["host"] = sni
                return f"TLS Client Hello → {sni}"
            return "TLS Client Hello"
        if kind == 2:
            return "TLS Server Hello"
        return "TLS handshake"
    if first == 0x17 and len(payload) > 2 and payload[1] == 3:
        if p["service"] == "TCP":
            p["service"] = "TLS"
        return f"Encrypted data ({len(payload)} bytes)"
    if 0x41 <= first <= 0x5A:  # ASCII capital: maybe HTTP
        m = _HTTP_REQ.match(payload)
        if m:
            p["service"] = "HTTP"
            host = _HTTP_HOST.search(payload)
            if host:
                p["host"] = host.group(1).decode("ascii", "replace").strip().lower()
            path = m.group(2).decode("ascii", "replace")
            return f"{m.group(1).decode()} {path}"
        if payload.startswith(b"HTTP/1."):
            p["service"] = "HTTP"
            line = payload.split(b"\r\n", 1)[0][:80]
            return line.decode("ascii", "replace")
        if payload.startswith(b"SSH-"):
            p["service"] = "SSH"
            return payload.split(b"\n", 1)[0][:60].decode("ascii", "replace").strip()
    return ""


def _sni(d) -> str:
    try:
        off = 5 + 4 + 2 + 32          # record hdr, handshake hdr, version, random
        off += 1 + d[off]             # session id
        off += 2 + ((d[off] << 8) | d[off + 1])   # cipher suites
        off += 1 + d[off]             # compression methods
        end = off + 2 + ((d[off] << 8) | d[off + 1])
        off += 2
        end = min(end, len(d))
        while off + 4 <= end:
            etype = (d[off] << 8) | d[off + 1]
            elen = (d[off + 2] << 8) | d[off + 3]
            off += 4
            if etype == 0:
                nlen = (d[off + 3] << 8) | d[off + 4]
                name = d[off + 5:off + 5 + nlen]
                if len(name) == nlen and d[off + 2] == 0:
                    return name.decode("ascii", "replace").lower()
                return ""
            off += elen
    except IndexError:
        pass
    return ""


def _dns_name(d, off, depth=0):
    """Read a (possibly compressed) DNS name. Returns (name, next_offset)."""
    labels = []
    end = None
    hops = 0
    while True:
        n = d[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = ((n & 0x3F) << 8) | d[off + 1]
            hops += 1
            if hops > 16:
                raise ValueError("dns pointer loop")
            continue
        labels.append(d[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
        if len(labels) > 64:
            raise ValueError("dns name too long")
    return ".".join(labels), (end if end is not None else off)


def _dns(p, d) -> str:
    """Summarise a DNS message; records answers in p['dns'] as (name, ip)."""
    try:
        if len(d) < 12:
            return ""
        flags, qd, an = struct.unpack_from("!HHH", d, 2)
        is_response = bool(flags & 0x8000)
        off = 12
        qname, qtype = "", 0
        for i in range(min(qd, 4)):
            name, off = _dns_name(d, off)
            (t,) = struct.unpack_from("!H", d, off)
            off += 4
            if i == 0:
                qname, qtype = name, t
        tname = DNS_TYPES.get(qtype, f"type {qtype}")
        if not is_response:
            return f"Query {tname} {qname}" if qname else "Query"
        answers = []
        try:
            for _ in range(min(an, 32)):
                owner, off = _dns_name(d, off)
                rtype, _cls, _ttl, rdlen = struct.unpack_from("!HHIH", d, off)
                off += 10
                rdata = d[off:off + rdlen]
                off += rdlen
                if rtype == 1 and len(rdata) == 4:
                    answers.append((qname or owner, _ip4(bytes(rdata))))
                elif rtype == 28 and len(rdata) == 16:
                    answers.append((qname or owner, _ip6(bytes(rdata))))
        except (IndexError, struct.error, ValueError):
            pass  # truncated answer section: keep what we have
        if answers:
            p["dns"] = [(n.lower().rstrip("."), ip) for n, ip in answers if n]
            more = f" (+{len(answers) - 1} more)" if len(answers) > 1 else ""
            return f"Answer {qname or answers[0][0]} → {answers[0][1]}{more}"
        rcode = flags & 0x0F
        if rcode == 3:
            return f"Answer {qname}: no such name"
        if rcode in DNS_FAILURES:
            return f"Answer {qname}: {DNS_FAILURES[rcode]}"
        return _dns_other(d, tname, qname) or (
            f"Answer {tname} {qname}" if qname else "Answer")
    except (IndexError, struct.error, ValueError):
        return ""


def _dns_other(d, tname, qname) -> str:
    """Summarise an answer that carries no address: other record types, a
    referral to another server, or "nothing of this type"."""
    from .dnsmsg import parse       # the full reader; only needed for these
    msg = parse(bytes(d))
    if not msg:
        return ""
    wanted = [r for r in msg["answers"] if r["tname"] == tname] or msg["answers"]
    if wanted:
        more = f" (+{len(wanted) - 1} more)" if len(wanted) > 1 else ""
        return f"Answer {tname} {qname} → {wanted[0]['data'][:60]}{more}"
    servers = [r for r in msg["authority"] if r["type"] == 2]
    if servers:
        more = f" (+{len(servers) - 1} more)" if len(servers) > 1 else ""
        return f"Referral {qname} → ask {servers[0]['data']}{more}"
    if qname:
        return f"Answer {tname} {qname}: no record of this type"
    return ""


def _ntp(d) -> str:
    """Summarise an NTP (clock-setting) message."""
    version, mode = (d[0] >> 3) & 7, d[0] & 7
    kind = NTP_MODES.get(mode, f"mode {mode}")
    if mode == 4:
        return f"NTP reply (version {version}, stratum {d[1]})"
    return f"NTP {kind} (version {version})"
