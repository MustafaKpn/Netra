"""Read a whole DNS message: header, question and all three record sections.

``decode.py`` reads just enough of a DNS message for the one-line summary.
This module reads everything, for the "Inside this packet" view and for the
DNS lookup tool in the lessons.

The result of :func:`parse` is a dict::

    {"id": 0x1a01, "response": True, "opcode": 0, "rcode": 3,
     "aa": False, "tc": False, "rd": True, "ra": True,
     "counts": (1, 0, 1, 0),
     "questions": [{"name": "lab.example", "type": 1, "tname": "A",
                    "start": 12, "end": 29}],
     "answers": [...], "authority": [...], "additional": [...],
     "cut": False}

and every record is::

    {"name": "lab.example", "type": 1, "tname": "A", "ttl": 300,
     "data": "203.0.113.10", "start": 29, "end": 45}

``start`` and ``end`` are byte positions inside the DNS message. A message
that ends early gives what could be read, with ``cut`` set. Nothing here
raises.
"""
from __future__ import annotations

import struct

from .decode import DNS_TYPES, _dns_name, _ip4, _ip6

RCODES = {0: "No error", 1: "Format error", 2: "Server failure",
          3: "No such name (NXDOMAIN)", 4: "Not implemented", 5: "Refused"}
OPCODES = {0: "standard query", 1: "inverse query", 2: "status", 4: "notify",
           5: "update"}
SECTIONS = ("answers", "authority", "additional")
MAX_RECORDS = 48          # per section; a real message rarely has more than 20


def type_name(number: int) -> str:
    return DNS_TYPES.get(number, f"type {number}")


def duration(seconds: int) -> str:
    """A time to live in words: 300 -> '5 minutes'."""
    for size, word in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size and seconds % size == 0:
            count = seconds // size
            return f"{count} {word}{'' if count == 1 else 's'}"
    return f"{seconds} second{'' if seconds == 1 else 's'}"


def _text(raw: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in raw)


def rdata(msg: bytes, rtype: int, at: int, size: int, cls: int = 1) -> str:
    """The data of one record as readable text. May raise on a short record."""
    raw = msg[at:at + size]
    if rtype == 1 and size == 4:
        return _ip4(bytes(raw))
    if rtype == 28 and size == 16:
        return _ip6(bytes(raw))
    if rtype in (2, 5, 12):                          # NS, CNAME, PTR: another name
        return _dns_name(msg, at)[0] or "."
    if rtype == 15 and size >= 3:                    # MX: preference, mail server
        return f"{(raw[0] << 8) | raw[1]} {_dns_name(msg, at + 2)[0]}"
    if rtype == 16:                                  # TXT: one or more short strings
        parts, pos = [], 0
        while pos < size:
            parts.append(_text(raw[pos + 1:pos + 1 + raw[pos]]))
            pos += 1 + raw[pos]
        return " ".join(f'"{part}"' for part in parts)
    if rtype == 6:                                   # SOA: who runs the zone
        primary, pos = _dns_name(msg, at)
        mailbox, pos = _dns_name(msg, pos)
        serial, _refresh, _retry, _expire, minimum = struct.unpack_from("!IIIII", msg, pos)
        return (f"{primary} (contact {mailbox}), serial {serial}, "
                f"remember \"no\" for {duration(minimum)}")
    if rtype == 33 and size >= 7:                    # SRV: where a service lives
        priority, weight, port = struct.unpack_from("!HHH", msg, at)
        return f"{_dns_name(msg, at + 6)[0]} port {port} (priority {priority}, weight {weight})"
    if rtype in (64, 65) and size >= 3:              # SVCB, HTTPS
        return f"priority {(raw[0] << 8) | raw[1]}, target {_dns_name(msg, at + 2)[0] or '.'}"
    if rtype == 257 and size >= 2:                   # CAA: who may issue certificates
        tag = _text(raw[2:2 + raw[1]])
        return f"{tag} \"{_text(raw[2 + raw[1]:])}\""
    if rtype == 41:                                  # OPT: not a record, an extension
        return f"extension: answers up to {cls} bytes are accepted"
    return f"{size} bytes"


def parse(msg: bytes) -> dict | None:
    """Take a DNS message apart. Returns None when it is not even a header."""
    if len(msg) < 12:
        return None
    ident, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", msg)
    out = {
        "id": ident, "response": bool(flags & 0x8000), "opcode": (flags >> 11) & 0x0F,
        "aa": bool(flags & 0x0400), "tc": bool(flags & 0x0200),
        "rd": bool(flags & 0x0100), "ra": bool(flags & 0x0080),
        "rcode": flags & 0x0F, "counts": (qd, an, ns, ar),
        "questions": [], "answers": [], "authority": [], "additional": [],
        "cut": False,
    }
    pos = 12
    try:
        for _ in range(min(qd, 4)):
            start = pos
            name, pos = _dns_name(msg, pos)
            qtype, _cls = struct.unpack_from("!HH", msg, pos)
            pos += 4
            out["questions"].append({"name": name, "type": qtype,
                                     "tname": type_name(qtype),
                                     "start": start, "end": pos})
        for section, count in zip(SECTIONS, (an, ns, ar)):
            for _ in range(min(count, MAX_RECORDS)):
                start = pos
                name, pos = _dns_name(msg, pos)
                rtype, cls, ttl, size = struct.unpack_from("!HHIH", msg, pos)
                pos += 10
                if pos + size > len(msg):
                    raise ValueError("record runs past the end")
                out[section].append({
                    "name": name, "type": rtype, "tname": type_name(rtype),
                    "ttl": ttl, "data": rdata(msg, rtype, pos, size, cls),
                    "start": start, "end": pos + size})
                pos += size
    except (IndexError, struct.error, ValueError):
        out["cut"] = True
    return out
