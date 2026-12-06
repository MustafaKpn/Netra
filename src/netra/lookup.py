"""The DNS lookup tool of the lessons: ask one real DNS question and show
the whole answer.

Unlike practice traffic, this sends a real packet: one question, to the DNS
server this computer already uses (the first ``nameserver`` in
``/etc/resolv.conf``). It is what ``dig`` or ``nslookup`` do. The question
is built by hand and the answer is read by ``dnsmsg``, so the lesson shows
exactly what travelled.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import struct
import time

from . import dnsmsg

TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2, "TXT": 16, "SOA": 6,
         "PTR": 12}
RESOLV_CONF = "/etc/resolv.conf"
TIMEOUT = 3.0
_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


class LookupError_(ValueError):
    """The question could not be asked or was not answered. The text is shown
    to the learner as it is."""


def resolver(path: str = RESOLV_CONF) -> str:
    """The address of the DNS server this computer is set up to ask."""
    try:
        with open(path, encoding="ascii", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return str(ipaddress.ip_address(parts[1].split("%")[0]))
    except (OSError, ValueError):
        pass
    raise LookupError_("This computer has no DNS server set in /etc/resolv.conf")


def clean_name(text: str, qtype: str) -> str:
    """Check a name typed by the learner. An address asked for as PTR is
    turned into its reverse name (203.0.113.10 -> 10.113.0.203.in-addr.arpa)."""
    name = str(text).strip().lower().rstrip(".")
    if qtype == "PTR":
        try:
            return ipaddress.ip_address(name).reverse_pointer
        except ValueError:
            pass
    labels = name.split(".")
    if not name or len(name) > 253 or not all(_LABEL.match(label) for label in labels):
        raise LookupError_("That does not look like a name. Use letters, digits, "
                           "hyphens and dots, such as lab.example")
    return name


def build_query(name: str, qtype: int, ident: int) -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split("."))
    # flags 0x0100: a question, with "please do the work" (recursion desired)
    return (struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + labels + b"\0"
            + struct.pack("!HH", qtype, 1))


def lookup(name: str, qtype: str = "A", server: str | None = None, port: int = 53,
           timeout: float = TIMEOUT) -> dict:
    """Ask one question over UDP and return the parsed answer.

    Raises LookupError_ with a plain sentence when there is no usable answer.
    """
    qtype = str(qtype).upper()
    if qtype not in TYPES:
        raise LookupError_(f"Unknown record type. Choose one of: {', '.join(TYPES)}")
    name = clean_name(name, qtype)
    server = server or resolver()
    ident = struct.unpack("!H", os.urandom(2))[0]
    query = build_query(name, TYPES[qtype], ident)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    started = time.monotonic()
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((server, port))        # only answers from this server arrive
            sock.send(query)
            while True:
                reply = sock.recv(4096)
                if len(reply) >= 2 and reply[:2] == query[:2]:
                    break                       # the transaction ID matches ours
    except socket.timeout:
        raise LookupError_(f"No answer from the DNS server at {server} within "
                           f"{timeout:g} seconds") from None
    except OSError as exc:
        raise LookupError_(f"The DNS server at {server} could not be reached "
                           f"({exc.strerror or exc})") from None
    elapsed = time.monotonic() - started
    msg = dnsmsg.parse(reply)
    if msg is None or not msg["response"]:
        raise LookupError_(f"The reply from {server} was not a DNS answer")
    strip = lambda records: [{k: r[k] for k in ("name", "tname", "ttl", "data")}
                             | {"keep": dnsmsg.duration(r["ttl"])}
                             for r in records if r["type"] != 41]
    return {
        "name": name, "type": qtype, "server": server,
        "ms": round(elapsed * 1000, 1),
        "id": f"0x{ident:04x}", "question_bytes": len(query), "answer_bytes": len(reply),
        "rcode": msg["rcode"], "result": dnsmsg.RCODES.get(msg["rcode"], str(msg["rcode"])),
        "aa": msg["aa"], "tc": msg["tc"], "ra": msg["ra"],
        "answers": strip(msg["answers"]), "authority": strip(msg["authority"]),
        "additional": strip(msg["additional"]), "cut": msg["cut"],
    }
