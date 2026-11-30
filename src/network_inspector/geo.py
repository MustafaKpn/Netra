"""Offline IP -> country and IP -> network-owner lookup.

Nothing here touches the network: lookups read the bundled range tables
(see tools/build_geodb.py for the file format and data sources).
"""
from __future__ import annotations

import gzip
import ipaddress
import json
import struct
import sys
from array import array
from bisect import bisect_right
from functools import lru_cache
from pathlib import Path

DATA_DIR = Path(__file__).parent / "data"


class RangeDB:
    def __init__(self, path: Path):
        self.ok = False
        self.labels: list[str] = []
        try:
            with gzip.open(path, "rb") as fh:
                if fh.read(6) != b"NIDB1\n":
                    raise ValueError("bad magic")
                (hlen,) = struct.unpack("<I", fh.read(4))
                head = json.loads(fh.read(hlen))
                self.labels = head["labels"]
                self.v4 = self._cols(fh, "I", head["v4"])
                self.v6 = self._cols(fh, "Q", head["v6"])
            self.ok = True
        except (OSError, ValueError, KeyError) as exc:  # missing/corrupt data file
            print(f"network-inspector: geo data {path.name} unavailable: {exc}",
                  file=sys.stderr)

    @staticmethod
    def _cols(fh, code, n):
        cols = []
        for c in (code, code, "I"):
            arr = array(c)
            arr.frombytes(fh.read(n * arr.itemsize))
            if sys.byteorder != "little":
                arr.byteswap()
            cols.append(arr)
        return cols

    def lookup(self, addr) -> str | None:
        if not self.ok:
            return None
        if addr.version == 4:
            key, (starts, ends, idx) = int(addr), self.v4
        else:
            mapped = addr.ipv4_mapped
            if mapped is not None:
                key, (starts, ends, idx) = int(mapped), self.v4
            else:
                key, (starts, ends, idx) = int(addr) >> 64, self.v6
        i = bisect_right(starts, key) - 1
        if i >= 0 and key <= ends[i]:
            return self.labels[idx[i]]
        return None


_country: RangeDB | None = None
_asn: RangeDB | None = None
_names: dict[str, str] = {}


def load() -> None:
    global _country, _asn, _names
    if _country is None:
        _country = RangeDB(DATA_DIR / "country.bin.gz")
        _asn = RangeDB(DATA_DIR / "asn.bin.gz")
        try:
            _names = json.loads((DATA_DIR / "countries.json").read_text("utf-8"))
        except (OSError, ValueError):
            _names = {}


def country_name(code: str | None) -> str:
    if not code:
        return ""
    return _names.get(code, code)


def country_names() -> dict[str, str]:
    return _names


def scope_of(addr) -> str:
    """Classify an address: public, private (LAN), loopback, link-local, multicast..."""
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_loopback:
        return "loopback"
    if addr.is_multicast:
        return "multicast"
    if addr.version == 4 and int(addr) == 0xFFFFFFFF:
        return "broadcast"
    if addr.is_link_local:
        return "link-local"
    if addr.is_unspecified:
        return "unspecified"
    if addr.version == 4 and addr in _CGNAT:
        return "shared"
    if addr.is_private:
        return "private"
    return "public"


_CGNAT = ipaddress.ip_network("100.64.0.0/10")


@lru_cache(maxsize=65536)
def lookup(ip: str) -> dict:
    """Return {'scope', 'country', 'country_name', 'asn', 'org'} for an IP string."""
    load()
    out = {"scope": "unknown", "country": "", "country_name": "", "asn": 0, "org": ""}
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return out
    out["scope"] = scope_of(addr)
    if out["scope"] != "public":
        return out
    cc = _country.lookup(addr)
    if cc:
        out["country"] = cc
        out["country_name"] = country_name(cc)
    label = _asn.lookup(addr)
    if label:
        num, _, org = label.partition("|")
        out["asn"] = int(num) if num.isdigit() else 0
        out["org"] = org
    return out
