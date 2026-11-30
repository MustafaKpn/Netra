#!/usr/bin/env python3
"""Build the compact offline IP -> country / network-owner databases.

Input: the "-num.csv" files from the ip-location-db project
  * geo-whois-asn-country (CC0-1.0)            -> country.bin.gz
  * asn (RouteViews + DB-IP, CC BY 4.0)        -> asn.bin.gz

Usage:
    python3 tools/build_geodb.py <dir-with-csv-files> src/network_inspector/data

Get fresh CSVs with:
    npm pack @ip-location-db/geo-whois-asn-country @ip-location-db/asn

File layout (little endian, gzip-compressed):
    magic "NIDB1\\n"
    u32 json_len, json header {"v4": n, "v6": m, "labels": [...]}
    v4 starts  (n x u32)   v4 ends (n x u32)   v4 label index (n x u32)
    v6 starts  (m x u64)   v6 ends (m x u64)   v6 label index (m x u32)
IPv6 ranges are stored by their top 64 bits (the routing prefix).
"""
import csv
import gzip
import json
import struct
import sys
from array import array
from pathlib import Path


def load(path, v6, labeler):
    rows = []
    with open(path, newline="", encoding="utf-8") as fh:
        for rec in csv.reader(fh):
            if len(rec) < 3:
                continue
            start, end = int(rec[0]), int(rec[1])
            if v6:
                start >>= 64
                end >>= 64
            label = labeler(rec)
            if label is None:
                continue
            rows.append((start, end, label))
    rows.sort()
    merged = []
    for start, end, label in rows:
        if merged:
            pstart, pend, plabel = merged[-1]
            if start <= pend:  # overlap (only happens after v6 truncation)
                if label == plabel:
                    merged[-1] = (pstart, max(pend, end), plabel)
                    continue
                start = pend + 1
                if start > end:
                    continue
            elif label == plabel and start == pend + 1:
                merged[-1] = (pstart, end, plabel)
                continue
        merged.append((start, end, label))
    return merged


def write(out, v4, v6):
    labels = sorted({r[2] for r in v4} | {r[2] for r in v6})
    index = {label: i for i, label in enumerate(labels)}
    header = json.dumps(
        {"v4": len(v4), "v6": len(v6), "labels": labels}, separators=(",", ":")
    ).encode()
    with gzip.open(out, "wb", compresslevel=9) as fh:
        fh.write(b"NIDB1\n")
        fh.write(struct.pack("<I", len(header)))
        fh.write(header)
        for rows, code in ((v4, "I"), (v6, "Q")):
            for col in (0, 1):
                arr = array(code, (r[col] for r in rows))
                if sys.byteorder != "little":
                    arr.byteswap()
                fh.write(arr.tobytes())
            arr = array("I", (index[r[2]] for r in rows))
            if sys.byteorder != "little":
                arr.byteswap()
            fh.write(arr.tobytes())
    print(f"{out}: v4={len(v4)} v6={len(v6)} labels={len(labels)} "
          f"size={Path(out).stat().st_size / 1e6:.1f} MB")


def main():
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    dst.mkdir(parents=True, exist_ok=True)

    def find(name):
        hits = list(src.rglob(name))
        if not hits:
            sys.exit(f"missing {name} under {src}")
        return hits[0]

    country = lambda rec: rec[2].upper() if len(rec[2]) == 2 else None
    write(
        dst / "country.bin.gz",
        load(find("geo-whois-asn-country-ipv4-num.csv"), False, country),
        load(find("geo-whois-asn-country-ipv6-num.csv"), True, country),
    )
    asn = lambda rec: f"{rec[2]}|{rec[3]}" if len(rec) > 3 else None
    write(
        dst / "asn.bin.gz",
        load(find("asn-ipv4-num.csv"), False, asn),
        load(find("asn-ipv6-num.csv"), True, asn),
    )


if __name__ == "__main__":
    main()
