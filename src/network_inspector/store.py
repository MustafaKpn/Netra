"""SQLite storage: unique addresses, their call history, and traffic buckets.

Three tables:
  addresses  one row per unique remote IP with everything known about it
  calls      one row per connection ("call") to an address, with timestamps
  buckets    per-minute traffic totals, used for the statistics charts

All timestamps are capture time (when the traffic happened), in Unix seconds.
Packet contents are never written to disk.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS addresses (
    ip TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    scope TEXT NOT NULL,
    country TEXT NOT NULL DEFAULT '',
    asn INTEGER NOT NULL DEFAULT 0,
    org TEXT NOT NULL DEFAULT '',
    hostnames TEXT NOT NULL DEFAULT '[]',
    ports TEXT NOT NULL DEFAULT '[]',
    services TEXT NOT NULL DEFAULT '[]',
    procs TEXT NOT NULL DEFAULT '[]',
    ifaces TEXT NOT NULL DEFAULT '[]',
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    calls INTEGER NOT NULL DEFAULT 0,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    pkts_in INTEGER NOT NULL DEFAULT 0,
    pkts_out INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    started REAL NOT NULL,
    ended REAL NOT NULL,
    iface TEXT NOT NULL DEFAULT '',
    transport TEXT NOT NULL DEFAULT '',
    service TEXT NOT NULL DEFAULT '',
    lport INTEGER NOT NULL DEFAULT 0,
    rport INTEGER NOT NULL DEFAULT 0,
    initiator TEXT NOT NULL DEFAULT '',
    proc TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    pkts_in INTEGER NOT NULL DEFAULT 0,
    pkts_out INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS calls_ip ON calls(ip, started);
CREATE INDEX IF NOT EXISTS calls_started ON calls(started);
CREATE TABLE IF NOT EXISTS buckets (
    minute INTEGER NOT NULL,
    iface TEXT NOT NULL,
    transport TEXT NOT NULL,
    service TEXT NOT NULL,
    country TEXT NOT NULL,
    proc TEXT NOT NULL,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    pkts_in INTEGER NOT NULL DEFAULT 0,
    pkts_out INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (minute, iface, transport, service, country, proc)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

SET_COLUMNS = ("hostnames", "ports", "services", "procs", "ifaces")
SET_LIMIT = 40
RANGES = {  # name -> (seconds back, bucket seconds)
    "1h": (3600, 60),
    "24h": (86400, 900),
    "7d": (7 * 86400, 7200),
    "30d": (30 * 86400, 21600),
    "all": (None, 86400),
}
ADDRESS_SORTS = {
    "last_seen": "last_seen", "first_seen": "first_seen", "calls": "calls",
    "bytes": "(bytes_in + bytes_out)", "ip": "ip", "country": "country",
    "org": "org",
}


class Store:
    def __init__(self, path: Path | str):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.executescript(SCHEMA)
            self.db.commit()
        if self.path != ":memory:":
            try:
                Path(self.path).chmod(0o600)   # browsing metadata: owner only
            except OSError:
                pass

    # -- settings -------------------------------------------------------
    def get_meta(self, key, default=None):
        with self.lock:
            row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        if row is None:
            return default
        try:
            return json.loads(row[0])
        except ValueError:
            return default

    def set_meta(self, key, value):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)",
                            (key, json.dumps(value)))
            self.db.commit()

    # -- writes (called by the engine flusher) ---------------------------
    def flush(self, addr_updates: list[dict], new_calls: list, call_updates: list,
              buckets: dict) -> list[int]:
        """Apply one batch atomically. Returns the row ids of new_calls."""
        ids = []
        with self.lock:
            cur = self.db.cursor()
            for u in addr_updates:
                row = cur.execute("SELECT * FROM addresses WHERE ip=?", (u["ip"],)).fetchone()
                if row is None:
                    sets = {c: _merge([], u[c]) for c in SET_COLUMNS}
                    cur.execute(
                        "INSERT INTO addresses (ip, version, scope, country, asn, org,"
                        " hostnames, ports, services, procs, ifaces, first_seen,"
                        " last_seen, calls, bytes_in, bytes_out, pkts_in, pkts_out)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (u["ip"], u["version"], u["scope"], u["country"], u["asn"],
                         u["org"], *(json.dumps(sets[c]) for c in SET_COLUMNS),
                         u["first_seen"], u["last_seen"], u["calls"], u["bytes_in"],
                         u["bytes_out"], u["pkts_in"], u["pkts_out"]))
                else:
                    sets = {c: _merge(json.loads(row[c]), u[c]) for c in SET_COLUMNS}
                    cur.execute(
                        "UPDATE addresses SET country=?, asn=?, org=?, hostnames=?,"
                        " ports=?, services=?, procs=?, ifaces=?,"
                        " first_seen=MIN(first_seen, ?), last_seen=MAX(last_seen, ?),"
                        " calls=calls+?, bytes_in=bytes_in+?, bytes_out=bytes_out+?,"
                        " pkts_in=pkts_in+?, pkts_out=pkts_out+? WHERE ip=?",
                        (u["country"], u["asn"], u["org"],
                         *(json.dumps(sets[c]) for c in SET_COLUMNS),
                         u["first_seen"], u["last_seen"], u["calls"], u["bytes_in"],
                         u["bytes_out"], u["pkts_in"], u["pkts_out"], u["ip"]))
            for c in new_calls:
                cur.execute(
                    "INSERT INTO calls (ip, started, ended, iface, transport, service,"
                    " lport, rport, initiator, proc, host, bytes_in, bytes_out,"
                    " pkts_in, pkts_out) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", c)
                ids.append(cur.lastrowid)
            cur.executemany(
                "UPDATE calls SET ended=?, service=?, proc=?, host=?, bytes_in=?,"
                " bytes_out=?, pkts_in=?, pkts_out=? WHERE id=?", call_updates)
            cur.executemany(
                "INSERT INTO buckets VALUES (?,?,?,?,?,?,?,?,?,?)"
                " ON CONFLICT (minute, iface, transport, service, country, proc)"
                " DO UPDATE SET bytes_in=bytes_in+excluded.bytes_in,"
                " bytes_out=bytes_out+excluded.bytes_out,"
                " pkts_in=pkts_in+excluded.pkts_in,"
                " pkts_out=pkts_out+excluded.pkts_out",
                [(*k, *v) for k, v in buckets.items()])
            self.db.commit()
        return ids

    def add_hostname(self, ip, name):
        with self.lock:
            row = self.db.execute("SELECT hostnames FROM addresses WHERE ip=?",
                                  (ip,)).fetchone()
            if row is None:
                return
            names = _merge(json.loads(row[0]), [name])
            self.db.execute("UPDATE addresses SET hostnames=? WHERE ip=?",
                            (json.dumps(names), ip))
            self.db.commit()

    def prune(self, days: int):
        if not days:
            return
        cutoff = time.time() - days * 86400
        with self.lock:
            self.db.execute("DELETE FROM calls WHERE ended < ?", (cutoff,))
            self.db.execute("DELETE FROM buckets WHERE minute < ?", (int(cutoff),))
            self.db.commit()

    def clear(self):
        with self.lock:
            for table in ("addresses", "calls", "buckets"):
                self.db.execute(f"DELETE FROM {table}")
            self.db.commit()
            self.db.execute("VACUUM")

    # -- reads ------------------------------------------------------------
    def addresses(self, q="", scope="", country="", sort="last_seen", order="desc",
                  limit=200, offset=0) -> dict:
        where, args = [], []
        if q:
            like = f"%{q.lower()}%"
            where.append("(ip LIKE ? OR lower(hostnames) LIKE ? OR lower(org) LIKE ?"
                         " OR lower(procs) LIKE ? OR lower(services) LIKE ?)")
            args += [like] * 5
        if scope == "public":
            where.append("scope = 'public'")
        elif scope == "local":
            where.append("scope != 'public'")
        if country:
            where.append("country = ?")
            args.append(country.upper())
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        col = ADDRESS_SORTS.get(sort, "last_seen")
        direction = "ASC" if order == "asc" else "DESC"
        limit = max(1, min(int(limit), 1000))
        with self.lock:
            total = self.db.execute(f"SELECT COUNT(*) FROM addresses{clause}",
                                    args).fetchone()[0]
            rows = self.db.execute(
                f"SELECT * FROM addresses{clause} ORDER BY {col} {direction}, ip"
                f" LIMIT ? OFFSET ?", (*args, limit, max(0, int(offset)))).fetchall()
            countries = [r[0] for r in self.db.execute(
                "SELECT DISTINCT country FROM addresses WHERE country != ''"
                " ORDER BY country")]
            grand = self.db.execute("SELECT COUNT(*) FROM addresses").fetchone()[0]
        return {"total": total, "all": grand, "countries": countries,
                "rows": [_addr(r) for r in rows]}

    def address(self, ip: str) -> dict | None:
        with self.lock:
            row = self.db.execute("SELECT * FROM addresses WHERE ip=?", (ip,)).fetchone()
            if row is None:
                return None
            calls = self.db.execute(
                "SELECT * FROM calls WHERE ip=? ORDER BY started DESC LIMIT 300",
                (ip,)).fetchall()
            activity = self.db.execute(
                "SELECT CAST(started / 3600 AS INTEGER) * 3600 AS hour, COUNT(*),"
                " SUM(bytes_in), SUM(bytes_out) FROM calls WHERE ip=?"
                " GROUP BY hour ORDER BY hour DESC LIMIT 168", (ip,)).fetchall()
        out = _addr(row)
        out["call_log"] = [dict(c) for c in calls]
        out["activity"] = [list(a) for a in reversed(activity)]
        return out

    def export_addresses(self) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT * FROM addresses ORDER BY last_seen DESC").fetchall()
        return [_addr(r) for r in rows]

    def export_calls(self) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT * FROM calls ORDER BY started DESC").fetchall()
        return [dict(r) for r in rows]

    def stats(self, rng="24h", iface="") -> dict:
        back, step = RANGES.get(rng, RANGES["24h"])
        now = time.time()
        with self.lock:
            if back is None:
                first = self.db.execute("SELECT MIN(minute) FROM buckets").fetchone()[0]
                since = (first or now) - 1
                span = now - since
                step = 3600 if span <= 3 * 86400 else 86400
                if span <= 3 * 3600:
                    step = 60
            else:
                since = now - back
            bw, bargs = "minute >= ?", [int(since)]
            cw, cargs = "ended >= ?", [since]
            if iface:
                bw += " AND iface = ?"
                bargs.append(iface)
                cw += " AND iface = ?"
                cargs.append(iface)
            q = self.db.execute

            def grouped(col, limit=12):
                return [list(r) for r in q(
                    f"SELECT {col}, SUM(bytes_in), SUM(bytes_out),"
                    f" SUM(pkts_in + pkts_out) FROM buckets WHERE {bw}"
                    f" GROUP BY {col} ORDER BY SUM(bytes_in + bytes_out) DESC,"
                    f" SUM(pkts_in + pkts_out) DESC LIMIT {limit}", bargs)]

            series_rows = q(
                f"SELECT (minute / {step}) * {step} AS t, SUM(bytes_in),"
                f" SUM(bytes_out), SUM(pkts_in + pkts_out) FROM buckets WHERE {bw}"
                f" GROUP BY t ORDER BY t", bargs).fetchall()
            totals = q(
                f"SELECT COALESCE(SUM(bytes_in),0), COALESCE(SUM(bytes_out),0),"
                f" COALESCE(SUM(pkts_in),0), COALESCE(SUM(pkts_out),0)"
                f" FROM buckets WHERE {bw}", bargs).fetchone()
            calls_n, addr_n = q(
                f"SELECT COUNT(*), COUNT(DISTINCT ip) FROM calls WHERE {cw}",
                cargs).fetchone()
            new_addr = q("SELECT COUNT(*) FROM addresses WHERE first_seen >= ?",
                         (since,)).fetchone()[0]
            top_addr = [dict(r) for r in q(
                f"SELECT c.ip AS ip, SUM(c.bytes_in) AS bytes_in,"
                f" SUM(c.bytes_out) AS bytes_out, COUNT(*) AS calls,"
                f" a.country AS country, a.org AS org, a.hostnames AS hostnames,"
                f" a.scope AS scope FROM calls c LEFT JOIN addresses a ON a.ip = c.ip"
                f" WHERE {cw.replace('ended', 'c.ended').replace('iface', 'c.iface')}"
                f" GROUP BY c.ip ORDER BY SUM(c.bytes_in + c.bytes_out) DESC,"
                f" COUNT(*) DESC LIMIT 10", cargs)]
            countries = grouped("country", 250)
            data = {
                "range": rng, "since": since, "until": now, "step": step,
                "totals": {"bytes_in": totals[0], "bytes_out": totals[1],
                           "pkts_in": totals[2], "pkts_out": totals[3],
                           "calls": calls_n, "addresses": addr_n,
                           "new_addresses": new_addr,
                           "countries": sum(1 for c in countries
                                            if c[0] not in ("", "ZZ"))},
                "countries": countries[:12],
                "services": grouped("service"),
                "transports": grouped("transport", 8),
                "procs": grouped("proc"),
                "ifaces": grouped("iface"),
                "addresses": top_addr,
            }
        for a in data["addresses"]:
            try:
                a["hostnames"] = json.loads(a["hostnames"] or "[]")
            except ValueError:
                a["hostnames"] = []
        # fill gaps so the time axis is continuous
        have = {int(r[0]): r for r in series_rows}
        t0 = (int(since) // step) * step
        if back is None and series_rows:
            t0 = int(series_rows[0][0])
        series = []
        t = t0
        end = int(now)
        while t <= end and len(series) < 2000:
            r = have.get(t)
            series.append([t, r[1], r[2], r[3]] if r else [t, 0, 0, 0])
            t += step
        data["series"] = series
        return data


def _merge(existing: list, new) -> list:
    """Union, newest last, capped."""
    out = [x for x in existing if x not in new]
    out.extend(new)
    return out[-SET_LIMIT:]


def _addr(row) -> dict:
    d = dict(row)
    for c in SET_COLUMNS:
        try:
            d[c] = json.loads(d[c])
        except ValueError:
            d[c] = []
    return d
