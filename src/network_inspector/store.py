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
    pkts_out INTEGER NOT NULL DEFAULT 0,
    label TEXT NOT NULL DEFAULT '',
    watched INTEGER NOT NULL DEFAULT 0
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

# Columns added after 1.0.0. Older databases get them on first open.
MIGRATIONS = {
    "addresses": {
        "label": "TEXT NOT NULL DEFAULT ''",
        "watched": "INTEGER NOT NULL DEFAULT 0",
    },
}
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
    "org": "org", "label": "label",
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
            self._migrate()
            self.db.commit()
        if self.path != ":memory:":
            try:
                Path(self.path).chmod(0o600)   # browsing metadata: owner only
            except OSError:
                pass

    def _migrate(self):
        for table, columns in MIGRATIONS.items():
            have = {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}
            for name, definition in columns.items():
                if name not in have:
                    self.db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")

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

    def set_mark(self, ip: str, label: str, watched: bool) -> bool:
        """Set the user's label and watchlist flag. False if the IP is not saved."""
        with self.lock:
            cur = self.db.execute("UPDATE addresses SET label=?, watched=? WHERE ip=?",
                                  (label, int(bool(watched)), ip))
            self.db.commit()
            return cur.rowcount > 0

    def marks(self) -> dict[str, tuple]:
        """ip -> (label, watched) for every address the user has marked."""
        with self.lock:
            rows = self.db.execute(
                "SELECT ip, label, watched FROM addresses"
                " WHERE label != '' OR watched = 1").fetchall()
        return {r[0]: (r[1], bool(r[2])) for r in rows}

    def known_ips(self) -> set[str]:
        with self.lock:
            return {r[0] for r in self.db.execute("SELECT ip FROM addresses")}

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
                  limit=200, offset=0, since=0.0) -> dict:
        """One page of the address book.

        scope: "" (all), "public", "local", "watched", or "new" (first seen
        at or after ``since``).
        """
        where, args = [], []
        if q:
            like = f"%{q.lower()}%"
            where.append("(ip LIKE ? OR lower(hostnames) LIKE ? OR lower(org) LIKE ?"
                         " OR lower(procs) LIKE ? OR lower(services) LIKE ?"
                         " OR lower(label) LIKE ?)")
            args += [like] * 6
        if scope == "public":
            where.append("scope = 'public'")
        elif scope == "local":
            where.append("scope != 'public'")
        elif scope == "watched":
            where.append("watched = 1")
        elif scope == "new":
            where.append("first_seen >= ?")
            args.append(float(since))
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
            grand, watched = self.db.execute(
                "SELECT COUNT(*), COALESCE(SUM(watched), 0) FROM addresses").fetchone()
        return {"total": total, "all": grand, "watched": watched,
                "countries": countries,
                "rows": [_addr(r) for r in rows]}

    def address(self, ip: str) -> dict | None:
        with self.lock:
            row = self.db.execute("SELECT * FROM addresses WHERE ip=?", (ip,)).fetchone()
            if row is None:
                return None
            calls = self.db.execute(
                "SELECT * FROM calls c WHERE ip=? ORDER BY started DESC LIMIT 300",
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
        """Totals and chart data for a time range, optionally for one interface."""
        now = time.time()
        with self.lock:
            since, step = self._range_window(rng, now)
            # WHERE clauses for the two tables the numbers come from
            bucket_where, bucket_args = "minute >= ?", [int(since)]
            call_where, call_args = "c.ended >= ?", [since]
            if iface:
                bucket_where += " AND iface = ?"
                bucket_args.append(iface)
                call_where += " AND c.iface = ?"
                call_args.append(iface)

            def by(column, limit=12):
                """Traffic grouped by one bucket column, biggest first."""
                return [list(r) for r in self.db.execute(
                    f"SELECT {column}, SUM(bytes_in), SUM(bytes_out),"
                    f" SUM(pkts_in + pkts_out) FROM buckets WHERE {bucket_where}"
                    f" GROUP BY {column} ORDER BY SUM(bytes_in + bytes_out) DESC,"
                    f" SUM(pkts_in + pkts_out) DESC LIMIT {int(limit)}", bucket_args)]

            series_rows = self.db.execute(
                f"SELECT (minute / {step}) * {step} AS t, SUM(bytes_in),"
                f" SUM(bytes_out), SUM(pkts_in + pkts_out) FROM buckets"
                f" WHERE {bucket_where} GROUP BY t ORDER BY t", bucket_args).fetchall()
            totals = self.db.execute(
                f"SELECT COALESCE(SUM(bytes_in),0), COALESCE(SUM(bytes_out),0),"
                f" COALESCE(SUM(pkts_in),0), COALESCE(SUM(pkts_out),0)"
                f" FROM buckets WHERE {bucket_where}", bucket_args).fetchone()
            calls, addresses = self.db.execute(
                f"SELECT COUNT(*), COUNT(DISTINCT c.ip) FROM calls c WHERE {call_where}",
                call_args).fetchone()
            new_addresses = self.db.execute(
                "SELECT COUNT(*) FROM addresses WHERE first_seen >= ?",
                (since,)).fetchone()[0]
            top_addresses = [dict(r) for r in self.db.execute(
                f"SELECT c.ip AS ip, SUM(c.bytes_in) AS bytes_in,"
                f" SUM(c.bytes_out) AS bytes_out, COUNT(*) AS calls,"
                f" a.country AS country, a.org AS org, a.hostnames AS hostnames,"
                f" a.scope AS scope, a.label AS label"
                f" FROM calls c LEFT JOIN addresses a ON a.ip = c.ip"
                f" WHERE {call_where} GROUP BY c.ip"
                f" ORDER BY SUM(c.bytes_in + c.bytes_out) DESC, COUNT(*) DESC"
                f" LIMIT 10", call_args)]
            countries = by("country", 250)
            services, transports = by("service"), by("transport", 8)
            procs, ifaces = by("proc"), by("iface")

        for a in top_addresses:
            try:
                a["hostnames"] = json.loads(a["hostnames"] or "[]")
            except ValueError:
                a["hostnames"] = []
        return {
            "range": rng, "since": since, "until": now, "step": step,
            "totals": {
                "bytes_in": totals[0], "bytes_out": totals[1],
                "pkts_in": totals[2], "pkts_out": totals[3],
                "calls": calls, "addresses": addresses,
                "new_addresses": new_addresses,
                # "" = local network, "ZZ" = unknown: neither is a country
                "countries": sum(1 for c in countries if c[0] not in ("", "ZZ")),
            },
            "countries": countries[:12], "services": services,
            "transports": transports, "procs": procs, "ifaces": ifaces,
            "addresses": top_addresses,
            "series": _fill_gaps(series_rows, since, now, step, rng == "all"),
        }

    def _range_window(self, rng: str, now: float) -> tuple[float, int]:
        """(start time, seconds per chart point) for a named range."""
        back, step = RANGES.get(rng, RANGES["24h"])
        if back is not None:
            return now - back, step
        first = self.db.execute("SELECT MIN(minute) FROM buckets").fetchone()[0]
        since = (first or now) - 1
        span = now - since
        if span <= 3 * 3600:
            step = 60
        elif span <= 3 * 86400:
            step = 3600
        return since, step


def _fill_gaps(rows, since, now, step, start_at_first_row) -> list[list]:
    """Add zero points for quiet periods so the time axis is continuous."""
    have = {int(r[0]): r for r in rows}
    t = (int(since) // step) * step
    if start_at_first_row and rows:
        t = int(rows[0][0])
    series = []
    while t <= int(now) and len(series) < 2000:
        r = have.get(t)
        series.append([t, r[1], r[2], r[3]] if r else [t, 0, 0, 0])
        t += step
    return series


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
    d["watched"] = bool(d.get("watched"))
    return d
