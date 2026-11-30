"""The engine: turns captured packets into rows, connections, saved addresses
and statistics.

Threads:
  capture thread  -> on_packet / on_connection   (hot path, in-memory only)
  flusher thread  -> every few seconds writes pending changes to SQLite
  HTTP threads    -> read the packet ring buffer and counters
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque

from . import geo
from .decode import decode

RING_SIZE = 20000          # packets kept in memory for the live view
RAW_PREVIEW = 512          # bytes of each packet kept in memory for the hex view
FLUSH_SECONDS = 3
RATE_HISTORY = 300         # seconds of live throughput history
UDP_IDLE = 60
TCP_IDLE = 300
TCP_CLOSED_IDLE = 5
PACKET_OUTGOING = 4
DEFAULT_SETTINGS = {"ignored_ifaces": ["lo"], "retention_days": 30}


class Flow:
    __slots__ = ("key", "ip", "started", "last", "iface", "transport", "service",
                 "lport", "rport", "initiator", "proc", "host", "bytes_in",
                 "bytes_out", "pkts_in", "pkts_out", "call_id", "dirty", "closing",
                 "cc")

    def __init__(self, key, ip, ts, iface, transport, lport, rport, initiator):
        self.key, self.ip, self.started, self.last = key, ip, ts, ts
        self.iface, self.transport, self.service = iface, transport, transport
        self.lport, self.rport, self.initiator = lport, rport, initiator
        self.proc = self.host = self.cc = ""
        self.bytes_in = self.bytes_out = self.pkts_in = self.pkts_out = 0
        self.call_id = None
        self.dirty = True
        self.closing = False


class AddrAcc:
    """Changes to one address since the last flush."""
    __slots__ = ("first_seen", "last_seen", "calls", "bytes_in", "bytes_out",
                 "pkts_in", "pkts_out", "hostnames", "ports", "services", "procs",
                 "ifaces")

    def __init__(self, ts):
        self.first_seen = self.last_seen = ts
        self.calls = self.bytes_in = self.bytes_out = 0
        self.pkts_in = self.pkts_out = 0
        self.hostnames, self.ports, self.services = {}, {}, {}
        self.procs, self.ifaces = {}, {}


class Engine:
    def __init__(self, store, monitor, own_port: int = 0):
        self.store, self.monitor, self.own_port = store, monitor, own_port
        self.lock = threading.Lock()
        self.ring: deque = deque(maxlen=RING_SIZE)
        self.seq = 0
        self.flows: dict[tuple, Flow] = {}
        self.hosts: OrderedDict[str, str] = OrderedDict()   # ip -> hostname
        self.addr_acc: dict[str, AddrAcc] = {}
        self.bucket_acc: dict[tuple, list] = {}
        self.new_flows: list[Flow] = []
        self.paused = False
        self.started_at = time.time()
        self.totals = {"bytes_in": 0, "bytes_out": 0, "pkts_in": 0, "pkts_out": 0,
                       "ignored": 0}
        self.session_ips: set[str] = set()
        self.rates: deque = deque(maxlen=RATE_HISTORY)      # [sec, in, out, pkts]
        self._cur_sec = [int(time.time()), 0, 0, 0]
        settings = dict(DEFAULT_SETTINGS)
        settings.update(store.get_meta("settings", {}) or {})
        self.settings = settings
        self.ignored = set(settings["ignored_ifaces"])
        self._stop_evt = threading.Event()
        self._flush_lock = threading.Lock()
        self._flusher = threading.Thread(target=self._flush_loop, daemon=True,
                                         name="flusher")
        geo.load()

    def start(self):
        self._flusher.start()

    def stop(self):
        self._stop_evt.set()
        if self._flusher.is_alive():
            self._flusher.join(timeout=5)
        self.flush(final=True)

    # -- settings -------------------------------------------------------
    def update_settings(self, changes: dict):
        if "ignored_ifaces" in changes:
            self.settings["ignored_ifaces"] = sorted(
                {str(x)[:32] for x in changes["ignored_ifaces"]})
            self.ignored = set(self.settings["ignored_ifaces"])
        if "retention_days" in changes:
            self.settings["retention_days"] = max(0, min(int(changes["retention_days"]), 3650))
        self.store.set_meta("settings", self.settings)

    # -- hot path -------------------------------------------------------
    def on_packet(self, ts, ifname, pkttype, ethertype, data, wire_len):
        p = decode(ethertype, data, wire_len)
        if p is None:
            return
        src, dst = p["src"], p["dst"]
        local_ips = self.monitor.local_ips
        if not ifname:
            ifname = local_ips.get(src) or local_ips.get(dst) or "any"
        if p["dns"]:
            self._learn(p["dns"])
        is_lo = ifname == "lo"
        if is_lo:
            own = self.own_port
            if own and (p["sport"] == own or p["dport"] == own):
                return                       # our own UI talking to itself
            if pkttype == PACKET_OUTGOING:
                return                       # loopback duplicates
        if self.paused:
            return
        if ifname in self.ignored:
            self.totals["ignored"] += 1
            return
        if is_lo or (src in local_ips and dst in local_ips):
            direction = "local"
        elif pkttype == PACKET_OUTGOING:
            direction = "out"
        else:
            direction = "in"
        self._record(ts, ifname, direction, p, data)

    def on_connection(self, ts, transport, lip, lport, rip, rport, existing=False,
                      closed=False):
        """Limited mode: a connection appeared in (or left) the kernel table."""
        if self.paused:
            return
        if lport == self.own_port or rport == self.own_port:
            if rip in ("127.0.0.1", "::1"):
                return
        local_ips = self.monitor.local_ips
        ifname = local_ips.get(lip) or ("lo" if rip in local_ips else "any")
        if ifname in self.ignored:
            return
        key = (transport, lip, lport, rip, rport)
        if closed:
            flow = self.flows.get(key)
            if flow:
                flow.closing, flow.last, flow.dirty = True, ts, True
            return
        from .decode import TCP_SERVICES, UDP_SERVICES
        table = TCP_SERVICES if transport == "TCP" else UDP_SERVICES
        p = {"src": lip, "dst": rip, "sport": lport, "dport": rport,
             "transport": transport, "len": 0, "flags": 0, "host": "", "dns": None,
             "service": table.get(rport) or table.get(lport) or transport,
             "info": "Connection already open" if existing else "Connection opened"}
        direction = "local" if rip in local_ips else "out"
        self._record(ts, ifname, direction, p, b"")

    def _learn(self, answers):
        hosts = self.hosts
        for name, ip in answers:
            hosts[ip] = name
            hosts.move_to_end(ip)
        while len(hosts) > 50000:
            hosts.popitem(last=False)

    def _record(self, ts, ifname, direction, p, data):
        transport, length = p["transport"], p["len"]
        if direction == "in":
            lip, lport, rip, rport = p["dst"], p["dport"], p["src"], p["sport"]
        else:
            lip, lport, rip, rport = p["src"], p["sport"], p["dst"], p["dport"]
        outgoing = direction != "in"
        key = (transport, lip, lport, rip, rport)
        with self.lock:
            flow = self.flows.get(key)
            if flow is None and direction == "local":
                rkey = (transport, rip, rport, lip, lport)
                flow = self.flows.get(rkey)
                if flow is not None:
                    outgoing = False
                    lip, lport, rip, rport = rip, rport, lip, lport
            if flow is None:
                flow = Flow(key, rip, ts, ifname, transport, lport, rport,
                            "out" if outgoing else "in")
                g = geo.lookup(rip)
                flow.cc = g["country"] or ("ZZ" if g["scope"] == "public" else "")
                self.flows[key] = flow
                self.new_flows.append(flow)
                self.session_ips.add(rip)
                self._acc(rip, ts).calls += 1
            flow.last = ts
            flow.dirty = True
            if p["service"] != transport or flow.service == transport:
                flow.service = p["service"]
            if not flow.proc and lport:
                flow.proc = self.monitor.port_procs.get((transport, lport), "")
            host = p["host"] or self.hosts.get(rip, "")
            if host and host != flow.host:
                flow.host = host
            if p["flags"] & 0x05:                 # FIN or RST
                flow.closing = True
            acc = self._acc(rip, ts)
            acc.last_seen = ts
            if outgoing:
                flow.bytes_out += length
                flow.pkts_out += 1
                acc.bytes_out += length
                acc.pkts_out += 1
            else:
                flow.bytes_in += length
                flow.pkts_in += 1
                acc.bytes_in += length
                acc.pkts_in += 1
            if flow.host:
                acc.hostnames[flow.host] = 1
            if rport:
                acc.ports[rport] = 1
            acc.services[flow.service] = 1
            acc.ifaces[ifname] = 1
            if flow.proc:
                acc.procs[flow.proc] = 1
            # per-minute statistics bucket
            bkey = (int(ts) // 60 * 60, ifname, transport, flow.service, flow.cc,
                    flow.proc)
            b = self.bucket_acc.get(bkey)
            if b is None:
                b = self.bucket_acc[bkey] = [0, 0, 0, 0]
            totals = self.totals
            if outgoing:
                b[1] += length
                b[3] += 1
                totals["bytes_out"] += length
                totals["pkts_out"] += 1
            else:
                b[0] += length
                b[2] += 1
                totals["bytes_in"] += length
                totals["pkts_in"] += 1
            # live per-second throughput
            cur = self._cur_sec
            sec = int(ts)
            if sec != cur[0]:
                self._roll(sec)
                cur = self._cur_sec
            cur[1 if not outgoing else 2] += length
            cur[3] += 1
            self.seq += 1
            row = {
                "id": self.seq, "ts": ts, "if": ifname, "dir": direction,
                "src": p["src"], "sp": p["sport"], "dst": p["dst"], "dp": p["dport"],
                "tr": transport, "svc": flow.service, "len": length,
                "info": p["info"], "proc": flow.proc, "rip": flow.ip,
                "cc": flow.cc, "host": flow.host,
            }
            self.ring.append((row, bytes(data[:RAW_PREVIEW])))

    def _acc(self, ip, ts) -> AddrAcc:
        acc = self.addr_acc.get(ip)
        if acc is None:
            acc = self.addr_acc[ip] = AddrAcc(ts)
        return acc

    def _roll(self, sec):
        """Close the current one-second bucket; fill silent seconds with zeros."""
        cur = self._cur_sec
        if sec <= cur[0]:
            return
        self.rates.append(cur)
        gap = min(sec - cur[0] - 1, RATE_HISTORY)
        for i in range(gap):
            self.rates.append([sec - gap + i, 0, 0, 0])
        self._cur_sec = [sec, 0, 0, 0]

    # -- reads ------------------------------------------------------------
    def packets_after(self, cursor: int, limit: int = 500):
        """Rows newer than cursor. Returns (rows, new_cursor, skipped)."""
        with self.lock:
            if not self.ring or self.ring[-1][0]["id"] <= cursor:
                return [], cursor, 0
            last = self.ring[-1][0]["id"]
            first = self.ring[0][0]["id"]
            want_from = max(cursor + 1, first)
            available = last - want_from + 1
            take = min(available, limit)
            start_index = len(self.ring) - take
            rows = [self.ring[i][0] for i in range(start_index, len(self.ring))]
            return rows, last, (last - cursor) - take

    def packet(self, pid: int):
        with self.lock:
            if not self.ring:
                return None
            idx = pid - self.ring[0][0]["id"]
            if 0 <= idx < len(self.ring):
                row, raw = self.ring[idx]
                return dict(row), raw
        return None

    def live(self) -> dict:
        with self.lock:
            self._roll(int(time.time()))
            return {
                "rates": [list(r) for r in self.rates],
                "totals": dict(self.totals),
                "flows": len(self.flows),
                "addresses": len(self.session_ips),
                "buffered": len(self.ring),
                "paused": self.paused,
                "started": self.started_at,
            }

    def tick(self) -> dict:
        with self.lock:
            self._roll(int(time.time()))
            last = self.rates[-1] if self.rates else [int(time.time()), 0, 0, 0]
            return {
                "rate": list(last), "totals": dict(self.totals),
                "flows": len(self.flows), "addresses": len(self.session_ips),
                "paused": self.paused,
            }

    def clear_live(self):
        with self.lock:
            self.ring.clear()

    def clear_saved(self):
        self.flush()
        with self.lock:
            self.flows.clear()
            self.new_flows.clear()
            self.addr_acc.clear()
            self.bucket_acc.clear()
            self.session_ips.clear()
            self.ring.clear()
        self.store.clear()

    # -- persistence ----------------------------------------------------
    def _flush_loop(self):
        last_prune = 0.0
        while not self._stop_evt.wait(FLUSH_SECONDS):
            try:
                self.flush()
                if time.time() - last_prune > 3600:
                    last_prune = time.time()
                    self.store.prune(self.settings.get("retention_days", 30))
            except Exception as exc:  # noqa: BLE001 - keep capturing
                print(f"network-inspector: flush failed: {exc!r}")

    def flush(self, final: bool = False):
        with self._flush_lock:
            self._flush()

    def _flush(self):
        now = time.time()
        with self.lock:
            addr_acc, self.addr_acc = self.addr_acc, {}
            buckets, self.bucket_acc = self.bucket_acc, {}
            new_flows, self.new_flows = self.new_flows, []
            new_ids = {id(f) for f in new_flows}
            updates = []
            for key, f in list(self.flows.items()):
                idle = now - f.last
                limit = (TCP_CLOSED_IDLE if f.closing else
                         TCP_IDLE if f.transport == "TCP" else UDP_IDLE)
                if f.dirty and f.call_id is not None and id(f) not in new_ids:
                    updates.append((f.last, f.service, f.proc, f.host, f.bytes_in,
                                    f.bytes_out, f.pkts_in, f.pkts_out, f.call_id))
                f.dirty = False
                if idle > limit:
                    del self.flows[key]
            new_calls = [(f.ip, f.started, f.last, f.iface, f.transport, f.service,
                          f.lport, f.rport, f.initiator, f.proc, f.host, f.bytes_in,
                          f.bytes_out, f.pkts_in, f.pkts_out) for f in new_flows]
        addr_updates = []
        for ip, a in addr_acc.items():
            g = geo.lookup(ip)
            addr_updates.append({
                "ip": ip, "version": 6 if ":" in ip else 4, "scope": g["scope"],
                "country": g["country"], "asn": g["asn"], "org": g["org"],
                "hostnames": list(a.hostnames), "ports": list(a.ports),
                "services": list(a.services), "procs": list(a.procs),
                "ifaces": list(a.ifaces), "first_seen": a.first_seen,
                "last_seen": a.last_seen, "calls": a.calls, "bytes_in": a.bytes_in,
                "bytes_out": a.bytes_out, "pkts_in": a.pkts_in,
                "pkts_out": a.pkts_out,
            })
        if not (addr_updates or new_calls or updates or buckets):
            return
        ids = self.store.flush(addr_updates, new_calls, updates, buckets)
        for f, call_id in zip(new_flows, ids):
            f.call_id = call_id
