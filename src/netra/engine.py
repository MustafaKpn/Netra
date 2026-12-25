"""The engine: turns captured packets into rows, connections, saved addresses
and statistics.

Vocabulary used throughout this file
------------------------------------
packet      one captured network packet, already decoded by ``decode.py``
row         the small dict describing one packet that the UI lists
flow        one connection: all packets between a local port and a remote
            address/port. Saved to the database as one "call".
address     a unique remote IP. Everything learned about it is saved.
bucket      one minute of traffic totals, used for the statistics charts
accumulator changes collected in memory since the last save to disk

Threads
-------
capture thread  calls ``on_packet`` / ``on_connection``. This is the hot path:
                it only touches memory, never the disk.
flusher thread  every few seconds writes the accumulators to SQLite.
HTTP threads    read the row buffer, the flow table and the counters.

One lock (``self.lock``) protects all in-memory state.
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque

from . import geo
from .decode import TCP_SERVICES, UDP_SERVICES, decode

RING_SIZE = 20000          # rows kept in memory for the live view
RAW_PREVIEW = 512          # bytes of each packet kept in memory for the hex view
FLUSH_SECONDS = 3          # how often accumulators are written to disk
RATE_HISTORY = 300         # seconds of live speed history
MAX_HOSTNAMES = 50000      # size of the ip -> name cache

# A flow is considered finished after this many silent seconds.
UDP_IDLE = 60
TCP_IDLE = 300
TCP_CLOSED_IDLE = 5        # after FIN/RST was seen

PACKET_OUTGOING = 4        # Linux "pkttype" value for packets we sent
TCP_FIN_OR_RST = 0x05
DEFAULT_SETTINGS = {"ignored_ifaces": ["lo"], "retention_days": 30}


class Flow:
    """One connection between this computer and a remote address."""

    __slots__ = ("id", "key", "ip", "started", "last", "iface", "transport",
                 "service", "lport", "rport", "initiator", "proc", "host", "cc",
                 "bytes_in", "bytes_out", "pkts_in", "pkts_out", "call_id",
                 "dirty", "closing", "new", "lab")

    def __init__(self, flow_id, key, ip, ts, iface, transport, lport, rport,
                 initiator):
        self.id, self.key, self.ip = flow_id, key, ip
        self.started = self.last = ts
        self.iface, self.transport, self.service = iface, transport, transport
        self.lport, self.rport, self.initiator = lport, rport, initiator
        self.proc = self.host = self.cc = ""
        self.bytes_in = self.bytes_out = self.pkts_in = self.pkts_out = 0
        self.call_id = None      # database row id, set after the first save
        self.dirty = True        # has unsaved changes
        self.closing = False     # FIN/RST seen, or the connection left the table
        self.new = False         # the address had never been seen before
        self.lab = 0             # run number of a lesson scenario: never saved

    def idle_limit(self) -> int:
        if self.closing:
            return TCP_CLOSED_IDLE
        return TCP_IDLE if self.transport == "TCP" else UDP_IDLE

    def as_dict(self, now: float, mark=("", False)) -> dict:
        return {
            "id": self.id, "ip": self.ip, "host": self.host, "cc": self.cc,
            "tr": self.transport, "svc": self.service, "lport": self.lport,
            "rport": self.rport, "proc": self.proc, "if": self.iface,
            "started": self.started, "last": self.last,
            "bytes_in": self.bytes_in, "bytes_out": self.bytes_out,
            "pkts_in": self.pkts_in, "pkts_out": self.pkts_out,
            "initiator": self.initiator, "new": self.new,
            "active": not self.closing and now - self.last < 15,
            "label": mark[0], "watched": bool(mark[1]),
        }


class AddressChanges:
    """What changed for one address since the last save."""

    __slots__ = ("first_seen", "last_seen", "calls", "bytes_in", "bytes_out",
                 "pkts_in", "pkts_out", "hostnames", "ports", "services", "procs",
                 "ifaces")

    def __init__(self, ts):
        self.first_seen = self.last_seen = ts
        self.calls = self.bytes_in = self.bytes_out = 0
        self.pkts_in = self.pkts_out = 0
        # dicts are used as ordered sets
        self.hostnames, self.ports, self.services = {}, {}, {}
        self.procs, self.ifaces = {}, {}


class Engine:
    def __init__(self, store, monitor, own_port: int = 0):
        self.store, self.monitor, self.own_port = store, monitor, own_port
        self.lock = threading.Lock()

        # live view
        self.ring: deque = deque(maxlen=RING_SIZE)     # (row, raw bytes)
        self.seq = 0                                    # id of the newest row
        self.paused = False
        self.started_at = time.time()

        # connections and what we know about addresses
        self.flows: dict[tuple, Flow] = {}
        self.flow_seq = 0
        self.hosts: OrderedDict[str, str] = OrderedDict()     # ip -> hostname
        self.known_ips: set[str] = store.known_ips()          # saved before
        self.new_ips: set[str] = set()                        # first seen now
        self.session_ips: set[str] = set()
        self.marks: dict[str, tuple] = store.marks()          # ip -> (label, watched)

        # accumulators, emptied by flush()
        self.addr_acc: dict[str, AddressChanges] = {}
        self.bucket_acc: dict[tuple, list] = {}
        self.new_flows: list[Flow] = []

        # counters
        self.totals = {"bytes_in": 0, "bytes_out": 0, "pkts_in": 0, "pkts_out": 0,
                       "ignored": 0}
        self.rates: deque = deque(maxlen=RATE_HISTORY)   # [second, in, out, packets]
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
        self.flush()
        self.save_speeds()

    # ------------------------------------------------------------ settings
    def update_settings(self, changes: dict):
        if "ignored_ifaces" in changes:
            self.settings["ignored_ifaces"] = sorted(
                {str(x)[:32] for x in changes["ignored_ifaces"]})
            self.ignored = set(self.settings["ignored_ifaces"])
        if "retention_days" in changes:
            days = int(changes["retention_days"])
            self.settings["retention_days"] = max(0, min(days, 3650))
        self.store.set_meta("settings", self.settings)

    def set_mark(self, ip: str, label: str, watched: bool) -> bool:
        """Give an address a label and/or put it on the watchlist."""
        label = " ".join(str(label).split())[:80]
        if not self.store.set_mark(ip, label, watched):
            return False
        with self.lock:
            if label or watched:
                self.marks[ip] = (label, bool(watched))
            else:
                self.marks.pop(ip, None)
        return True

    # ------------------------------------------------------------ capture input
    def on_packet(self, ts, ifname, pkttype, ethertype, data, wire_len,
                  link=b"", lab=False):
        """Called by the capture backend for every packet.

        ``link`` is the sender's hardware (MAC) address when the capture
        knows it. ``lab`` is the run number of a lesson scenario, for
        practice traffic: it is shown in the live list but never counted or
        saved.
        """
        if lab:
            return self._on_lab_packet(ts, ifname, pkttype, ethertype, data,
                                       wire_len, link, int(lab))
        packet = decode(ethertype, data, wire_len)
        if packet is None:
            return
        src, dst = packet["src"], packet["dst"]
        local_ips = self.monitor.local_ips
        if not ifname:
            ifname = local_ips.get(src) or local_ips.get(dst) or "any"
        if packet["dns"]:
            self._learn_hostnames(packet["dns"])    # even on ignored interfaces

        on_loopback = ifname == "lo"
        if on_loopback:
            own = self.own_port
            if own and own in (packet["sport"], packet["dport"]):
                return                       # our own UI talking to itself
            if pkttype == PACKET_OUTGOING:
                return                       # loopback delivers packets twice
        if self.paused:
            return
        if ifname in self.ignored:
            self.totals["ignored"] += 1
            return

        if on_loopback or (src in local_ips and dst in local_ips):
            direction = "local"
        elif pkttype == PACKET_OUTGOING:
            direction = "out"
        else:
            direction = "in"
        self._record(ts, ifname, direction, packet, data,
                     (ethertype, pkttype, bytes(link)))

    def _on_lab_packet(self, ts, ifname, pkttype, ethertype, data, wire_len, link,
                       run):
        packet = decode(ethertype, data, wire_len)
        if packet is None:
            return
        direction = "out" if pkttype == PACKET_OUTGOING else "in"
        self._record(ts, ifname, direction, packet, data,
                     (ethertype, pkttype, bytes(link)), lab=run)

    def on_connection(self, ts, transport, lip, lport, rip, rport, existing=False,
                      closed=False):
        """Limited mode: a connection appeared in (or left) the kernel's table."""
        if self.paused:
            return
        if self.own_port in (lport, rport) and rip in ("127.0.0.1", "::1"):
            return
        local_ips = self.monitor.local_ips
        ifname = local_ips.get(lip) or ("lo" if rip in local_ips else "any")
        if ifname in self.ignored:
            return
        if closed:
            flow = self.flows.get((transport, lip, lport, rip, rport))
            if flow:
                flow.closing, flow.last, flow.dirty = True, ts, True
            return
        services = TCP_SERVICES if transport == "TCP" else UDP_SERVICES
        packet = {
            "src": lip, "dst": rip, "sport": lport, "dport": rport,
            "transport": transport, "len": 0, "flags": 0, "host": "", "dns": None,
            "service": services.get(rport) or services.get(lport) or transport,
            "info": "Connection already open" if existing else "Connection opened",
        }
        direction = "local" if rip in local_ips else "out"
        self._record(ts, ifname, direction, packet, b"", None)

    def _learn_hostnames(self, answers):
        """Remember ip -> name from DNS answers so rows can show names."""
        hosts = self.hosts
        for name, ip in answers:
            hosts[ip] = name
            hosts.move_to_end(ip)
        while len(hosts) > MAX_HOSTNAMES:
            hosts.popitem(last=False)

    # ------------------------------------------------------------ recording
    def _record(self, ts, ifname, direction, packet, data, frame, lab=0):
        """Account for one packet everywhere it matters."""
        transport, length = packet["transport"], packet["len"]
        if direction == "in":
            local = (packet["dst"], packet["dport"])
            remote = (packet["src"], packet["sport"])
        else:
            local = (packet["src"], packet["sport"])
            remote = (packet["dst"], packet["dport"])

        with self.lock:
            flow, outgoing = self._flow_for(ts, ifname, direction, transport,
                                            local, remote, lab)
            flow.lab = lab
            self._update_flow(flow, ts, packet, outgoing, length)
            if not lab:                 # practice traffic is never counted
                self._update_address(flow, ts, ifname, outgoing, length)
                self._update_bucket(flow, ts, ifname, outgoing, length)
                self._update_speed(ts, outgoing, length)
            self._append_row(flow, ts, ifname, direction, packet, data, frame)

    def _flow_for(self, ts, ifname, direction, transport, local, remote,
                  lab=False):
        """Find the flow this packet belongs to, creating it if needed.

        Returns (flow, outgoing). ``outgoing`` is True when the packet travels
        from the flow's local side to its remote side.
        """
        outgoing = direction != "in"
        key = (transport, *local, *remote)
        flow = self.flows.get(key)
        if flow is None and direction == "local":
            # Both ends are on this computer: the reply has the ends swapped.
            flow = self.flows.get((transport, *remote, *local))
            if flow is not None:
                return flow, False
        if flow is not None:
            return flow, outgoing

        ip = remote[0]
        self.flow_seq += 1
        flow = Flow(self.flow_seq, key, ip, ts, ifname, transport, local[1],
                    remote[1], "out" if outgoing else "in")
        if lab:
            self.flows[key] = flow
            return flow, outgoing
        where = geo.lookup(ip)
        # "ZZ" = on the internet but country unknown; "" = not on the internet
        flow.cc = where["country"] or ("ZZ" if where["scope"] == "public" else "")
        if ip not in self.known_ips:
            self.known_ips.add(ip)
            self.new_ips.add(ip)
        flow.new = ip in self.new_ips
        self.flows[key] = flow
        self.new_flows.append(flow)
        self.session_ips.add(ip)
        self._changes_for(ip, ts).calls += 1
        return flow, outgoing

    def _update_flow(self, flow, ts, packet, outgoing, length):
        flow.last = ts
        flow.dirty = True
        # prefer a specific protocol name (HTTP, TLS...) over plain TCP/UDP
        if packet["service"] != flow.transport or flow.service == flow.transport:
            flow.service = packet["service"]
        if not flow.proc and flow.lport:
            flow.proc = self.monitor.port_procs.get((flow.transport, flow.lport), "")
        host = packet["host"] or self.hosts.get(flow.ip, "")
        if host:
            flow.host = host
        if packet["flags"] & TCP_FIN_OR_RST:
            flow.closing = True
        if outgoing:
            flow.bytes_out += length
            flow.pkts_out += 1
        else:
            flow.bytes_in += length
            flow.pkts_in += 1

    def _update_address(self, flow, ts, ifname, outgoing, length):
        acc = self._changes_for(flow.ip, ts)
        acc.last_seen = ts
        if outgoing:
            acc.bytes_out += length
            acc.pkts_out += 1
        else:
            acc.bytes_in += length
            acc.pkts_in += 1
        if flow.host:
            acc.hostnames[flow.host] = 1
        if flow.rport:
            acc.ports[flow.rport] = 1
        acc.services[flow.service] = 1
        acc.ifaces[ifname] = 1
        if flow.proc:
            acc.procs[flow.proc] = 1

    def _update_bucket(self, flow, ts, ifname, outgoing, length):
        key = (int(ts) // 60 * 60, ifname, flow.transport, flow.service, flow.cc,
               flow.proc)
        bucket = self.bucket_acc.get(key)
        if bucket is None:
            bucket = self.bucket_acc[key] = [0, 0, 0, 0]   # in, out, pkts in, pkts out
        totals = self.totals
        if outgoing:
            bucket[1] += length
            bucket[3] += 1
            totals["bytes_out"] += length
            totals["pkts_out"] += 1
        else:
            bucket[0] += length
            bucket[2] += 1
            totals["bytes_in"] += length
            totals["pkts_in"] += 1

    def _update_speed(self, ts, outgoing, length):
        second = int(ts)
        if second != self._cur_sec[0]:
            self._roll_second(second)
        current = self._cur_sec
        current[2 if outgoing else 1] += length
        current[3] += 1

    def _append_row(self, flow, ts, ifname, direction, packet, data, frame):
        self.seq += 1
        row = {
            "id": self.seq, "ts": ts, "if": ifname, "dir": direction,
            "src": packet["src"], "sp": packet["sport"],
            "dst": packet["dst"], "dp": packet["dport"],
            "tr": flow.transport, "svc": flow.service, "len": packet["len"],
            "info": packet["info"], "proc": flow.proc, "rip": flow.ip,
            "cc": flow.cc, "host": flow.host, "flow": flow.id,
        }
        if flow.new:
            row["new"] = 1
        if flow.lab:
            row["lab"] = flow.lab
        mark = self.marks.get(flow.ip)
        if mark:
            row["label"], row["watched"] = mark[0], int(mark[1])
        self.ring.append((row, bytes(data[:RAW_PREVIEW]), frame))

    def _changes_for(self, ip, ts) -> AddressChanges:
        acc = self.addr_acc.get(ip)
        if acc is None:
            acc = self.addr_acc[ip] = AddressChanges(ts)
        return acc

    def _roll_second(self, second):
        """Close the current one-second total; fill silent seconds with zeros."""
        current = self._cur_sec
        if second <= current[0]:
            return
        self.rates.append(current)
        gap = min(second - current[0] - 1, RATE_HISTORY)
        for i in range(gap):
            self.rates.append([second - gap + i, 0, 0, 0])
        self._cur_sec = [second, 0, 0, 0]

    # ------------------------------------------------------------ reads
    def packets_after(self, cursor: int, limit: int = 500):
        """Rows newer than ``cursor``.

        Returns (rows, new_cursor, skipped). When more than ``limit`` rows are
        waiting only the newest are returned and ``skipped`` says how many
        were left out, so a busy network cannot flood the browser.
        """
        with self.lock:
            if not self.ring or self.ring[-1][0]["id"] <= cursor:
                return [], cursor, 0
            newest = self.ring[-1][0]["id"]
            oldest = self.ring[0][0]["id"]
            waiting = newest - max(cursor + 1, oldest) + 1
            take = min(waiting, limit)
            start = len(self.ring) - take
            rows = [self.ring[i][0] for i in range(start, len(self.ring))]
            return rows, newest, (newest - cursor) - take

    def packet(self, row_id: int):
        """One row, the first bytes of its packet, and its frame facts.

        The frame facts are (ethertype, packet type, sender MAC), or None in
        limited mode. Returns None if the packet has left memory.
        """
        with self.lock:
            if not self.ring:
                return None
            index = row_id - self.ring[0][0]["id"]
            if 0 <= index < len(self.ring):
                row, raw, frame = self.ring[index]
                return dict(row), raw, frame
        return None

    def flows_snapshot(self, limit: int = 500) -> list[dict]:
        """Current connections, most recently active first."""
        now = time.time()
        with self.lock:
            flows = sorted(self.flows.values(), key=lambda f: f.last, reverse=True)
            no_mark = ("", False)
            return [f.as_dict(now, self.marks.get(f.ip, no_mark))
                    for f in flows[:limit]]

    def _counters(self) -> dict:
        return {
            "totals": dict(self.totals), "flows": len(self.flows),
            "addresses": len(self.session_ips), "new_addresses": len(self.new_ips),
            "paused": self.paused,
        }

    def live(self) -> dict:
        """Everything the UI needs when it first loads."""
        with self.lock:
            self._roll_second(int(time.time()))
            return {**self._counters(), "rates": [list(r) for r in self.rates],
                    "buffered": len(self.ring), "started": self.started_at}

    def tick(self) -> dict:
        """The once-a-second update sent to the UI."""
        with self.lock:
            now = int(time.time())
            self._roll_second(now)
            last = self.rates[-1] if self.rates else [now, 0, 0, 0]
            return {**self._counters(), "rate": list(last)}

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
            self.known_ips.clear()
            self.new_ips.clear()
            self.marks.clear()
            self.ring.clear()
        self.store.clear()

    # ------------------------------------------------------------ persistence
    def _flush_loop(self):
        last_prune = 0.0
        while not self._stop_evt.wait(FLUSH_SECONDS):
            try:
                self.flush()
                self.save_speeds(time.time())
                if time.time() - last_prune > 3600:
                    last_prune = time.time()
                    self.store.prune(self.settings.get("retention_days", 30))
                    self.store.compact_speeds()
            except Exception as exc:  # noqa: BLE001 - keep capturing
                print(f"netra: saving failed: {exc!r}")

    def save_speeds(self, now: float | None = None):
        """Save the interface speed readings of finished minutes (all, if now is None).

        Interfaces the user chose not to record are left out here too.
        """
        log = getattr(self.monitor, "speeds", None)
        if log is None:
            return
        self.store.add_speeds([r for r in log.take(now) if r[1] not in self.ignored])

    def flush(self):
        """Write everything collected since the last flush to the database."""
        with self._flush_lock:
            addr_acc, new_flows, call_updates, buckets = self._take_pending()
            if not (addr_acc or new_flows or call_updates or buckets):
                return
            new_calls = [(f.ip, f.started, f.last, f.iface, f.transport, f.service,
                          f.lport, f.rport, f.initiator, f.proc, f.host, f.bytes_in,
                          f.bytes_out, f.pkts_in, f.pkts_out) for f in new_flows]
            ids = self.store.flush(self._address_rows(addr_acc), new_calls,
                                   call_updates, buckets)
            for flow, call_id in zip(new_flows, ids):
                flow.call_id = call_id

    def _take_pending(self):
        """Swap out the accumulators and drop finished flows (under the lock)."""
        now = time.time()
        with self.lock:
            addr_acc, self.addr_acc = self.addr_acc, {}
            buckets, self.bucket_acc = self.bucket_acc, {}
            new_flows, self.new_flows = self.new_flows, []
            call_updates = []
            for key, flow in list(self.flows.items()):
                if flow.dirty and flow.call_id is not None:
                    call_updates.append((
                        flow.last, flow.service, flow.proc, flow.host,
                        flow.bytes_in, flow.bytes_out, flow.pkts_in, flow.pkts_out,
                        flow.call_id))
                flow.dirty = False
                if now - flow.last > flow.idle_limit():
                    del self.flows[key]
        return addr_acc, new_flows, call_updates, buckets

    @staticmethod
    def _address_rows(addr_acc) -> list[dict]:
        rows = []
        for ip, acc in addr_acc.items():
            where = geo.lookup(ip)
            rows.append({
                "ip": ip, "version": 6 if ":" in ip else 4, "scope": where["scope"],
                "country": where["country"], "asn": where["asn"], "org": where["org"],
                "hostnames": list(acc.hostnames), "ports": list(acc.ports),
                "services": list(acc.services), "procs": list(acc.procs),
                "ifaces": list(acc.ifaces), "first_seen": acc.first_seen,
                "last_seen": acc.last_seen, "calls": acc.calls,
                "bytes_in": acc.bytes_in, "bytes_out": acc.bytes_out,
                "pkts_in": acc.pkts_in, "pkts_out": acc.pkts_out,
            })
        return rows
