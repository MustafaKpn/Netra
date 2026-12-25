"""Unit tests. Run with:  python3 -m unittest discover -s tests -v

Everything here is synthetic: hand-built packets using documentation address
ranges and example.com. No real capture data is used.
"""
import io
import random
import socket
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netra import geo  # noqa: E402
from netra.capture import PcapStreamBackend  # noqa: E402
from netra.decode import decode  # noqa: E402
from netra.engine import Engine  # noqa: E402
from netra.store import Store  # noqa: E402

LOCAL, REMOTE = "192.168.1.10", "8.8.8.8"


def ip4(src, dst, proto, payload):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, proto,
                       0, socket.inet_aton(src), socket.inet_aton(dst))
    return head + payload


def tcp(sport, dport, flags=0x18, payload=b""):
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 65535, 0, 0) + payload


def udp(sport, dport, payload=b""):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def dns_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def dns_response(name, ip):
    q = dns_name(name) + struct.pack("!HH", 1, 1)
    a = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    return struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + q + a


def client_hello(host):
    name = host.encode()
    sni = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    ext = struct.pack("!HH", 0, len(sni)) + sni
    body = (b"\x03\x03" + b"\0" * 32 + b"\0" + struct.pack("!H", 2) + b"\x13\x01"
            + b"\x01\0" + struct.pack("!H", len(ext)) + ext)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


class FakeMonitor:
    local_ips = {LOCAL: "eth0", "127.0.0.1": "lo"}
    port_procs = {("TCP", 50000): "testapp"}


class DecodeTests(unittest.TestCase):
    def test_tcp_syn(self):
        p = decode(0x0800, ip4(LOCAL, REMOTE, 6, tcp(50000, 443, 0x02)))
        self.assertEqual((p["src"], p["dst"], p["sport"], p["dport"]),
                         (LOCAL, REMOTE, 50000, 443))
        self.assertEqual((p["transport"], p["service"], p["info"]),
                         ("TCP", "HTTPS", "[SYN]"))

    def test_tls_sni(self):
        p = decode(0x0800, ip4(LOCAL, REMOTE, 6,
                               tcp(50000, 443, 0x18, client_hello("example.com"))))
        self.assertEqual(p["host"], "example.com")
        self.assertIn("Client Hello", p["info"])

    def test_http_request_and_host(self):
        req = b"GET /index.html HTTP/1.1\r\nHost: Example.com\r\n\r\n"
        p = decode(0x0800, ip4(LOCAL, REMOTE, 6, tcp(50000, 8000, 0x18, req)))
        self.assertEqual((p["service"], p["host"], p["info"]),
                         ("HTTP", "example.com", "GET /index.html"))

    def test_dns_answer(self):
        p = decode(0x0800, ip4(REMOTE, LOCAL, 17,
                               udp(53, 40000, dns_response("example.com", "203.0.113.7"))))
        self.assertEqual(p["service"], "DNS")
        self.assertEqual(p["dns"], [("example.com", "203.0.113.7")])

    def test_ipv6_udp_quic(self):
        src = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
        dst = socket.inet_pton(socket.AF_INET6, "2001:db8::2")
        seg = udp(50000, 443, b"\xc0" + b"\0" * 20)
        pkt = struct.pack("!IHBB", 6 << 28, len(seg), 17, 64) + src + dst + seg
        p = decode(0x86DD, pkt)
        self.assertEqual((p["src"], p["service"], p["info"]),
                         ("2001:db8::1", "QUIC", "QUIC handshake"))

    def test_truncated_and_corrupt_packets_never_raise(self):
        rnd = random.Random(7)
        good = ip4(LOCAL, REMOTE, 6, tcp(50000, 443, 0x18, client_hello("example.com")))
        dns = ip4(REMOTE, LOCAL, 17,
                  udp(53, 40000, dns_response("example.com", "203.0.113.7")))
        for base in (good, dns):
            for cut in range(len(base)):
                decode(0x0800, base[:cut])
            for _ in range(2000):
                b = bytearray(base)
                for _ in range(3):
                    b[rnd.randrange(len(b))] = rnd.randrange(256)
                decode(0x0800, bytes(b))
        for _ in range(2000):
            decode(rnd.choice([0x0800, 0x86DD, 0x0806]),
                   bytes(rnd.randrange(256) for _ in range(rnd.randrange(80))))


class GeoTests(unittest.TestCase):
    def test_scopes(self):
        self.assertEqual(geo.lookup("192.168.1.1")["scope"], "private")
        self.assertEqual(geo.lookup("127.0.0.1")["scope"], "loopback")
        self.assertEqual(geo.lookup("224.0.0.251")["scope"], "multicast")
        self.assertEqual(geo.lookup("not-an-ip")["scope"], "unknown")

    def test_public_lookup(self):
        g = geo.lookup("8.8.8.8")
        self.assertEqual(g["scope"], "public")
        self.assertEqual(g["country"], "US")
        self.assertEqual(g["asn"], 15169)
        self.assertEqual(len(geo.lookup("2606:4700:4700::1111")["country"]), 2)


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.engine = Engine(self.store, FakeMonitor(), own_port=8642)

    def feed(self, src, dst, l4, proto=6, out=True, iface="eth0"):
        pkt = ip4(src, dst, proto, l4)
        self.engine.on_packet(time.time(), iface, 4 if out else 0, 0x0800, pkt, len(pkt))

    def test_flow_address_and_call_are_saved(self):
        self.feed(REMOTE, LOCAL, udp(53, 40000, dns_response("example.com", "203.0.113.7")),
                  proto=17, out=False)
        self.feed(LOCAL, "203.0.113.7", tcp(50000, 443, 0x02))
        self.feed("203.0.113.7", LOCAL, tcp(443, 50000, 0x12), out=False)
        self.feed(LOCAL, "203.0.113.7", tcp(50000, 443, 0x18, b"x" * 100))
        rows, cursor, skipped = self.engine.packets_after(0)
        self.assertEqual((len(rows), cursor, skipped), (4, 4, 0))
        self.assertEqual(rows[1]["dir"], "out")
        self.assertEqual(rows[2]["dir"], "in")
        self.assertEqual(rows[1]["host"], "example.com")      # learned from DNS
        self.assertEqual(rows[1]["proc"], "testapp")
        self.engine.flush()
        a = self.store.address("203.0.113.7")
        self.assertEqual(a["calls"], 1)                       # one connection
        self.assertEqual((a["pkts_out"], a["pkts_in"]), (2, 1))
        self.assertEqual(a["hostnames"], ["example.com"])
        self.assertEqual(a["ports"], [443])
        self.assertEqual(len(a["call_log"]), 1)
        self.assertEqual(a["call_log"][0]["initiator"], "out")
        # more traffic on the same connection updates the same call
        self.feed(LOCAL, "203.0.113.7", tcp(50000, 443, 0x18, b"y" * 50))
        self.engine.flush()
        a = self.store.address("203.0.113.7")
        self.assertEqual((a["calls"], len(a["call_log"]), a["pkts_out"]), (1, 1, 3))
        self.assertEqual(a["call_log"][0]["pkts_out"], 3)
        stats = self.store.stats("1h")
        self.assertEqual(stats["totals"]["pkts_in"] + stats["totals"]["pkts_out"], 5)
        self.assertEqual(stats["totals"]["bytes_out"], a["bytes_out"])

    def test_own_ui_and_ignored_interfaces_are_not_recorded(self):
        self.feed("127.0.0.1", "127.0.0.1", tcp(40000, 9999), out=False, iface="lo")
        self.assertEqual(self.engine.packets_after(0)[0], [])   # lo ignored by default
        self.engine.update_settings({"ignored_ifaces": []})
        self.feed("127.0.0.1", "127.0.0.1", tcp(40000, 8642), out=False, iface="lo")
        self.feed("127.0.0.1", "127.0.0.1", tcp(40000, 9999), out=False, iface="lo")
        rows = self.engine.packets_after(0)[0]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["dp"], rows[0]["dir"]), (9999, "local"))

    def test_pause_and_backlog_skip(self):
        self.engine.paused = True
        self.feed(LOCAL, REMOTE, tcp(50000, 443, 0x02))
        self.assertEqual(self.engine.packets_after(0)[0], [])
        self.engine.paused = False
        for _ in range(30):
            self.feed(LOCAL, REMOTE, tcp(50000, 443, 0x10))
        rows, cursor, skipped = self.engine.packets_after(0, limit=10)
        self.assertEqual((len(rows), cursor, skipped), (10, 30, 20))
        self.assertEqual(rows[-1]["id"], 30)

    def test_limited_mode_connections(self):
        self.engine.on_connection(time.time(), "TCP", LOCAL, 50000, REMOTE, 443)
        rows = self.engine.packets_after(0)[0]
        self.assertEqual((rows[0]["svc"], rows[0]["len"], rows[0]["cc"]),
                         ("HTTPS", 0, "US"))
        self.engine.flush()
        self.assertEqual(self.store.address(REMOTE)["calls"], 1)


class StoreTests(unittest.TestCase):
    def test_file_is_private_and_search_works(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "x" / "inspector.db")
            self.assertEqual(Path(store.path).stat().st_mode & 0o777, 0o600)
            engine = Engine(store, FakeMonitor())
            pkt = ip4(LOCAL, REMOTE, 6, tcp(50000, 443, 0x02))
            engine.on_packet(time.time(), "eth0", 4, 0x0800, pkt, len(pkt))
            engine.flush()
            self.assertEqual(store.addresses(q="google")["total"], 1)
            self.assertEqual(store.addresses(country="US")["total"], 1)
            self.assertEqual(store.addresses(scope="local")["total"], 0)
            self.assertEqual(store.addresses(q="'; DROP TABLE addresses;--")["total"], 0)
            store.clear()
            self.assertEqual(store.addresses()["all"], 0)


class SpeedTests(unittest.TestCase):
    """Average speed per interface over time (the chart on the Interfaces screen)."""

    NOW = 1_800_000_000 // 86400 * 86400 + 43200        # noon, on a minute boundary

    def test_readings_add_up_to_one_row_per_minute(self):
        from netra.ifaces import SpeedLog
        log = SpeedLog()
        for second in range(60):
            log.add(self.NOW + second, "eth0", 1.0, 1000, 100)
        log.add(self.NOW + 30, "eth0", 1.0, 9000, 0)        # one busy second
        log.add(self.NOW + 60, "eth0", 1.0, 500, 50)        # the next minute
        self.assertEqual(log.take(self.NOW + 59), [])       # minute not over yet
        self.assertEqual(log.take(self.NOW + 61),
                         [(self.NOW, "eth0", 61.0, 69000, 6000, 9000.0, 100.0)])
        self.assertEqual(len(log.take()), 1)                # None: everything left
        self.assertEqual(log.take(), [])

    def test_a_sleep_or_clock_jump_is_not_a_reading(self):
        from netra.ifaces import SpeedLog
        log = SpeedLog()
        log.add(self.NOW, "eth0", 3600.0, 10**9, 10**9)     # woke up after an hour
        log.add(self.NOW, "eth0", 0.0, 5, 5)
        log.add(self.NOW, "eth0", -1.0, 5, 5)
        self.assertEqual(log.take(), [])

    def test_average_is_bytes_over_measured_time_and_gaps_stay_empty(self):
        store = Store(":memory:")
        hour = self.NOW - 3600
        # 30 measured minutes at 2000 B/s, then nothing for the rest of the hour
        store.add_speeds([(hour + m * 60, "eth0", 60.0, 120_000, 6_000, 5000.0, 300.0)
                          for m in range(30)])
        data = store.speeds("1h", "eth0", now=self.NOW)
        self.assertEqual((data["step"], len(data["series"])), (60, 61))
        self.assertEqual(data["series"][0], [hour, 2000.0, 100.0, 5000.0, 300.0, 60])
        self.assertEqual(data["series"][45][1:], [None, None, None, None, 0])
        summary = data["summary"]
        self.assertEqual((summary["avg_rx"], summary["avg_tx"]), (2000.0, 100.0))
        self.assertEqual((summary["rx"], summary["secs"]), (3_600_000, 1800))
        self.assertAlmostEqual(summary["measured"], 0.5, places=2)
        # wider points average the same data instead of adding it up
        day = store.speeds("24h", "eth0", now=self.NOW)
        measured = [p for p in day["series"] if p[1] is not None]
        self.assertEqual([p[1] for p in measured], [2000.0, 2000.0])
        self.assertEqual(day["step"], 900)

    def test_nothing_measured_is_none_not_zero(self):
        store = Store(":memory:")
        data = store.speeds("1y", now=self.NOW)
        self.assertEqual((data["iface"], data["ifaces"]), ("", []))
        self.assertIsNone(data["summary"]["avg_rx"])
        self.assertTrue(all(p[1] is None for p in data["series"]))
        self.assertEqual(store.speeds("nonsense", now=self.NOW)["range"], "24h")

    def test_same_minute_twice_is_merged(self):
        store = Store(":memory:")
        for _ in range(2):
            store.add_speeds([(self.NOW - 120, "eth0", 20.0, 1000, 10, 80.0, 2.0)])
        store.add_speeds([(self.NOW - 120, "eth0", 10.0, 500, 5, 90.0, 1.0)])
        point = [p for p in store.speeds("1h", "eth0", now=self.NOW)["series"] if p[5]][0]
        self.assertEqual(point[1:], [50.0, 0.5, 90.0, 2.0, 50])

    def test_a_year_is_kept_and_old_minutes_become_hours(self):
        store = Store(":memory:")
        old = self.NOW - 20 * 86400                          # older than 8 days
        store.add_speeds([(old + m * 60, "wlan0", 60.0, 60_000, 600, 4000.0 + m, 50.0)
                          for m in range(120)])
        store.add_speeds([(self.NOW - 300, "wlan0", 60.0, 60_000, 600, 1500.0, 20.0)])
        store.add_speeds([(self.NOW - 400 * 86400, "wlan0", 3600.0, 1, 1, 1.0, 1.0)], span=3600)
        before = store.speeds("1y", "wlan0", now=self.NOW)
        store.compact_speeds(self.NOW)
        store.compact_speeds(self.NOW)                       # running twice changes nothing
        spans = dict(store.db.execute("SELECT span, COUNT(*) FROM speeds GROUP BY span"))
        self.assertEqual(spans, {60: 1, 3600: 2})            # 400-day-old row is gone
        after = store.speeds("1y", "wlan0", now=self.NOW)
        self.assertEqual(before["series"], after["series"])  # same chart, fewer rows
        self.assertEqual((after["step"], len(after["series"])), (86400, 366))
        self.assertEqual(after["summary"]["peak_rx"], 4119.0)
        self.assertEqual(after["summary"]["avg_rx"], 1000.0)

    def test_most_recently_measured_interface_is_shown_first(self):
        store = Store(":memory:")
        store.add_speeds([(self.NOW - 100 * 86400, "eth0", 3600.0, 10**12, 1, 1.0, 1.0)], span=3600)
        store.add_speeds([(self.NOW - 600, "wlan0", 60.0, 10, 1, 1.0, 1.0)])
        data = store.speeds("24h", now=self.NOW)
        self.assertEqual((data["iface"], data["ifaces"]), ("wlan0", ["wlan0", "eth0"]))
        self.assertEqual(store.speeds("24h", "nope", now=self.NOW)["iface"], "wlan0")

    def test_engine_saves_finished_minutes_but_not_unrecorded_interfaces(self):
        from netra.ifaces import SpeedLog
        store, monitor = Store(":memory:"), FakeMonitor()
        monitor.speeds = SpeedLog()
        engine = Engine(store, monitor)                      # "lo" is not recorded by default
        for name in ("eth0", "lo"):
            monitor.speeds.add(self.NOW - 90, name, 1.0, 700, 70)
            monitor.speeds.add(self.NOW, name, 1.0, 700, 70)
        engine.save_speeds(self.NOW)
        self.assertEqual(store.db.execute("SELECT iface, t FROM speeds").fetchall()[0][:],
                         ("eth0", self.NOW - 120))
        engine.save_speeds()                                 # on quit: the open minute too
        self.assertEqual(store.speeds("1h", now=self.NOW + 60)["ifaces"], ["eth0"])
        store.clear()
        self.assertEqual(store.speeds("1y", now=self.NOW)["ifaces"], [])


class PcapStreamTests(unittest.TestCase):
    def test_sll2_stream(self):
        got = []

        class Sink:
            def on_packet(self, *a):
                got.append(a)

        pkt = ip4(LOCAL, REMOTE, 6, tcp(50000, 443, 0x02))
        lo = socket.if_nametoindex("lo")
        sll2 = struct.pack("!HHIHBB8s", 0x0800, 0, lo, 1, 4, 6,
                           bytes.fromhex("0200000000aa") + b"\0\0")
        size = len(sll2) + len(pkt)
        stream = io.BytesIO(
            struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 1024, 276)
            + struct.pack("<IIII", 1000, 500000, size, size + 400) + sll2 + pkt)
        PcapStreamBackend(Sink(), "test", [])._pump(stream)
        ts, ifname, pkttype, proto, data, wire, link = got[0]
        self.assertEqual((ts, ifname, pkttype, proto), (1000.5, "lo", 4, 0x0800))
        self.assertEqual(link.hex(), "0200000000aa")     # the sender's MAC address
        self.assertEqual((data, wire), (pkt, len(pkt) + 400))


class HelperTests(unittest.TestCase):
    def test_helper_output_is_readable_by_the_parser(self):
        """The privileged helper cannot open a real socket in tests, so feed it
        a fake one and check its output round-trips through the parser."""
        from unittest import mock
        from netra import capture_helper

        pkt = ip4(LOCAL, REMOTE, 6, tcp(50000, 443, 0x02))
        queue = [(pkt, ("lo", 0x0800, 0, 772, b"\0" * 6)),      # incoming on lo
                 (pkt, ("lo", 0x0800, 4, 772, b"\0" * 6))]      # duplicate: dropped

        class FakeSock:
            def fileno(self):
                return 0

            def recvfrom(self, _n):
                if not queue:
                    raise KeyboardInterrupt
                return queue.pop(0)

        out = io.BytesIO()
        fake_stdout = mock.Mock(buffer=out)
        fake_stdin = mock.Mock(fileno=lambda: 0)
        sock = FakeSock()
        with mock.patch.object(capture_helper.socket, "socket", return_value=sock), \
                mock.patch.object(capture_helper.select, "select",
                                  side_effect=lambda r, w, x, t: ([sock], [], [])), \
                mock.patch.object(capture_helper.os, "isatty", return_value=True), \
                mock.patch.object(capture_helper.sys, "stdout", fake_stdout), \
                mock.patch.object(capture_helper.sys, "stdin", fake_stdin), \
                mock.patch.object(capture_helper.sys, "argv", ["helper", "1024"]):
            self.assertEqual(capture_helper.main(), 0)
        got = []

        class Sink:
            def on_packet(self, *a):
                got.append(a)

        PcapStreamBackend(Sink(), "test", [])._pump(io.BytesIO(out.getvalue()))
        self.assertEqual(len(got), 1)
        _ts, ifname, pkttype, proto, data, wire, _link = got[0]
        self.assertEqual((ifname, pkttype, proto, data, wire),
                         ("lo", 0, 0x0800, pkt, len(pkt)))


if __name__ == "__main__":
    unittest.main()
