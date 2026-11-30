"""Tests for labels, the watchlist, new-address detection, the connections
view, database upgrades, demo mode and the local web API.

Run with:  python3 -m unittest discover -s tests -v
All data is synthetic.
"""
import argparse
import http.client
import io
import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from network_inspector import demo  # noqa: E402
from network_inspector.app import App  # noqa: E402
from network_inspector.doctor import run_doctor  # noqa: E402
from network_inspector.engine import Engine  # noqa: E402
from network_inspector.store import Store  # noqa: E402

LOCAL, REMOTE = "192.168.1.10", "8.8.8.8"


class FakeMonitor:
    local_ips = {LOCAL: "eth0"}
    port_procs = {}


def feed(engine, src, dst, segment, out=True, proto=6):
    ethertype, packet = demo.ip_packet(src, dst, proto, segment)
    engine.on_packet(time.time(), "eth0", 4 if out else 0, ethertype, packet, len(packet))


class MarksAndNewAddressTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.engine = Engine(self.store, FakeMonitor())

    def test_first_contact_is_new_until_the_next_session(self):
        feed(self.engine, LOCAL, REMOTE, demo.tcp_segment(50000, 443, 0x02))
        row = self.engine.packets_after(0)[0][0]
        self.assertEqual(row.get("new"), 1)
        self.assertEqual(self.engine.tick()["new_addresses"], 1)
        self.engine.flush()
        # a second session knows the address already
        again = Engine(self.store, FakeMonitor())
        feed(again, LOCAL, REMOTE, demo.tcp_segment(50001, 443, 0x02))
        self.assertNotIn("new", again.packets_after(0)[0][0])

    def test_label_and_watchlist(self):
        self.assertFalse(self.engine.set_mark(REMOTE, "x", True))   # not saved yet
        feed(self.engine, LOCAL, REMOTE, demo.tcp_segment(50000, 443, 0x02))
        self.engine.flush()
        self.assertTrue(self.engine.set_mark(REMOTE, "  Public   DNS ", True))
        feed(self.engine, LOCAL, REMOTE, demo.tcp_segment(50000, 443, 0x10))
        row = self.engine.packets_after(1)[0][0]
        self.assertEqual((row["label"], row["watched"]), ("Public DNS", 1))
        saved = self.store.address(REMOTE)
        self.assertEqual((saved["label"], saved["watched"]), ("Public DNS", True))
        self.assertEqual(self.store.addresses(scope="watched")["total"], 1)
        self.assertEqual(self.store.addresses(q="public dns")["total"], 1)
        # later traffic must not wipe the label
        feed(self.engine, LOCAL, REMOTE, demo.tcp_segment(50000, 443, 0x10))
        self.engine.flush()
        self.assertEqual(self.store.address(REMOTE)["label"], "Public DNS")
        # clearing both removes the mark
        self.engine.set_mark(REMOTE, "", False)
        self.assertEqual(self.engine.marks, {})

    def test_connections_snapshot(self):
        feed(self.engine, LOCAL, REMOTE, demo.tcp_segment(50000, 443, 0x02))
        feed(self.engine, REMOTE, LOCAL, demo.tcp_segment(443, 50000, 0x12), out=False)
        feed(self.engine, LOCAL, "1.1.1.1", demo.udp_datagram(50001, 53), proto=17)
        flows = self.engine.flows_snapshot()
        self.assertEqual(len(flows), 2)
        tcp = next(f for f in flows if f["tr"] == "TCP")
        self.assertEqual((tcp["ip"], tcp["rport"], tcp["pkts_in"], tcp["pkts_out"]),
                         (REMOTE, 443, 1, 1))
        self.assertTrue(tcp["active"])
        self.assertEqual(tcp["cc"], "US")


class MigrationTests(unittest.TestCase):
    def test_database_from_version_1_0_is_upgraded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inspector.db"
            old = sqlite3.connect(path)
            old.execute(
                "CREATE TABLE addresses (ip TEXT PRIMARY KEY, version INTEGER NOT NULL,"
                " scope TEXT NOT NULL, country TEXT NOT NULL DEFAULT '',"
                " asn INTEGER NOT NULL DEFAULT 0, org TEXT NOT NULL DEFAULT '',"
                " hostnames TEXT NOT NULL DEFAULT '[]', ports TEXT NOT NULL DEFAULT '[]',"
                " services TEXT NOT NULL DEFAULT '[]', procs TEXT NOT NULL DEFAULT '[]',"
                " ifaces TEXT NOT NULL DEFAULT '[]', first_seen REAL NOT NULL,"
                " last_seen REAL NOT NULL, calls INTEGER NOT NULL DEFAULT 0,"
                " bytes_in INTEGER NOT NULL DEFAULT 0, bytes_out INTEGER NOT NULL DEFAULT 0,"
                " pkts_in INTEGER NOT NULL DEFAULT 0, pkts_out INTEGER NOT NULL DEFAULT 0)")
            old.execute("INSERT INTO addresses (ip, version, scope, first_seen, last_seen)"
                        " VALUES ('8.8.8.8', 4, 'public', 1, 2)")
            old.commit()
            old.close()
            store = Store(path)
            self.assertTrue(store.set_mark("8.8.8.8", "kept", True))
            self.assertEqual(store.address("8.8.8.8")["label"], "kept")
            self.assertEqual(store.known_ips(), {"8.8.8.8"})


class DemoTests(unittest.TestCase):
    def test_seeded_history_fills_every_chart(self):
        store = Store(":memory:")
        demo.seed_history(store, days=2)
        stats = store.stats("24h")
        self.assertGreater(stats["totals"]["bytes_in"], 0)
        self.assertGreaterEqual(stats["totals"]["countries"], 8)
        self.assertTrue(stats["series"] and stats["addresses"] and stats["procs"])
        self.assertEqual(store.addresses(scope="watched")["total"], 1)
        self.assertIsNone(store.address("200.1.122.10"))    # left out on purpose

    def test_generated_sessions_decode_cleanly(self):
        store = Store(":memory:")
        monitor = demo.DemoMonitor()
        engine = Engine(store, monitor)
        backend = demo.DemoBackend(engine, monitor, seed=1)
        for site in demo.SITES:
            for step in backend._session(*site[:4]):
                backend._emit(*step)
        rows = engine.packets_after(0, limit=100000)[0]
        hosts = {r["host"] for r in rows if r["host"]}
        self.assertEqual(hosts, {s[1] for s in demo.SITES})   # names learned via DNS/SNI
        self.assertTrue({"HTTPS", "QUIC", "DNS", "HTTP", "NTP", "IMAPS"}
                        <= {r["svc"] for r in rows})
        self.assertTrue(all(r["proc"] for r in rows))


class DoctorTests(unittest.TestCase):
    def test_doctor_reports_and_returns_a_status(self):
        out = io.StringIO()
        code = run_doctor(out)
        self.assertIn(code, (0, 1))
        self.assertIn("Result:", out.getvalue())


class ApiTests(unittest.TestCase):
    """Runs the real server in demo mode and talks to it over HTTP."""

    @classmethod
    def setUpClass(cls):
        args = argparse.Namespace(demo=True, port=0, data_dir=None, backend="auto")
        cls.app = App(args)
        cls.app.start()
        cls.host = f"127.0.0.1:{cls.app.port}"
        status, headers, _ = cls.request("GET", f"/?token={cls.app.token}", cookie="")
        assert status == 302, status
        cls.cookie = headers["Set-Cookie"].split(";")[0]
        time.sleep(1.2)                       # let sample traffic arrive

    @classmethod
    def tearDownClass(cls):
        cls.app.shutdown()

    @classmethod
    def request(cls, method, path, body=None, cookie=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", cls.app.port, timeout=10)
        send = {"Host": cls.host, **(headers or {})}
        chosen = cls.cookie if cookie is None else cookie
        if chosen:
            send["Cookie"] = chosen
        if body is not None:
            send["X-Requested-With"] = "network-inspector"
            send["Content-Type"] = "application/json"
            send.update(headers or {})
        conn.request(method, path, json.dumps(body) if body is not None else None, send)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), data

    def json(self, method, path, body=None):
        status, _, data = self.request(method, path, body)
        return status, json.loads(data)

    def test_requires_the_session_cookie_and_the_right_host(self):
        self.assertEqual(self.request("GET", "/api/state", cookie="")[0], 401)
        self.assertEqual(self.request("GET", "/", cookie="")[0], 401)
        self.assertEqual(self.request("GET", "/?token=wrong", cookie="")[0], 401)
        status, _, _ = self.request("GET", "/api/ping", headers={"Host": "evil.example"})
        self.assertEqual(status, 403)

    def test_posts_need_the_custom_header(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=10)
        conn.request("POST", "/api/quit", "{}", {"Host": self.host, "Cookie": self.cookie})
        self.assertEqual(conn.getresponse().status, 403)
        conn.close()

    def test_static_files_and_no_path_escape(self):
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertIn(b'src="js/main.js"', body)
        status, headers, _ = self.request("GET", "/js/main.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers["Content-Type"])
        self.assertEqual(self.request("GET", "/flags/us.svg")[0], 200)
        self.assertEqual(self.request("GET", "/../server.py")[0], 404)
        self.assertEqual(self.request("GET", "/%2e%2e/server.py")[0], 404)

    def test_state_flows_stats_and_addresses(self):
        status, state = self.json("GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertTrue(state["demo"])
        self.assertEqual(state["capture"]["mode"], "demo")
        self.assertEqual([i["name"] for i in state["interfaces"]], ["wlan0", "eth0", "lo"])
        _, flows = self.json("GET", "/api/flows")
        self.assertTrue(flows["flows"])
        _, stats = self.json("GET", "/api/stats?range=7d")
        self.assertGreater(stats["totals"]["calls"], 0)
        _, book = self.json("GET", "/api/addresses?scope=watched")
        self.assertEqual(book["total"], 1)
        _, one = self.json("GET", "/api/address?ip=8.8.8.8")
        self.assertEqual(one["country"], "US")
        self.assertTrue(one["call_log"])
        self.assertEqual(self.json("GET", "/api/address?ip=203.0.113.99")[0], 404)
        self.assertEqual(self.json("GET", "/api/packet?id=abc")[0], 400)

    def test_mark_round_trip(self):
        status, _ = self.json("POST", "/api/mark",
                              {"ip": "8.8.8.8", "label": "<b>x</b>", "watched": True})
        self.assertEqual(status, 200)
        _, one = self.json("GET", "/api/address?ip=8.8.8.8")
        self.assertEqual((one["label"], one["watched"]), ("<b>x</b>", True))
        self.assertEqual(self.json("POST", "/api/mark", {"ip": "203.0.113.99"})[0], 404)
        self.json("POST", "/api/mark", {"ip": "8.8.8.8", "label": "", "watched": False})


if __name__ == "__main__":
    unittest.main()
