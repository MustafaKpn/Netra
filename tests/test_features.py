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

from netra import demo, updater  # noqa: E402
from netra.app import App  # noqa: E402
from netra.doctor import run_doctor  # noqa: E402
from netra.engine import Engine  # noqa: E402
from netra.store import Store  # noqa: E402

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


class UpdaterTests(unittest.TestCase):
    """The updater is tested against a fake GitHub; no network is used."""

    PREFIX = "https://github.com/MustafaKpn/netra/releases/download/v9.0.0/"

    def release(self, files, tag="v9.0.0"):
        import hashlib
        assets = [{"name": name, "size": len(data),
                   "browser_download_url": self.PREFIX + name,
                   "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
                  for name, data in files.items()]
        body = json.dumps({"tag_name": tag, "html_url": "https://example.com/r",
                           "assets": assets}).encode()

        def fetch(url):
            if url == updater.LATEST_URL:
                return body
            return files[url.rsplit("/", 1)[1]]
        return fetch

    def test_version_comparison(self):
        self.assertEqual(updater.parse_version("v1.2.0"), (1, 2, 0))
        self.assertTrue(updater.is_newer("1.10.0", "1.9.9"))
        self.assertFalse(updater.is_newer("1.2.0", "1.2.0"))
        self.assertFalse(updater.is_newer("1.1.9", "1.2.0"))
        self.assertFalse(updater.is_newer("garbage", "1.2.0"))

    def test_install_kind(self):
        kind = updater.install_kind
        self.assertEqual(kind(Path("/usr/lib/python3/dist-packages/netra")), "deb")
        self.assertEqual(kind(Path("/home/u/.local/share/pipx/venvs/netra"
                                   "/lib/python3.12/site-packages/netra")), "pipx")
        self.assertEqual(kind(Path("/home/u/.local/lib/python3.12/site-packages"
                                   "/netra")), "pip")
        self.assertEqual(kind(Path("/home/u/code/netra/src/netra")),
                         "source")

    def test_check_update_reports_both_outcomes(self):
        out = io.StringIO()
        self.assertEqual(updater.check_update(self.release({}), out), 10)
        self.assertIn("9.0.0 is available", out.getvalue())
        out = io.StringIO()
        self.assertEqual(updater.check_update(self.release({}, tag="v0.0.1"), out), 0)
        self.assertIn("newest version", out.getvalue())

    def test_picks_the_right_file_and_verifies_it(self):
        files = {"netra_9.0.0_all.deb": b"deb-bytes",
                 "netra-9.0.0-py3-none-any.whl": b"wheel-bytes"}
        fetch = self.release(files)
        release = updater.latest_release(fetch)
        self.assertTrue(updater.pick_asset(release["assets"], "deb")["name"].endswith(".deb"))
        wheel = updater.pick_asset(release["assets"], "pipx")
        self.assertTrue(wheel["name"].endswith(".whl"))
        with tempfile.TemporaryDirectory() as tmp:
            path = updater.download(wheel, Path(tmp), fetch)
            self.assertEqual(path.read_bytes(), b"wheel-bytes")
            # a file that was changed after publishing is refused
            tampered = dict(wheel, digest="sha256:" + "0" * 64)
            with self.assertRaises(updater.UpdateError):
                updater.download(tampered, Path(tmp), fetch)
            # so is a file that is shorter than announced
            with self.assertRaises(updater.UpdateError):
                updater.download(dict(wheel, size=999), Path(tmp), fetch)

    def test_capital_letters_in_the_repository_name_do_not_matter(self):
        # GitHub writes the name as the owner typed it: "MustafaKpn/Netra"
        url = "https://github.com/MustafaKpn/Netra/releases/download/v9.0.0/netra_9.0.0_all.deb"
        asset = {"name": "netra_9.0.0_all.deb", "browser_download_url": url}
        self.assertEqual(updater.pick_asset([asset], "deb"), asset)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(updater.download(asset, Path(tmp), lambda u: b"deb").read_bytes(),
                             b"deb")

    def test_refuses_files_from_anywhere_else(self):
        bad = [{"name": "x.deb", "browser_download_url": "https://evil.example/x.deb"},
               {"name": "x.deb", "browser_download_url":
                   "https://github.com/MustafaKpn/netra-evil/releases/download/v9/x.deb"},
               {"name": "x.deb", "browser_download_url":
                   "https://github.com.evil.example/MustafaKpn/netra/releases/download/v9/x.deb"},
               {"name": "../x.deb", "browser_download_url": self.PREFIX + "x.deb"}]
        with self.assertRaises(updater.UpdateError):
            updater.pick_asset(bad, "deb")
        with self.assertRaises(updater.UpdateError):
            updater.download(bad[0], Path("/nonexistent"), lambda url: b"")

    def test_missing_release_and_network_errors_are_explained(self):
        import urllib.error

        def not_found(url):
            raise urllib.error.HTTPError(url, 404, "Not Found", None, None)

        def offline(url):
            raise urllib.error.URLError("no route")

        for fetch, words in ((not_found, "No published release"), (offline, "Could not reach")):
            out = io.StringIO()
            self.assertEqual(updater.check_update(fetch, out), 1)
            self.assertIn(words, out.getvalue())

    def test_install_commands(self):
        deb = updater.install_command("deb", Path("/tmp/x.deb"))
        self.assertEqual(deb[-4:], ["apt-get", "install", "-y", "/tmp/x.deb"])
        self.assertEqual(updater.install_command("pipx", Path("/tmp/x.whl"))[:3],
                         ["pipx", "install", "--force"])
        self.assertIn("pip", updater.install_command("pip", Path("/tmp/x.whl")))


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
        # wait for sample traffic instead of guessing how long it takes
        deadline = time.time() + 10
        while not cls.app.engine.flows and time.time() < deadline:
            time.sleep(0.05)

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
            send["X-Requested-With"] = "netra"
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
        self.assertEqual(self.request("GET", "/logos.json")[0], 200)
        status, headers, _ = self.request("GET", "/logos.svg")
        self.assertEqual(status, 200)
        self.assertIn("svg", headers["Content-Type"])
        self.assertEqual(self.request("GET", "/../server.py")[0], 404)
        self.assertEqual(self.request("GET", "/%2e%2e/server.py")[0], 404)

    def test_speeds_api_serves_a_year_per_interface(self):
        status, data = self.json("GET", "/api/speeds?range=1y&iface=eth0")
        self.assertEqual(status, 200)
        self.assertEqual((data["range"], data["step"], data["iface"]), ("1y", 86400, "eth0"))
        self.assertEqual(len(data["series"]), 366)
        self.assertIn("wlan0", data["ifaces"])
        self.assertTrue(any(p[1] is None for p in data["series"]))      # gaps are kept
        self.assertTrue(any(p[1] for p in data["series"]))
        status, data = self.json("GET", "/api/speeds")
        self.assertEqual((data["range"], data["iface"]), ("24h", "wlan0"))
        self.assertGreater(data["summary"]["avg_rx"], 0)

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


class LogoTests(unittest.TestCase):
    """The bundled company logos (built by tools/build_logos.py)."""

    WEB = Path(__file__).resolve().parents[1] / "src/netra/web"

    def setUp(self):
        import xml.etree.ElementTree as ET
        sys.path.insert(0, str(self.WEB.parents[2] / "tools"))
        import build_logos
        self.build = build_logos
        self.index = json.loads((self.WEB / "logos.json").read_text("utf-8"))
        self.sprite = ET.parse(self.WEB / "logos.svg").getroot()

    def test_every_network_points_at_a_logo_that_exists(self):
        ids = {s.get("id") for s in self.sprite}
        self.assertGreater(len(ids), 100)
        for asn, slug in self.index["asn"].items():
            self.assertTrue(asn.isdigit())
            self.assertRegex(slug, r"^[a-z0-9-]+$")
            self.assertIn(f"lg-{slug}", ids)

    def test_every_logo_has_an_open_licence_on_record(self):
        used = set(self.index["asn"].values())
        self.assertEqual(used, set(self.index["licenses"]))
        self.assertLessEqual(set(self.index["licenses"].values()), self.build.OPEN_LICENSES)
        self.assertFalse(used & (self.build.NEVER | self.build.WRONG))

    def test_the_sprite_holds_only_plain_shapes(self):
        ns = "{http://www.w3.org/2000/svg}"
        for node in self.sprite.iter():
            tag = node.tag.removeprefix(ns)
            self.assertIn(tag, self.build.SHAPES | {"svg", "symbol"})
            for name in node.attrib:
                self.assertIn(name, self.build.SHAPE_ATTRS | {"id", "viewBox"})

    def test_logo_files_with_anything_else_are_refused(self):
        ok = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><title>x</title>' \
             '<path d="M0 0h24v24z" fill="red" onclick="x()"/></svg>'
        self.assertEqual(self.build.symbol("x", ok),
                         '<symbol id="lg-x" viewBox="0 0 24 24"><path d="M0 0h24v24z"/></symbol>')
        for bad in ('<script>1</script>', '<image href="http://a.example/x.png"/>',
                    '<use href="#a"/>', '<style>*{}</style>', '<foreignObject/>'):
            text = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">{bad}</svg>'
            self.assertIsNone(self.build.symbol("x", text), bad)
        self.assertIsNone(self.build.symbol("x", '<!DOCTYPE svg [<!ENTITY a "b">]><svg/>'))

    def test_matching_is_strict(self):
        icons = {
            "apple": {"slug": "apple", "title": "Apple", "url": "https://www.apple.com"},
            "delta": {"slug": "delta", "title": "Delta", "url": "https://delta.example"},
            "verizon": {"slug": "verizon", "title": "Verizon", "url": "https://verizon.example"},
            "acme-cloud": {"slug": "acme-cloud", "title": "Acme Cloud", "url": "https://acme.example"},
        }
        owners = {1: "Apple Inc.", 2: "Apple Broadband Services Pvt. Ltd", 3: "DELTA S.A.",
                  4: "Verizon Business", 5: "Acme Cloud GmbH", 6: "Somebody Else Ltd",
                  7: "Acme Cloud Hosting Europe"}
        sites = {6: "https://acme.example", 7: "http://www.acme.example/about"}
        got = self.build.match(owners, icons, sites, {"apple", "delta"})
        self.assertEqual(got, {1: "apple", 4: "verizon", 5: "acme-cloud", 7: "acme-cloud"})


if __name__ == "__main__":
    unittest.main()
