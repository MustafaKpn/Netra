"""Tests for the Learn tab: lesson scenarios, the packet anatomy, the lesson
files themselves, and the API behind them.

Run with:  python3 -m unittest discover -s tests -v
All data is synthetic.
"""
import argparse
import json
import os
import re
import struct
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from network_inspector import decode, scenarios  # noqa: E402
from network_inspector.dissect import dissect  # noqa: E402
from network_inspector.engine import Engine  # noqa: E402
from network_inspector.store import Store  # noqa: E402
from test_features import ApiTests, FakeMonitor  # noqa: E402

LEARN = Path(__file__).resolve().parents[1] / "src/network_inspector/web/learn"


def infos(name):
    return [decode.decode(0x0800, data)["info"] for _, _, data in scenarios.build(name)]


def field(layers, layer, name):
    return next(f for f in next(x for x in layers if x["name"] == layer)["fields"]
                if f["name"] == name)


class ScenarioTests(unittest.TestCase):
    def test_every_scenario_decodes_and_has_valid_checksums(self):
        for name in scenarios.SCENARIOS:
            packets = scenarios.build(name)
            self.assertGreater(len(packets), 1, name)
            for _, mac, data in packets:
                self.assertEqual(len(mac), 6)
                self.assertIsNotNone(decode.decode(0x0800, data), name)
                self.assertEqual(scenarios.checksum(data[:20]), 0, "IPv4 header")
                proto, segment = data[9], data[20:]
                pseudo = data[12:20] + struct.pack("!BBH", 0, proto, len(segment))
                self.assertEqual(scenarios.checksum(pseudo + segment), 0,
                                 f"{name}: transport checksum")

    def test_web_visit_tells_the_whole_story_in_order(self):
        self.assertEqual(infos("web-visit"), [
            "Query A lab.example", "Answer lab.example → 203.0.113.10",
            "[SYN]", "[SYN, ACK]", "[ACK]", "GET /", "[ACK]", "HTTP/1.1 200 OK",
            "[ACK]", "[FIN, ACK]", "[FIN, ACK]", "[ACK]"])

    def test_sequence_numbers_follow_the_data(self):
        packets = [data for _, _, data in scenarios.build("web-visit")]
        seq = lambda d: struct.unpack_from("!I", d, 24)[0]
        ack = lambda d: struct.unpack_from("!I", d, 28)[0]
        syn, syn_ack, request, request_ack = packets[2], packets[3], packets[5], packets[6]
        self.assertEqual(ack(syn_ack), seq(syn) + 1)          # a SYN counts as one
        self.assertEqual(ack(request_ack), seq(request) + len(request) - 40)

    def test_lab_traffic_is_shown_but_never_counted_or_saved(self):
        store = Store(":memory:")
        engine = Engine(store, FakeMonitor())
        engine.paused = True                  # lessons work even while paused
        run, count = scenarios.play(engine, "web-visit", step=0)
        rows = engine.packets_after(0)[0]
        self.assertEqual(len(rows), count)
        self.assertTrue(all(r["lab"] == run and r["if"] == "lab" for r in rows))
        self.assertEqual([r["dir"] for r in rows[:2]], ["out", "in"])
        self.assertEqual(engine.tick()["addresses"], 0)
        self.assertEqual(engine.totals["bytes_out"], 0)
        engine.flush()
        self.assertEqual(store.addresses()["total"], 0)
        other, _ = scenarios.play(engine, "hello-bytes", step=0)
        self.assertNotEqual(other, run)       # each run can be filtered on its own


class DissectTests(unittest.TestCase):
    def test_layers_and_byte_positions_of_an_http_request(self):
        _, mac, data = scenarios.build("web-visit")[5]
        layers = dissect(0x0800, data, mac, 4, "lab")
        self.assertEqual([x["name"] for x in layers], ["Link", "IPv4", "TCP", "HTTP"])
        self.assertEqual(field(layers, "Link", "Sender hardware address")["value"],
                         "02:00:00:00:50:10")
        ttl = field(layers, "IPv4", "Hop limit (TTL)")
        self.assertEqual((ttl["value"], ttl["start"], ttl["end"]), ("64", 8, 9))
        port = field(layers, "TCP", "Destination port")
        self.assertEqual(data[port["start"]:port["end"]], struct.pack("!H", 80))
        line = field(layers, "HTTP", "Request line")
        self.assertEqual(data[line["start"]:line["end"]], b"GET / HTTP/1.1")

    def test_what_the_lessons_point_at(self):
        out, reply = [data for _, _, data in scenarios.build("hello-bytes")]
        layers = dissect(0x0800, out)
        payload = field(layers, "Data", "Bytes")
        self.assertEqual(out[payload["start"]:payload["end"]], b"HELLO")
        self.assertEqual(out[8], 0x40)
        self.assertEqual(out[16:20].hex(" "), "cb 00 71 14")
        self.assertEqual(out[22:24].hex(" "), "27 0f")
        self.assertEqual(field(dissect(0x0800, reply), "IPv4", "Hop limit (TTL)")["value"],
                         "52")
        syn = scenarios.build("web-visit")[2][2]
        self.assertEqual([x["name"] for x in dissect(0x0800, syn)], ["Link", "IPv4", "TCP"])
        self.assertEqual(field(dissect(0x0800, syn), "TCP",
                               "Option: Largest segment (MSS)")["value"], "1460 bytes")

    def test_dns_and_tls_are_explained(self):
        answer = scenarios.build("web-visit")[1][2]
        self.assertEqual(field(dissect(0x0800, answer), "DNS", "Answer")["value"],
                         "lab.example = 203.0.113.10")
        hello = scenarios.build("two-programs")[10][2]
        self.assertEqual(field(dissect(0x0800, hello), "TLS", "Server name (SNI)")["value"],
                         "lab.example")

    def test_never_raises_on_cut_or_random_packets(self):
        for _, _, data in scenarios.build("two-programs"):
            for cut in range(len(data)):
                dissect(0x0800, data[:cut])
        for ethertype in (0x0800, 0x86DD, 0x0806, 0x1234):
            for size in (0, 1, 19, 20, 40, 41, 80, 300):
                for _ in range(40):
                    self.assertIsInstance(dissect(ethertype, os.urandom(size)), list)


class LessonFileTests(unittest.TestCase):
    """Every lesson keeps the promise: a diagram, a practical, and checks."""

    @classmethod
    def setUpClass(cls):
        cls.course = json.loads((LEARN / "index.json").read_text())
        cls.lessons = [lesson for module in cls.course["modules"]
                       for lesson in module["lessons"]]

    def test_outline_is_complete_and_ids_are_unique(self):
        ids = [lesson["id"] for lesson in self.lessons]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(ids), 44)
        for lesson in self.lessons:
            self.assertRegex(lesson["id"], r"^[a-z0-9-]+$")
            self.assertTrue(lesson["title"] and lesson["minutes"] > 0)
        ready = {lesson["id"] for lesson in self.lessons if lesson.get("ready")}
        files = {path.stem for path in LEARN.glob("*.html")}
        self.assertEqual(ready, files, "a lesson is ready exactly when its file exists")

    def test_each_lesson_has_all_five_parts(self):
        for path in LEARN.glob("*.html"):
            html = path.read_text()
            with self.subTest(lesson=path.stem):
                self.assertIn('<p class="lead">', html)
                self.assertRegex(html, r'<figure class="diagram">\s*<svg [^>]*role="img"')
                self.assertIn("<title", html)
                self.assertIn("<desc", html)
                self.assertIn('<ol class="steps">', html)
                self.assertIn('<section class="practical">', html)
                self.assertIn("data-task=", html)
                self.assertGreaterEqual(html.count('<details class="quiz">'), 3)
                self.assertNotIn("<script", html)
                self.assertNotRegex(html, r'\son[a-z]+="')      # no inline handlers

    def test_buttons_and_tasks_point_at_things_that_exist(self):
        for path in LEARN.glob("*.html"):
            html = path.read_text()
            tasks = re.findall(r'data-task="([^"]+)"', html)
            self.assertEqual(len(tasks), len(set(tasks)), path.stem)
            for action in re.findall(r'data-do="([^"]+)"', html):
                kind, _, value = action.partition(":")
                self.assertIn(kind, ("scenario", "filter", "view"), path.stem)
                if kind == "scenario":
                    self.assertIn(value, scenarios.SCENARIOS, path.stem)
            for match in re.findall(r"data-match='([^']+)'", html):
                self.assertIsInstance(json.loads(match), dict, path.stem)

    def test_every_lab_task_can_be_solved_with_a_scenario_the_lesson_plays(self):
        for path in LEARN.glob("*.html"):
            html = path.read_text()
            played = re.findall(r'data-do="scenario:([^"]+)"', html)
            rows = []
            for name in played:
                for outgoing, _, data in scenarios.build(name):
                    packet = decode.decode(0x0800, data)
                    rows.append({"lab": True, "dir": "out" if outgoing else "in",
                                 "info": packet["info"], "dp": packet["dport"],
                                 "sp": packet["sport"]})
            for match in re.findall(r"data-match='([^']+)'", html):
                want = json.loads(match)
                if not want.get("lab"):
                    continue
                solved = any(all(
                    (str(v).lower() in str(row[k]).lower()) if k == "info"
                    else (bool(row[k]) == bool(v)) if k == "lab"
                    else str(row[k]) == str(v) for k, v in want.items()) for row in rows)
                self.assertTrue(solved, f"{path.stem}: no packet matches {match}")


class LearnApiTests(ApiTests):
    """The scenario and progress endpoints, over real HTTP in demo mode."""

    def test_requires_the_session_cookie_and_the_right_host(self):
        pass                                    # covered by ApiTests itself

    def test_playing_a_scenario_and_opening_its_packets(self):
        status, played = self.json("POST", "/api/scenario", {"name": "hello-bytes"})
        self.assertEqual((status, played["packets"]), (200, 2))
        deadline = time.time() + 5
        rows = []
        while len(rows) < 2 and time.time() < deadline:
            rows = [r for r in self.app.engine.packets_after(0, 20000)[0]
                    if r.get("lab") == played["run"]]
            time.sleep(0.05)
        self.assertEqual(len(rows), 2)
        status, packet = self.json("GET", f"/api/packet?id={rows[0]['id']}")
        self.assertEqual(status, 200)
        self.assertEqual([x["name"] for x in packet["layers"]],
                         ["Link", "IPv4", "UDP", "Data"])
        self.assertFalse(packet["cut"])
        self.assertEqual(self.json("POST", "/api/scenario", {"name": "nope"})[0], 404)

    def test_progress_is_remembered(self):
        self.json("POST", "/api/learn", {"lesson": "layers", "done": True})
        self.json("POST", "/api/learn", {"task": "layers/open-syn"})
        status, state = self.json("GET", "/api/state")
        self.assertEqual(state["learn"], {"lessons": ["layers"], "tasks": ["layers/open-syn"]})
        _, after = self.json("POST", "/api/learn", {"lesson": "layers", "done": False})
        self.assertEqual(after["learn"]["lessons"], [])


del ApiTests            # run only the subclass here, not the inherited suite twice


if __name__ == "__main__":
    unittest.main()
