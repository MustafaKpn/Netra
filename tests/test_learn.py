"""Tests for the Learn tab: lesson scenarios, the packet anatomy, the lesson
files themselves, and the API behind them.

Run with:  python3 -m unittest discover -s tests -v
All data is synthetic.
"""
import argparse
import http.client
import json
import os
import re
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netra import decode, dnsmsg, lookup, practice, scenarios  # noqa: E402
from netra.dissect import dissect  # noqa: E402
from netra.engine import Engine  # noqa: E402
from netra.store import Store  # noqa: E402
from test_features import ApiTests, FakeMonitor  # noqa: E402

LEARN = Path(__file__).resolve().parents[1] / "src/netra/web/learn"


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
                # TCP and UDP sum an extract of the IP header as well; ICMP does not
                pseudo = b"" if proto == 1 else (
                    data[12:20] + struct.pack("!BBH", 0, proto, len(segment)))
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

    def test_module_2_scenarios_say_what_the_lessons_say(self):
        self.assertEqual(infos("dns-basics"), [
            "Query A lab.example", "Query AAAA lab.example",
            "Answer lab.example → 2001:db8::10", "Answer lab.example → 203.0.113.10",
            "Query A nosuch.example", "Answer nosuch.example: no such name"])
        records = infos("dns-records")
        self.assertEqual(records[1], "Answer www.lab.example → 203.0.113.10")
        self.assertEqual(records[3], "Answer MX lab.example → 10 mail.lab.example (+1 more)")
        self.assertEqual(records[5], 'Answer TXT lab.example → "v=spf1 mx -all"')
        self.assertEqual(records[7], "Answer PTR 10.113.0.203.in-addr.arpa → lab.example")
        self.assertTrue(records[9].endswith("(+2 more)"))
        self.assertEqual(infos("dns-walk")[1::2], [
            "Referral www.lab.example → ask a.nic.example",
            "Referral www.lab.example → ask ns1.lab.example",
            "Answer www.lab.example → 203.0.113.10"])
        session = infos("http-session")
        self.assertEqual(session.count("[SYN]"), 1)           # one connection for all
        self.assertEqual([i for i in session if i.startswith("HTTP/")], [
            "HTTP/1.1 200 OK", "HTTP/1.1 301 Moved Permanently", "HTTP/1.1 200 OK",
            "HTTP/1.1 201 Created", "HTTP/1.1 404 Not Found", "HTTP/1.1 304 Not Modified"])
        knocks = infos("open-and-closed")
        self.assertIn("[RST, ACK]", knocks)
        self.assertIn("Destination unreachable (port unreachable)", knocks)
        self.assertEqual(knocks[-3:], ["[SYN]"] * 3)          # filtered: no answer
        everyday = infos("everyday")
        self.assertEqual(everyday[:6], [
            "NTP request (version 4)", "NTP reply (version 4, stratum 2)",
            "Query PTR _ipp._tcp.local",
            "Answer PTR _ipp._tcp.local → Lab-Printer._ipp._tcp.local",
            "SSDP M-SEARCH *", "SSDP 200 OK"])

    def test_http_session_confirms_data_on_the_next_packet(self):
        packets = [data for _, _, data in scenarios.build("http-session")]
        seq = lambda d: struct.unpack_from("!I", d, 24)[0]
        ack = lambda d: struct.unpack_from("!I", d, 28)[0]
        request, response, following = packets[5], packets[6], packets[7]
        self.assertEqual(ack(response), seq(request) + len(request) - 40)
        self.assertEqual(ack(following), seq(response) + len(response) - 40)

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
                         "lab.example A 203.0.113.10")
        hello = scenarios.build("two-programs")[10][2]
        self.assertEqual(field(dissect(0x0800, hello), "TLS", "Server name (SNI)")["value"],
                         "lab.example")

    def test_what_module_2_points_at(self):
        """The fields and bytes that lessons 7 to 11 ask the learner to find."""
        def layers(name, index):
            return dissect(0x0800, scenarios.build(name)[index][2])

        def values(found, layer, name):
            return [f["value"] for f in next(x for x in found if x["name"] == layer)["fields"]
                    if f["name"] == name]

        # lesson 7: the name as labels, the ID in both packets, the TTL, NXDOMAIN
        question = scenarios.build("dns-basics")[0][2]
        asked = field(layers("dns-basics", 0), "DNS", "Question")
        self.assertEqual(question[asked["start"]:asked["end"]].hex(" "),
                         "03 6c 61 62 07 65 78 61 6d 70 6c 65 00 00 01 00 01")
        self.assertEqual(asked["start"], 28 + 12)             # the header is 12 bytes
        answer = scenarios.build("dns-basics")[3][2]
        found = layers("dns-basics", 3)
        self.assertEqual(field(found, "DNS", "Transaction ID")["value"], "0x1a01")
        record = field(found, "DNS", "Answer")
        self.assertIn("5 minutes (TTL 300)", record["note"])
        self.assertEqual(answer[record["end"] - 4:record["end"]].hex(" "), "cb 00 71 0a")
        missing = layers("dns-basics", 5)
        self.assertEqual(field(missing, "DNS", "Result")["value"], "No such name (NXDOMAIN)")
        self.assertEqual(field(missing, "DNS", "Answers")["value"], "0")
        self.assertIn("SOA", field(missing, "DNS", "Authority")["value"])

        # lesson 8: alias, compression pointer, mail servers, glue, the source flag
        alias = scenarios.build("dns-records")[1][2]
        found = layers("dns-records", 1)
        self.assertEqual(values(found, "DNS", "Answer"),
                         ["www.lab.example CNAME lab.example", "lab.example A 203.0.113.10"])
        first = field(found, "DNS", "Answer")
        self.assertEqual(alias[first["start"]:first["start"] + 2].hex(" "), "c0 0c")
        self.assertIn("1 hour", first["note"])
        mail = layers("dns-records", 3)
        self.assertEqual(values(mail, "DNS", "Answer"), [
            "lab.example MX 10 mail.lab.example", "lab.example MX 20 backup.lab.example"])
        self.assertEqual(field(mail, "DNS", "Additional")["value"],
                         "mail.lab.example A 203.0.113.25")
        self.assertEqual(len(values(layers("dns-records", 9), "DNS", "Answer")), 3)
        referral = layers("dns-walk", 1)
        self.assertEqual(field(referral, "DNS", "Answers")["value"], "0")
        self.assertEqual(field(referral, "DNS", "Authority")["value"],
                         "example NS a.nic.example")
        self.assertEqual(field(referral, "DNS", "Additional")["value"],
                         "a.nic.example A 198.51.100.2")
        self.assertEqual(field(referral, "DNS", "From the source (AA)")["value"], "no")
        self.assertEqual(field(layers("dns-walk", 5), "DNS", "From the source (AA)")["value"],
                         "yes")
        third = scenarios.build("dns-walk")[2][2]
        self.assertEqual(socket.inet_ntoa(third[16:20]), "198.51.100.2")   # follows the glue

        # lesson 9: cookie, body and its length, redirect, the empty line, 304
        ok = scenarios.build("http-session")[6][2]
        found = layers("http-session", 6)
        self.assertEqual(field(found, "HTTP", "Set-Cookie")["value"], "session=abc123")
        body = field(found, "HTTP", "Body")
        self.assertEqual(field(found, "HTTP", "Content-Length")["value"], "13")
        self.assertEqual(body["end"] - body["start"], 13)
        self.assertEqual(ok[body["start"] - 4:body["start"]].hex(" "), "0d 0a 0d 0a")
        self.assertEqual(field(layers("http-session", 7), "HTTP", "Cookie")["value"],
                         "session=abc123")
        self.assertEqual(field(layers("http-session", 8), "HTTP", "Location")["value"], "/new")
        post = field(layers("http-session", 11), "HTTP", "Body")
        self.assertIn("title=Hello&text=First+note", post["value"])
        self.assertEqual(field(layers("http-session", 15), "HTTP", "If-None-Match")["value"],
                         '"v1"')
        self.assertEqual(values(layers("http-session", 16), "HTTP", "Body"), [])

        # lesson 10: the refusal, and the ICMP error that quotes the packet
        refused = layers("open-and-closed", 9)
        self.assertIn("RST", field(refused, "TCP", "Flags")["value"])
        error = layers("open-and-closed", 11)
        self.assertEqual([x["name"] for x in error], ["Link", "IPv4", "ICMP"])
        self.assertEqual(field(error, "ICMP", "Packet that caused this")["value"],
                         "UDP from 192.168.50.10 to 203.0.113.10, port 51502 to port 33434")

        # lesson 11: the four NTP times, mDNS is DNS, SSDP is HTTP text
        clock = layers("everyday", 1)
        self.assertTrue(field(clock, "NTP", "Origin time (T1)")["value"].endswith(":20.000 UTC"))
        self.assertTrue(field(clock, "NTP", "Receive time (T2)")["value"].endswith(":20.270 UTC"))
        self.assertTrue(field(clock, "NTP", "Transmit time (T3)")["value"].endswith(":20.271 UTC"))
        self.assertIn("1 step from a reference clock", field(clock, "NTP", "Stratum")["value"])
        printer = layers("everyday", 3)
        self.assertEqual(field(printer, "mDNS", "From the source (AA)")["value"], "yes")
        self.assertEqual(field(printer, "mDNS", "Additional")["value"],
                         "lab-printer.local A 192.168.50.20")
        self.assertEqual(socket.inet_ntoa(scenarios.build("everyday")[3][2][16:20]),
                         "224.0.0.251")
        self.assertEqual(field(layers("everyday", 5), "SSDP", "Status line")["value"],
                         "HTTP/1.1 200 OK")

    def test_never_raises_on_cut_or_random_packets(self):
        for name in ("two-programs", "dns-records", "open-and-closed", "everyday"):
            for _, _, data in scenarios.build(name):
                for cut in range(len(data)):
                    dissect(0x0800, data[:cut])
                    decode.decode(0x0800, data[:cut])
        for _ in range(300):
            self.assertIn(type(dnsmsg.parse(os.urandom(60))), (dict, type(None)))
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
            for tool in re.findall(r'data-tool="([^"]+)"', html):
                self.assertIn(tool, ("dns-lookup", "http-practice"), path.stem)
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


class FakeDnsServer:
    """Answers DNS questions on 127.0.0.1 with records made by the lesson code."""

    def __init__(self, answer):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.seen = []
        self.answer = answer
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                query, sender = self.sock.recvfrom(4096)
            except OSError:
                return
            self.seen.append(query)
            reply = self.answer(query)
            if reply:
                self.sock.sendto(reply, sender)

    def close(self):
        self.sock.close()


class LookupTests(unittest.TestCase):
    def test_a_lookup_sends_one_question_and_reads_the_whole_answer(self):
        def answer(query):
            ident = struct.unpack("!H", query[:2])[0]
            return scenarios.dns_message(
                ident, scenarios.R_OK, "lab.example", scenarios.MX,
                answers=[("lab.example", scenarios.MX, 3600, (10, "mail.lab.example"))],
                additional=[("mail.lab.example", scenarios.A, 300, "203.0.113.25")])

        server = FakeDnsServer(answer)
        self.addCleanup(server.close)
        result = lookup.lookup("Lab.Example.", "mx", server="127.0.0.1", port=server.port)
        self.assertEqual(len(server.seen), 1)
        question = dnsmsg.parse(server.seen[0])
        self.assertEqual((question["questions"][0]["name"], question["questions"][0]["tname"],
                          question["rd"], question["response"]),
                         ("lab.example", "MX", True, False))
        self.assertEqual(result["answers"], [{"name": "lab.example", "tname": "MX", "ttl": 3600,
                                              "data": "10 mail.lab.example", "keep": "1 hour"}])
        self.assertEqual(result["additional"][0]["data"], "203.0.113.25")
        self.assertEqual((result["result"], result["aa"], result["server"]),
                         ("No error", False, "127.0.0.1"))

    def test_no_such_name_is_a_result_and_silence_is_a_plain_sentence(self):
        missing = FakeDnsServer(lambda q: scenarios.dns_message(
            struct.unpack("!H", q[:2])[0], scenarios.R_NO_NAME, "nosuch.example", scenarios.A))
        self.addCleanup(missing.close)
        result = lookup.lookup("nosuch.example", "A", server="127.0.0.1", port=missing.port)
        self.assertEqual((result["rcode"], result["answers"]), (3, []))
        silent = FakeDnsServer(lambda q: None)
        self.addCleanup(silent.close)
        with self.assertRaisesRegex(lookup.LookupError_, "No answer from the DNS server"):
            lookup.lookup("lab.example", server="127.0.0.1", port=silent.port, timeout=0.2)

    def test_an_answer_with_the_wrong_id_is_ignored(self):
        def answer(query):
            ident = struct.unpack("!H", query[:2])[0]
            return scenarios.dns_message(ident ^ 1, scenarios.R_OK, "lab.example", scenarios.A,
                                         answers=[("lab.example", scenarios.A, 60, "203.0.113.66")])

        server = FakeDnsServer(answer)
        self.addCleanup(server.close)
        with self.assertRaises(lookup.LookupError_):
            lookup.lookup("lab.example", server="127.0.0.1", port=server.port, timeout=0.2)

    def test_names_are_checked_before_anything_is_sent(self):
        for bad in ("", " ", "two words.example", "-lead.example", "a..b", "x" * 64 + ".example",
                    "lab.example/path", "lab.example;x", "a" * 254):
            with self.assertRaises(lookup.LookupError_, msg=bad):
                lookup.clean_name(bad, "A")
        with self.assertRaises(lookup.LookupError_):
            lookup.lookup("lab.example", "AXFR", server="127.0.0.1", port=9)
        self.assertEqual(lookup.clean_name("203.0.113.10", "PTR"), "10.113.0.203.in-addr.arpa")
        self.assertEqual(lookup.clean_name("_ipp._tcp.Lab.Example.", "PTR"), "_ipp._tcp.lab.example")

    def test_the_dns_server_comes_from_the_system_settings(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf") as conf:
            conf.write("# made by a test\nsearch lab.example\nnameserver 192.0.2.53\n"
                       "nameserver 192.0.2.54\n")
            conf.flush()
            self.assertEqual(lookup.resolver(conf.name), "192.0.2.53")
        with self.assertRaises(lookup.LookupError_):
            lookup.resolver("/nonexistent/resolv.conf")


class PracticeServerTests(unittest.TestCase):
    def setUp(self):
        self.server = practice.PracticeServer()
        self.port = self.server.start()["port"]
        self.addCleanup(self.server.stop)

    def get(self, method, path, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body, headers or {})
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response.status, dict(response.getheaders()), data

    def test_each_page_shows_one_idea_of_the_http_lesson(self):
        status, headers, body = self.get("GET", "/")
        self.assertEqual((status, headers["ETag"], int(headers["Content-Length"])),
                         (200, '"v1"', len(body)))
        self.assertIn("Set-Cookie", headers)
        self.assertEqual(headers["Server"], "netra-practice")
        status, headers, body = self.get("GET", "/", {"If-None-Match": '"v1"'})
        self.assertEqual((status, body), (304, b""))
        status, headers, _ = self.get("GET", "/old")
        self.assertEqual((status, headers["Location"]), (301, "/new"))
        self.assertEqual(self.get("GET", "/new")[0], 200)
        self.assertEqual(self.get("GET", "/missing")[0], 404)
        self.assertEqual(self.get("GET", "/../../etc/passwd")[0], 404)
        status, headers, _ = self.get("POST", "/notes", body=b"title=Hello")
        self.assertEqual((status, headers["Location"]), (201, "/notes/1"))
        self.assertEqual(self.get("POST", "/notes", {"Content-Length": "999999"})[0], 413)

    def test_it_listens_on_this_computer_only_and_stops(self):
        self.assertEqual(self.server._server.server_address[0], "127.0.0.1")
        self.assertEqual(self.server.start()["port"], self.port)     # starting twice is harmless
        self.assertEqual(self.server.stop(), {"running": False})
        with self.assertRaises(OSError):
            self.get("GET", "/")

    def test_it_stops_by_itself(self):
        short = practice.PracticeServer(run_seconds=0.2)
        short.start()
        deadline = time.time() + 5
        while short.status()["running"] and time.time() < deadline:
            time.sleep(0.05)
        self.assertFalse(short.status()["running"])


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

    def test_lesson_tools(self):
        # a lookup sends a real question, so demo mode (made-up data only) refuses it
        status, refused = self.json("POST", "/api/lookup", {"name": "lab.example"})
        self.assertEqual(status, 409)
        self.assertIn("demo mode", refused["error"])
        self.assertEqual(self.json("POST", "/api/practice", {})[1]["running"], False)
        status, started = self.json("POST", "/api/practice", {"action": "start"})
        self.assertEqual((status, started["running"]), (200, True))
        self.assertEqual(started["url"], f"http://127.0.0.1:{started['port']}")
        self.assertEqual(self.json("POST", "/api/practice", {"action": "stop"})[1]["running"], False)
        self.assertEqual(self.json("POST", "/api/practice", {"action": "explode"})[0], 400)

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
