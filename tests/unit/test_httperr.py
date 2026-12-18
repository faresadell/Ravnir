"""Windows HTTP.sys error logs (httperr*.log) through the web access-log parser and rules. Logs here are SYNTHETIC (made-up addresses and paths in
HTTP.sys's documented W3C layout). A real-sample check runs when ARGUS_HTTPERR_SAMPLES names a folder holding plaso's test_data/httperr/httperr.log
and httperr_restart.log (downloaded in CI with pinned sha256s, never committed); it is compared with the counts and values plaso's own test asserts."""
import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core")]
from argus_core.engine import rule_catalog as RC  # noqa: E402
from argus_core.engine import webaccess_rules as WR  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import webaccess as W  # noqa: E402
from argus_core.engine.results import Result  # noqa: E402

HEAD = ("#Software: Microsoft HTTP API 2.0\n#Version: 1.0\n#Date: 2026-03-03 10:00:00\n"
        "#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid streamid_ex sc-status s-siteid s-reason s-queuename transport fault-code extended-fault-code\n")


def row(ip, uri="-", status="400", reason="BadRequest", method="GET", t="10:00:01"):
    v = "HTTP/1.1" if uri != "-" else "-"
    m = method if uri != "-" else "-"
    return f"2026-03-03 {t} {ip} 50000 10.0.0.1 443 {v} {m} {uri} - - {status if uri != '-' else '-'} 1 {reason} DefaultAppPool TCP - -\n"


LOG = (HEAD
       + row("203.0.113.9", "/item.aspx?id=1'+AND+1=1--")
       + row("203.0.113.9", "/..%c0%af..%c0%af../windows/win.ini")
       + "".join(row("203.0.113.9", f"/p{i}", status="404", reason="NotFound") for i in range(50))
       + "".join(row("198.51.100.20", reason="Timer_HeaderWait") for _ in range(120))
       + "".join(row("10.0.0.50", reason="Timer_ConnectionIdle") for _ in range(150)))


def run(text):
    a = W.parse(text)
    a["digest"] = WR.digest(a)
    r = Result("ok", "t")
    WR.run_web(r, a, "ev", "0" * 64)
    return a, r


def findings(r):
    return sorted((i.data["rule"], i.data.get("class") or i.data.get("client")) for i in r.items if i.kind == "finding")


class Parse(unittest.TestCase):
    def test_detect_and_fields(self):
        self.assertEqual(classify_head(LOG.encode()[:2048], len(LOG))["evidence_type"], "web_access_log")
        k = W.parse(LOG)
        self.assertEqual((k["log_format"], len(k["requests"]), k["rejected_total"], k["unmatched_lines"]), ("httperr", 52, 270, 0))
        e = k["requests"][0]
        self.assertEqual((e["client"], e["time"], e["method"], e["path"], e["query_present"], e["status"], e["reason"], e["app_pool"], e["server_port"]),
                         ("203.0.113.9", "2026-03-03T10:00:01Z", "GET", "/item.aspx", True, 400, "BadRequest", "DefaultAppPool", 443))
        self.assertEqual(k["rejected_connections"][0], {"reason": "Timer_ConnectionIdle", "client": "10.0.0.50", "count": 150, "first": 177})


class Rules(unittest.TestCase):
    def test_rules(self):
        a, r = run(LOG)
        self.assertEqual(findings(r), [("httperr_client_rejections", "198.51.100.20"), ("httperr_client_rejections", "203.0.113.9"),
                                       ("httperr_slow_request_flood", "198.51.100.20"), ("web_attack_pattern", "path_traversal"),
                                       ("web_attack_pattern", "sql_injection"), ("web_error_burst", "203.0.113.9")])      # 10.0.0.50: idle timeouts only
        self.assertTrue(all(RC.lookup(i.data["rule"]) for i in r.items if i.kind == "finding"))
        o = next(i for i in r.items if i.kind == "observation" and i.data.get("artifact") == "httperr")
        self.assertEqual((o.data["rejected_connections"], o.data["reasons"]["Timer_ConnectionIdle"]), (270, 150))

    def test_idle_timeouts_alone_are_not_a_flood(self):
        a, r = run(HEAD + "".join(row("10.0.0.50", reason="Timer_ConnectionIdle") for _ in range(200)))
        self.assertEqual(findings(r), [])


class SqlProbes(unittest.TestCase):
    def test_scanner_probes_match_and_ordinary_paths_do_not(self):
        for t in ("/test'XOR(1)*!", "/Page'+AND+2*3*8=6*8+AND+'oLjH'!='oLjH%/CookiePolicy", "/(select+198766*667891)/index.js"):
            self.assertIn("sql_injection", W.classes_of(t), t)
        for t in ("/products/select-your-plan", "/o'reilly-and-sons", "/search?q=rock+and+roll", "/a(select)b", "/it's+or+never"):
            self.assertNotIn("sql_injection", W.classes_of(t), t)


class Adversarial(unittest.TestCase):
    def test_noise(self):
        t = LOG + "2026-03-03 10:00:01 too few columns\n" + row("1.2.3.4", "/x", method="g$t")
        k = W.parse(t)
        self.assertGreaterEqual(k["unmatched_lines"], 1)
        self.assertEqual(len(k["requests"]), 52)


class Reference(unittest.TestCase):
    SHA256 = {"httperr.log": "8ce947f620223f05ac8fb51f5d287c3f69e68e1be4fcfe1144fcf2ab03d1fb9e",
              "httperr_restart.log": "3987adafc12417e331d8ce6050f4bdedeaf56823c7947d78bf117d4d25b4841a"}

    def load(self, name):
        d = os.environ.get("ARGUS_HTTPERR_SAMPLES")
        if not d:
            self.skipTest("ARGUS_HTTPERR_SAMPLES not set")
        data = (Path(d) / name).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.SHA256[name])
        self.assertEqual(classify_head(data[:2048], len(data))["evidence_type"], "web_access_log")
        return W.parse(data.decode("utf-8"))

    def test_httperr(self):
        k = self.load("httperr.log")
        self.assertEqual((len(k["requests"]) + k["rejected_total"], k["unmatched_lines"]), (5, 0))      # plaso: 5 event_data
        e = k["requests"][0]                                                                           # plaso event 0
        self.assertEqual((e["client"], e["server"], e["server_port"], e["method"], e["protocol"], e["status"], e["reason"], e["transport"], e["time"]),
                         ("127.0.0.1", "127.0.0.1", 8123, "GET", "HTTP/1.1", 400, "Hostname", "TCP", "2026-10-07T12:24:54Z"))
        self.assertEqual(k["rejected_connections"][0]["reason"], "Verb")                              # plaso event 2: no method, no URI
        self.assertEqual(sorted(x["class"] for x in WR.digest(k)["classes"]), ["sql_injection"])      # "/test'XOR(1)*!"

    def test_restart(self):
        k = self.load("httperr_restart.log")
        self.assertEqual((len(k["requests"]) + k["rejected_total"], k["unmatched_lines"]), (6, 0))    # plaso: 6 event_data, two headers
        rq = k["requests"]
        self.assertEqual((rq[0]["path"], rq[0]["status"], rq[0]["reason"], rq[0]["app_pool"]), ("/default.aspx", 503, "AppOffline", "DefaultAppPool"))
        self.assertEqual(k["rejected_connections"][0], {"reason": "Timer_ConnectionIdle", "client": "192.0.2.11", "count": 1, "first": 6})
        self.assertEqual((rq[3]["client"], rq[3]["method"], rq[3]["status"], rq[3]["reason"], rq[3]["app_pool"], rq[3]["transport"]),
                         ("2001:db8::5%12", "POST", 413, "Request_Too_Large", "MyAppPool", "TCP"))
        self.assertEqual((rq[4]["transport"], rq[4]["reason"]), ("QUIC", "QueueFull"))
        self.assertEqual(sorted(x["class"] for x in WR.digest(k)["classes"]), ["sql_injection"])      # the two scanner probes


if __name__ == "__main__":
    unittest.main()
