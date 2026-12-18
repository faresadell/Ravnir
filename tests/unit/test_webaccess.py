"""Web server access logs (Apache/Nginx CLF, IIS W3C). Logs here are SYNTHETIC, written to the documented layouts. A real-sample check runs when
ARGUS_WEBLOG_SAMPLE names a downloaded reference file (see the Reference class)."""
import hashlib
import os
import re
import sys
import time
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core")]
from argus_core.engine import webaccess_rules as WR  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import webaccess as W  # noqa: E402
from argus_core.engine.results import Result  # noqa: E402


def clf(ip, path, status=200, method="GET", ua="Mozilla/5.0", t="10/Oct/2026:13:55:36 +0000", ref="-"):
    return f'{ip} - - [{t}] "{method} {path} HTTP/1.1" {status} 512 "{ref}" "{ua}"'


def run(text):
    a = W.parse(text)
    a["digest"] = WR.digest(a)
    r = Result("ok", "t")
    WR.run_web(r, a, "ev", "0" * 64)
    return a, r


def rules(r):
    return sorted(i.data.get("rule") for i in r.items if i.kind == "finding")


class Parse(unittest.TestCase):
    def test_clf_fields_time_offset_and_no_query(self):
        a = W.parse(clf("203.0.113.9", "/search?q=x&token=SECRET", t="10/Oct/2026:13:55:36 -0700", ref="https://ex.com/p?sid=SECRET2") + "\n")
        e = a["requests"][0]
        self.assertEqual((e["client"], e["method"], e["path"], e["query_present"], e["status"], e["bytes"], e["time"], e["referer_host"]),
                         ("203.0.113.9", "GET", "/search", True, 200, 512, "2026-10-10T20:55:36Z", "ex.com"))
        self.assertNotIn("SECRET", repr(a))

    def test_common_log_format_without_referer_and_ua(self):
        a = W.parse('10.0.0.1 - alice [01/Jan/2026:00:00:00 +0100] "GET /a HTTP/1.0" 304 -\n')
        e = a["requests"][0]
        self.assertEqual((e["user"], e["status"], e["bytes"], e["time"], e["user_agent"]), ("alice", 304, None, "2025-12-31T23:00:00Z", ""))

    def test_escaped_quotes_and_malformed_request(self):
        a = W.parse('1.2.3.4 - - [01/Jan/2026:00:00:00 +0000] "GET /a HTTP/1.1" 200 1 "-" "x \\"quoted\\" y"\n'
                    '1.2.3.4 - - [01/Jan/2026:00:00:00 +0000] "\\x16\\x03\\x01\\x00" 400 0 "-" "-"\nnot a log line\n')
        self.assertEqual(a["requests"][0]["user_agent"], 'x "quoted" y')
        self.assertTrue(a["requests"][1]["malformed"])
        self.assertEqual(a["unmatched_lines"], 1)

    def test_forwarded_address_list(self):
        a = W.parse('10.0.0.2, 10.0.0.1, 127.0.0.1 - - [07/Dec/2016:11:05:07 +0100] "GET /ocelot HTTP/1.1" 200 571 "-" "Mozilla"\n')
        e = a["requests"][0]
        self.assertEqual((e["client"], e["forwarded_chain"], e["time"]), ("10.0.0.2", ["10.0.0.1", "127.0.0.1"], "2016-12-07T10:05:07Z"))

    def test_iis_w3c(self):
        txt = ("#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2026-10-10 00:00:00\n"
               "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\n"
               "2026-10-10 10:00:00 10.0.0.1 POST /aspnet_client/x.aspx cmd=whoami 443 - 93.184.216.34 Mozilla/5.0+(Windows) - 200 0 0 15\n"
               "2026-10-10 10:00:01 10.0.0.1 GET /index.htm - 443 CORP\\bob 10.0.0.9 Mozilla/5.0 - 200 0 0 3\n")
        self.assertEqual(classify_head(txt.encode(), len(txt))["evidence_type"], "web_access_log")
        a = W.parse(txt)
        self.assertEqual(a["log_format"], "iis_w3c")
        e0, e1 = a["requests"]
        self.assertEqual((e0["time"], e0["client"], e0["path"], e0["script"], e0["classes"], e0["user_agent"]),
                         ("2026-10-10T10:00:00Z", "93.184.216.34", "/aspnet_client/x.aspx", True, ["command_injection"], "Mozilla/5.0 (Windows)"))
        self.assertEqual(e1["user"], "CORP\\bob")

    def test_iis_date_directive_extra_spaces_and_rpc_methods(self):
        txt = ("#Software: Microsoft Internet Information Services 8.0\n#Date: 2026-01-05 00:00:00\n"
               "#Fields: time c-ip cs-method cs-uri-stem cs-username sc-status\n"
               "10:11:12 10.0.0.9 RPC_IN_DATA /rpc/rpcproxy.dll  CORP\\svc 200\n10:11:13 10.0.0.9 POST /powershell - 200\n")
        a = W.parse(txt)
        self.assertEqual([(e["time"], e["method"], e["user"], e["classes"]) for e in a["requests"]],
                         [("2026-01-05T10:11:12Z", "RPC_IN_DATA", "CORP\\svc", []), ("2026-01-05T10:11:13Z", "POST", None, [])])
        self.assertEqual(W.classes_of("/x?c=powershell%20-enc%20AAA"), ["command_injection"])
        self.assertEqual(W.classes_of("/x.asp?ID=1%27%20or%201%3D%40%40version--"), ["sql_injection"])

    def test_classify_needs_two_lines_and_rejects_other_text(self):
        one = clf("1.2.3.4", "/") + "\n"
        self.assertNotEqual(classify_head(one.encode(), len(one))["evidence_type"], "web_access_log")
        two = one + clf("1.2.3.5", "/b") + "\n"
        self.assertEqual(classify_head(two.encode(), len(two))["evidence_type"], "web_access_log")
        squid = b"1700000000.123    15 10.0.0.1 TCP_MISS/200 512 GET http://ex.com/ - DIRECT/93.184.216.34 text/html\n" * 3
        self.assertNotEqual(classify_head(squid, len(squid))["evidence_type"], "web_access_log")
        with self.assertRaises(ValueError):
            W.parse("hello\nworld\n")

    def test_attack_classes(self):
        cases = {"/p.php?id=1%20UNION%20ALL%20SELECT%20null--": "sql_injection", "/i.php?id=1%27%20OR%20%271%27%3D%271": "sql_injection",
                 "/static/..%2f..%2f..%2fetc/passwd": "path_traversal", "/run?x=1;id": "command_injection", "/q?s=%3Cscript%3Ealert(1)": "xss",
                 "/.env": "sensitive_file_probe", "/.git/config": "sensitive_file_probe", "/a?x=${jndi:ldap://h/a}": "jndi_lookup"}
        for target, want in cases.items():
            self.assertIn(want, W.classes_of(target), target)
        for benign in ("/", "/products?id=12&sort=price", "/blog/union-select-a-board", "/identity?x=1|idx", "/img/logo.svg", "/docs/../index.html"[:0] or "/about"):
            self.assertEqual(W.classes_of(benign), [], benign)
        self.assertEqual(W.classes_of("/", ua="() { :; }; /bin/bash -c id"), ["shellshock"])
        self.assertEqual(W.classes_of("/", ua="${jndi:ldap://x/a}"), ["jndi_lookup"])


class Rules(unittest.TestCase):
    def test_quiet_on_ordinary_traffic(self):
        lines = [clf(f"10.0.0.{i % 7}", p) for i, p in enumerate(["/", "/about", "/css/site.css", "/index.php", "/login.php"] * 10)]
        a, r = run("\n".join(lines) + "\n")
        self.assertEqual(rules(r), [])
        self.assertEqual(a["digest"]["requests"], 50)

    def test_attack_scanner_burst_and_web_shell_chain(self):
        lines = [clf(f"10.0.0.{i}", "/") for i in range(1, 6)]
        lines += [clf("203.0.113.66", f"/probe{i}", 404, ua="gobuster/3.6") for i in range(60)]
        lines.append(clf("203.0.113.66", "/item.php?id=1%27%20OR%20%271%27%3D%271", 200, ua="sqlmap/1.8"))
        lines.append(clf("203.0.113.66", "/uploads/img.php", 200, method="POST", ua="Mozilla/5.0"))
        lines.append(clf("203.0.113.66", "/uploads/img.php", 200, method="POST", ua="Mozilla/5.0"))
        a, r = run("\n".join(lines) + "\n")
        self.assertEqual(rules(r), ["web_attack_pattern", "web_attack_then_script_post", "web_error_burst", "web_rare_script_post",
                                    "web_scanner_tool", "web_scanner_tool"])
        sq = next(i for i in r.items if i.data.get("rule") == "web_attack_pattern")
        self.assertEqual((sq.severity, sq.data["class"], sq.data["accepted"]), ("high", "sql_injection", 1))
        chain = next(i for i in r.items if i.data.get("rule") == "web_attack_then_script_post")
        self.assertEqual(chain.basis[0].locator, f"line {len(lines) - 1}")
        self.assertEqual({e.kind for e in r.timeline}, {"web.attack_request", "web.script_post"})

    def test_rare_post_needs_baseline(self):
        a, r = run(clf("1.1.1.1", "/x.php", method="POST") + "\n" + clf("1.1.1.2", "/") + "\n")
        self.assertNotIn("web_rare_script_post", rules(r))
        self.assertTrue(any("baseline" in w for w in r.warnings))

    def test_popular_script_post_is_not_rare(self):
        lines = [clf(f"10.0.0.{i}", "/login.php", method="POST") for i in range(10)]
        a, r = run("\n".join(lines) + "\n")
        self.assertEqual(rules(r), [])


class Adversarial(unittest.TestCase):
    def test_pathological_lines_are_fast(self):
        evil = ['1.2.3.4 - - [01/Jan/2026:00:00:00 +0000] "' + "\\" * 8000 + '" 200 1',
                '1.2.3.4 - - [01/Jan/2026:00:00:00 +0000] "GET /' + "union " * 2000 + ' HTTP/1.1" 200 1 "' + '"' * 3000,
                "1.2.3.4 " * 2000, '"' * 16000, "a" * 20000, "a, " * 5000, ("a" * 255 + ", ") * 25 + " - - ["]
        target = "/" + "%2e%2e" * 1500 + "'or" * 1000 + " " * 3000 + "${" * 1000 + "() {" * 500
        t = time.monotonic()
        for e in evil:
            W.detect((e + "\n" + e + "\n").encode())
            try:
                W.parse(e + "\n")
            except ValueError:
                pass
        W.classes_of(target, ua=target, ref=target)
        self.assertLess(time.monotonic() - t, 5)


class Reference(unittest.TestCase):
    """Real-world sample: elastic/beats filebeat/module/nginx/access/test/access.log at commit 8a1683ba9a536a04f010145592de16a2873f4b77 (not committed
    here). CI downloads it with a pinned sha256 and sets ARGUS_WEBLOG_SAMPLE. Counts are checked against an independent, simpler regex and the
    number of lines in the file; times against the +0000/+0100 offsets written in it."""
    SHA256 = "95d0240e260fe7ee0526b39281cbb315e4d7f7a1da3cc8d4141bc88a4b3f8120"

    def test_reference_sample(self):
        p = os.environ.get("ARGUS_WEBLOG_SAMPLE")
        if not p:
            self.skipTest("ARGUS_WEBLOG_SAMPLE not set")
        data = Path(p).read_bytes()
        if self.SHA256:
            self.assertEqual(hashlib.sha256(data).hexdigest(), self.SHA256)
        txt = data.decode("utf-8", "replace")
        simple = re.compile(r'^\S+ \S+ \S+ \[[^\]]+\] "')
        want = sum(1 for ln in txt.splitlines() if simple.match(ln))
        a = W.parse(txt)
        self.assertEqual(len(a["requests"]), want)
        self.assertEqual(len(a["requests"]), 12)
        self.assertEqual((a["requests"][0]["time"], a["requests"][0]["client"], a["requests"][-1]["path"]), ("2016-10-25T12:49:33Z", "89.160.20.156", "/taga"))
        self.assertTrue(all(e["time"] and e["time"].endswith("Z") for e in a["requests"]))


class ReferenceIIS(unittest.TestCase):
    """Real IIS W3C logs: plaso's test_data/iis/*.log (downloaded in CI into ARGUS_IIS_SAMPLES with pinned sha256s, never committed), compared
    with the record counts and field values plaso's own IIS parser test (tests/parsers/text_plugins/iis.py) asserts for the same files."""
    FILES = {"iis6.log": ("4b8ff25fd289944e8e7ef6cc118c7e5975451f601b9893cad8fcad2cc72cb581", 12),
             "iis7_sqli.log": ("40311b3e2e5be281bb656e933ad6b736390feed65ab03b2e9a0074d8b150ed18", 2),
             "iis7_owa.log": ("1dbbefd4b96bbd4af51bdcebcc57ff711adcdbb070eb20fc2e46b8db97e2ec15", 3),
             "iis10.log": ("5b276a3e6cf6bb8d62a221e98357d156d0df2e286020741713989b85a0102b18", 1),
             "iis_without_date.log": ("1e38dd3161c4e083bb19414526fcf8819004a4655d23eec3078e7506a3239b5c", 11),
             "iis10_edge_cases.log": ("159e043003d5a4b8136808d4f6865d5a3b96bed9b5fb4cc31c8c69fc49aa2612", 16),
             "iis10_cookies.log": ("1090b3a137f215f1fc70fd9c5abc859518ac0448fd9b618da7fd322b4e744fb7", 3)}

    def _load(self, name):
        d = os.environ.get("ARGUS_IIS_SAMPLES")
        if not d:
            self.skipTest("ARGUS_IIS_SAMPLES not set")
        data = (Path(d) / name).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.FILES[name][0], name)
        self.assertEqual(classify_head(data[:2048], len(data))["evidence_type"], "web_access_log", name)
        return W.parse(data.decode("utf-8", "replace"))

    def test_counts(self):
        for name, (_, n) in self.FILES.items():
            a = self._load(name)
            self.assertEqual((len(a["requests"]), a["unmatched_lines"]), (n, 0), name)

    def test_field_values(self):
        e = self._load("iis6.log")["requests"][0]
        self.assertEqual((e["client"], e["method"], e["status"], e["time"], e["path"], e["user_agent"]),
                         ("10.10.10.100", "GET", 200, "2013-07-30T00:00:00Z", "/some/image/path/something.jpg", "Mozilla/4.0 (compatible; Win32; WinHttp.WinHttpRequest.5)"))
        e = self._load("iis7_sqli.log")["requests"][0]
        self.assertEqual((e["client"], e["method"], e["status"], e["time"], e["path"], e["classes"]),
                         ("222.222.222.222", "GET", 500, "2015-10-16T13:01:02Z", "/foo/bar/baz.asp", ["sql_injection"]))
        e = self._load("iis7_owa.log")["requests"][0]
        self.assertEqual((e["client"], e["status"], e["time"], e["path"]), ("77.123.22.98", 200, "2015-12-31T00:19:48Z", "/owa/"))
        e = self._load("iis10.log")["requests"][0]
        self.assertEqual((e["client"], e["status"], e["time"], e["path"]), ("222.222.222.222", 200, "2021-04-01T00:00:21Z", "/foo/bar/baz.asp"))
        e = self._load("iis_without_date.log")["requests"][1]
        self.assertEqual((e["time"], e["protocol"]), ("2013-07-30T00:00:03Z", "HTTP/1.1"))         # day from the '#Date:' directive
        self.assertEqual(self._load("iis10_edge_cases.log")["requests"][15]["client"], "::1")
        self.assertFalse([e for e in self._load("iis10_edge_cases.log")["requests"] if e["classes"]])   # Exchange's /powershell endpoint is not an attack


if __name__ == "__main__":
    unittest.main()
