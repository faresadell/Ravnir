"""Apache 2.4 error logs. Logs here are SYNTHETIC (made-up addresses, paths and messages in Apache's documented default ErrorLogFormat). A real-sample
check runs when ARGUS_APACHE_ERROR_SAMPLE names plaso's test_data/apache_error.log (downloaded in CI with a pinned sha256, never committed); it is
compared with the count and values plaso's own apache_error parser test asserts."""
import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core")]
from argus_core.engine.apacheerr_rules import SEV, artifact, run_apache_error  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import apacheerr as P  # noqa: E402
from argus_core.engine.results import Result  # noqa: E402


def ln(t, mod, lvl, pid, msg, client=None, tid=None):
    c = f" [client {client}]" if client else ""
    p = f"[pid {pid}:tid {tid}]" if tid else f"[pid {pid}]"
    return f"[Tue Mar 03 {t}.000100 2026] [{mod}:{lvl}] {p}{c} {msg}\n"


LOG = (ln("10:00:00", "mpm_event", "notice", 100, "AH00489: Apache/2.4.62 (Unix) configured -- resuming normal operations", tid=100)
       + ln("10:00:01", "core", "error", 200, "AH00126: Invalid URI in request GET /cgi-bin/..%2f..%2f..%2fetc/passwd HTTP/1.1", "203.0.113.9:4000", 201)
       + ln("10:00:02", "core", "error", 200, "AH10244: invalid URI path (/cgi-bin/.%2e/.%2e/.%2e/bin/sh)", "203.0.113.9:4001", 201)
       + ln("10:00:03", "core", "info", 200, "AH00128: File does not exist: /var/www/html/.env", "203.0.113.9:4002", 201)
       + ln("10:00:04", "security2", "error", 201, '[client 198.51.100.2] ModSecurity: Access denied with code 403 (phase 2). [file "/etc/modsec/REQUEST-942.conf"] '
            '[id "942100"] [msg "SQL Injection Attack Detected via libinjection"] [uri "/item.php"]', "198.51.100.2:5000", 202)
       + ln("10:01:00", "php", "warn", 300, "PHP Warning:  system() has been disabled for security reasons in /var/www/html/wp-content/uploads/2026/03/x.php on line 2",
            "203.0.113.50:6000")
       + ln("10:01:01", "", "error", 300, "PHP Parse error:  syntax error, unexpected end of file in /var/www/html/a.php(3) : eval()'d code on line 1", "203.0.113.50:6001")
       + ln("10:02:00", "cgi", "error", 400, "AH01215: sh: 1: wget: not found: /usr/lib/cgi-bin/status.cgi", "192.0.2.77:7000", 401)
       + "".join(ln("10:03:00", "core", "notice", 500, f"AH00052: child pid {600 + i} exit signal Segmentation fault (11)") for i in range(3))
       + "".join(ln("10:04:00", "core", "error", 700, f"AH00128: File does not exist: /var/www/html/p{i}", "192.0.2.200:8000", 701) for i in range(55))
       + ln("10:05:00", "mpm_event", "notice", 100, "AH00491: caught SIGTERM, shutting down", tid=100))


def run(text):
    a = artifact(P.parse(text))
    r = Result("ok", "t")
    run_apache_error(r, a, "ev", "0" * 64)
    return a, r


def rules(r):
    return sorted((i.data["rule"], i.severity) for i in r.items if i.kind == "finding")


class Parse(unittest.TestCase):
    def test_detect(self):
        self.assertEqual(classify_head(LOG.encode(), len(LOG))["evidence_type"], "apache_error_log")
        for t in (b'192.0.2.5 - - [07/Oct/2025:11:02:13 +0200] "GET / HTTP/1.1" 200 512\n',                        # access log
                  b"[Tue Oct 07 11:02:13 2025] [error] [client 192.0.2.5] File does not exist: /var/www/favicon.ico\n",  # Apache 2.2
                  b"[Tue Oct 07 11:02:13.640057 2025] [core:fatal] [pid 2310] Failure\n",                               # not a level
                  b"[Thu Feb 30 11:02:13.640057 2025] [core:error] [pid 2310] Failure\n"):                             # impossible date
            self.assertNotEqual(classify_head(t, len(t))["evidence_type"], "apache_error_log", t)
        t = b"[Tue Oct 07 11:02:13.640057 2025] [:error] [pid 2310] PHP Notice\n"
        self.assertEqual(classify_head(t, len(t))["evidence_type"], "apache_error_log")

    def test_fields(self):
        k = P.parse(LOG)
        e = k["events"]
        self.assertEqual((len(e), k["unmatched_lines"]), (67, 0))
        self.assertEqual((e[1]["module"], e[1]["level"], e[1]["pid"], e[1]["tid"], e[1]["client"], e[1]["client_port"], e[1]["code"], e[1]["time"], e[1]["time_zone"]),
                         ("core", "error", 200, 201, "203.0.113.9", 4000, "AH00126", "2026-03-03T10:00:01.000100", "none"))
        self.assertEqual((e[6]["module"], e[6]["tid"]), (None, None))
        t = ln("10:00:00", "core", "error", 1, "AH00128: File does not exist: /x, referer: http://a.example/", "[2001:db8::1]:443")
        x = P.parse(t)["events"][0]
        self.assertEqual((x["client"], x["client_port"], x["referer"], x["message"]), ("2001:db8::1", 443, "http://a.example/", "AH00128: File does not exist: /x"))
        x = P.parse(ln("10:00:00", "core", "error", 1, "AH00128: File does not exist: /x", "::1:59380"))["events"][0]       # Apache's usual unbracketed IPv6
        self.assertEqual((x["client"], x["client_port"]), ("::1", 59380))


class Rules(unittest.TestCase):
    def test_rules(self):
        a, r = run(LOG)
        self.assertEqual(rules(r), [("apache_cgi_command_output", "high"), ("apache_child_crashes", "low"), ("apache_client_error_burst", "low"),
                                    ("apache_modsecurity_match", "medium"), ("apache_php_disabled_function", "high"), ("apache_php_eval_code", "medium"),
                                    ("apache_php_in_upload_dir", "high"), ("apache_request_command_injection", "high"), ("apache_request_path_traversal", "medium"),
                                    ("apache_request_sensitive_file_probe", "low")])
        f = {i.data["rule"]: i for i in r.items if i.kind == "finding"}
        self.assertEqual((f["apache_request_path_traversal"].data["count"], f["apache_request_path_traversal"].basis[0].locator), (2, "line 2"))
        self.assertEqual(f["apache_modsecurity_match"].data["rule_id"], "942100")
        self.assertEqual(f["apache_php_disabled_function"].data["function"], "system")
        self.assertEqual(f["apache_php_eval_code"].data["php_file"], "/var/www/html/a.php")
        self.assertEqual(f["apache_client_error_burst"].data["count"], 55)
        self.assertEqual(r.timeline, [])                                        # local times: not on the UTC timeline
        self.assertEqual(sum(1 for i in r.items if i.kind == "observation" and i.data.get("artifact") == "apache_lifecycle"), 2)

    def test_ordinary_is_quiet(self):
        t = (ln("09:00:00", "mpm_event", "notice", 1, "AH00489: Apache/2.4.62 configured -- resuming normal operations")
             + ln("09:00:01", "core", "info", 2, "AH00128: File does not exist: /var/www/html/favicon.ico", "10.0.0.8:1")
             + ln("09:00:02", "", "error", 3, "PHP Warning:  Undefined variable $x in /var/www/html/index.php on line 4", "10.0.0.8:2")
             + ln("09:00:03", "ssl", "warn", 1, "AH01909: www.example.com:443:0 server certificate does NOT include an ID which matches the server name"))
        a, r = run(t)
        self.assertEqual(rules(r), [])


class Catalog(unittest.TestCase):
    def test_every_request_class_has_a_catalogued_rule(self):
        from argus_core.engine import rule_catalog as RC
        from argus_core.engine.parsers.webaccess import PATTERNS
        self.assertEqual(sorted(SEV), sorted(PATTERNS))
        for c in SEV:
            self.assertIsNotNone(RC.lookup(f"apache_request_{c}"), c)


class Adversarial(unittest.TestCase):
    def test_noise_and_bounds(self):
        t = "garbage\n" + LOG + ln("11:00:00", "core", "error", 1, "AH00126: Invalid URI in request " + "A" * 20000) + "\x00\xff\n"
        t += "[Tue Mar 03 11:00:00.000000 2026] [core:error] [pid 1] [client " + "x" * 300 + "] y\n"
        k = P.parse(t)
        self.assertGreaterEqual(k["unmatched_lines"], 3)
        a, r = run(t)
        self.assertTrue(all(len(e["message"]) <= 403 for e in a["entries"]))
        self.assertLess(len(repr(a)), 400_000)

    def test_secrets_redacted(self):
        t = ln("10:00:00", "core", "error", 1, "AH00128: File does not exist: /var/www/html/.env?token=abc123SECRET", "198.51.100.1:1")
        a, r = run(t)
        self.assertNotIn("abc123SECRET", repr(a["digest"]))
        self.assertNotIn("abc123SECRET", repr([(i.title, i.detail, i.data) for i in r.items]))


class Reference(unittest.TestCase):
    def test_plaso_sample(self):
        p = os.environ.get("ARGUS_APACHE_ERROR_SAMPLE")
        if not p:
            self.skipTest("ARGUS_APACHE_ERROR_SAMPLE not set")
        data = Path(p).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), "3415aaf21b43703b79c28333788e23e35ab140379bbbf676d0da464d16d658c4")
        self.assertEqual(classify_head(data[:2048], len(data))["evidence_type"], "apache_error_log")
        k = P.parse(data.decode("utf-8"))
        self.assertEqual((len(k["events"]), k["unmatched_lines"]), (7, 0))           # plaso: 7 event_data
        e = k["events"]
        self.assertEqual((e[0]["module"], e[0]["level"], e[0]["pid"], e[0]["tid"], e[0]["client"], e[0]["time"], e[0]["message"]),     # plaso event 0
                         ("mpm_event", "notice", 1021, 1021, None, "2025-10-06T09:15:02.104311", "AH00489: Apache/2.4.62 (Debian) configured -- resuming normal operations"))
        self.assertEqual((e[3]["module"], e[3]["level"], e[3]["pid"], e[3]["tid"], f"{e[3]['client']}:{e[3]['client_port']}", e[3]["time"], e[3]["message"]),
                         ("authz_core", "error", 1188, 1206, "198.51.100.4:61022", "2025-10-06T09:18:10.000412",
                          "AH01630: client denied by server configuration: /var/www/html/admin"))                                     # plaso event 3
        self.assertEqual((e[4]["module"], e[4]["level"], e[4]["pid"], e[4]["tid"], f"{e[4]['client']}:{e[4]['client_port']}", e[4]["time"]),
                         (None, "error", 1190, None, "203.0.113.80:44310", "2025-10-06T09:20:31.774900"))                         # plaso event 4
        r = Result("ok", "t")
        run_apache_error(r, artifact(k), "ev", "0" * 64)
        self.assertEqual(rules(r), [("apache_request_path_traversal", "medium")])   # the sample's '..%2f..%2fetc/passwd' request


if __name__ == "__main__":
    unittest.main()
