"""vsftpd logs. Logs here are SYNTHETIC (made-up users, addresses and files in vsftpd's documented layout). A real-sample check runs when
ARGUS_VSFTPD_SAMPLE names plaso's test_data/vsftpd.log (downloaded in CI with a pinned sha256, never committed); it is compared with the
count and value plaso's own vsftpd parser test asserts."""
import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core")]
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import vsftpd as P  # noqa: E402
from argus_core.engine.results import Result  # noqa: E402
from argus_core.engine.vsftpd_rules import artifact, run_vsftpd  # noqa: E402


def ln(t, pid, rest):
    return f"Tue Mar  3 {t} 2026 [pid {pid}] {rest}\n"


LOG = ("".join(ln(f"10:00:0{i}", 10, '[admin] FAIL LOGIN: Client "203.0.113.77"') for i in range(6))
       + ln("10:00:09", 11, '[admin] OK LOGIN: Client "203.0.113.77"')
       + ln("10:01:00", 12, '[admin] OK UPLOAD: Client "203.0.113.77", "/var/www/html/up/s.php", 1200 bytes, 50.00Kbyte/sec')
       + ln("10:02:00", 13, '[ftp] OK LOGIN: Client "::ffff:198.51.100.4", anon password "evil@example.com"')
       + ln("10:02:05", 13, '[ftp] OK UPLOAD: Client "::ffff:198.51.100.4", "/pub/incoming/tool.zip", 5000 bytes, 10.00Kbyte/sec')
       + "".join(ln("10:03:00", 14, f'[bob] OK DOWNLOAD: Client "10.0.0.8", "/data/f{i}.csv", 1000 bytes, 1.00Kbyte/sec') for i in range(120))
       + ln("10:04:00", 15, '[bob] OK DELETE: Client "10.0.0.8", "/data/f1.csv"')
       + ln("10:04:01", 15, '[bob] OK RENAME: Client "10.0.0.8", "/data/a", "/data/b"'))


def run(text):
    a = artifact(P.parse(text))
    r = Result("ok", "t")
    run_vsftpd(r, a, "ev", "0" * 64)
    return a, r


def rules(r):
    return sorted((i.data["rule"], i.severity) for i in r.items if i.kind == "finding")


class Parse(unittest.TestCase):
    def test_detect(self):
        self.assertEqual(classify_head(LOG.encode(), len(LOG))["evidence_type"], "ftp_server_log")
        t = b"Mon Jun  6 18:43:28 2016 something else\n"
        self.assertNotEqual(classify_head(t, len(t))["evidence_type"], "ftp_server_log")

    def test_fields(self):
        k = P.parse(LOG)
        e = k["events"]
        self.assertEqual((len(e), k["unmatched_lines"]), (132, 0))
        self.assertEqual((e[0]["status"], e[0]["command"], e[0]["user"], e[0]["time"], e[0]["time_zone"]), ("FAIL", "LOGIN", "admin", "2026-03-03T10:00:00", "none"))
        self.assertEqual((e[8]["client"], e[8]["anonymous"]), ("198.51.100.4", True))
        self.assertNotIn("evil@example.com", repr(k))                           # anonymous passwords are never kept
        self.assertEqual((e[7]["path"], e[7]["bytes"]), ("/var/www/html/up/s.php", 1200))
        self.assertEqual((e[-1]["path"], e[-1]["new_path"]), ("/data/a", "/data/b"))


class Rules(unittest.TestCase):
    def test_rules(self):
        a, r = run(LOG)
        self.assertEqual(rules(r), [("ftp_anonymous_upload", "medium"), ("ftp_bulk_download", "medium"), ("ftp_executable_upload", "high"),
                                    ("ftp_login_after_failures", "high"), ("ftp_login_failures", "medium")])
        after = next(i for i in r.items if i.kind == "finding" and i.data["rule"] == "ftp_login_after_failures")
        self.assertEqual((after.basis[0].locator, after.data["failures"]), ("line 7", 6))
        self.assertEqual(r.timeline, [])                                        # local times: not on the UTC timeline
        self.assertEqual(sum(1 for i in r.items if i.kind == "observation" and i.data["artifact"] == "ftp_login"), 2)

    def test_ordinary_is_quiet(self):
        t = ln("09:00:00", 1, '[bob] OK LOGIN: Client "10.0.0.8"') + ln("09:00:01", 2, '[bob] OK UPLOAD: Client "10.0.0.8", "/home/bob/report.pdf", 10 bytes, 1.00Kbyte/sec')
        a, r = run(t)
        self.assertEqual(rules(r), [])


class Adversarial(unittest.TestCase):
    def test_noise(self):
        t = LOG + "garbage\n" + ln("10:05:00", 16, '[x] OK UPLOAD: Client "1.2.3.4", "' + "a" * 5000 + '", 1 bytes') + ln("10:05:00", 99, '[' + "u" * 100 + '] OK LOGIN: Client "1.2.3.4"')
        t += "Tue Feb 30 10:00:00 2026 [pid 1] [x] OK LOGIN: Client \"1.2.3.4\"\n"
        a, r = run(t)
        k = P.parse(t)
        self.assertGreaterEqual(k["unmatched_lines"], 3)
        self.assertIsNone(k["events"][-1]["time"])                                # impossible date kept as an entry without a time


class Reference(unittest.TestCase):
    def test_plaso_sample(self):
        p = os.environ.get("ARGUS_VSFTPD_SAMPLE")
        if not p:
            self.skipTest("ARGUS_VSFTPD_SAMPLE not set")
        data = Path(p).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), "c24da8b269e77d0afd2813e45ad93e6f6c4fe4afa45038275e2b74630e04f41d")
        self.assertEqual(classify_head(data[:2048], len(data))["evidence_type"], "ftp_server_log")
        k = P.parse(data.decode("utf-8"))
        self.assertEqual((len(k["events"]), k["unmatched_lines"]), (25, 0))          # plaso: 25 event_data
        e = k["events"][12]                                                          # plaso event 12
        self.assertEqual((e["time"], e["command"], e["status"], e["user"], e["client"], e["path"]),
                         ("2016-06-10T14:24:19", "DOWNLOAD", "OK", "jean", "192.168.1.7", "/home/jean/trains/how-thomas-the-tank-engine-works-1.jpg"))
        r = Result("ok", "t")
        run_vsftpd(r, artifact(k), "ev", "0" * 64)
        self.assertEqual(rules(r), [("ftp_anonymous_upload", "medium")])           # the sample's anonymous user uploads 7 files


if __name__ == "__main__":
    unittest.main()
