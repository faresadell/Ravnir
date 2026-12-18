"""Antivirus product logs (Sophos, Symantec, McAfee Access Protection, Trend Micro). Logs here are SYNTHETIC (tests/fixtures/avfix.py). A real-sample
check runs when ARGUS_AV_SAMPLES names a folder holding plaso's test_data files sav.txt, Symantec.Log, AccessProtectionLog.txt, pccnt35.log and
OfcUrlf.log (downloaded in CI with pinned sha256s, never committed); they are compared with the counts and field values that plaso's own
parser tests assert for the same files."""
import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core"), str(Path(__file__).resolve().parents[1])]
from argus_core.engine.avlog_rules import run_av  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import avlogs as A  # noqa: E402
from fixtures import avfix as F  # noqa: E402


def rules(r):
    return sorted(i.data.get("rule") for i in r.items if i.kind == "finding")


def finding(r, rule):
    return [i for i in r.items if i.kind == "finding" and i.data.get("rule") == rule]


def kind(d):
    return classify_head(d[:4096], len(d))["evidence_type"]


SOPHOS = F.sophos(
    "20240301 101500 Running version 5.31 of data detection (detection engine 3.64.3).",
    '20240301 101512 File "C:\\Users\\bob\\Downloads\\invoice.exe" belongs to virus/spyware \'Troj/Agent-ABC\'.',
    '20240301 101513 The file "C:\\Users\\bob\\Downloads\\invoice.exe" was deleted.',
    "20240301 101900 Virus/spyware 'Mal/Generic-S' detected in '\\\\fs01\\share\\tools\\x.dll'. Cleaning impossible.",
    'Control of "C:\\a.zip" returned something without a time')


class Parse(unittest.TestCase):
    def test_sophos(self):
        self.assertEqual(kind(SOPHOS), "antivirus_log")
        x = A.parse(SOPHOS)
        self.assertEqual((x["product"], x["events_total"], x["unmatched_lines"]), ("sophos_av", 4, 1))
        e = x["events"]
        self.assertEqual([v["kind"] for v in e], ["info", "detection", "remediation", "detection"])
        self.assertEqual((e[1]["threat"], e[1]["path"], e[1]["time"], e[1]["time_zone"]),
                         ("Troj/Agent-ABC", "C:\\Users\\bob\\Downloads\\invoice.exe", "2024-03-01T10:15:12", "none"))
        self.assertEqual((e[2]["action"], e[2]["path"]), ("deleted", "C:\\Users\\bob\\Downloads\\invoice.exe"))
        self.assertEqual((e[3]["threat"], e[3]["path"], e[3]["action"]), ("Mal/Generic-S", "\\\\fs01\\share\\tools\\x.dll", "remediation failed"))

    def test_symantec_time_and_raw_codes(self):
        d = F.symantec((F.sym_time(2023, 12, 31, 23, 59, 58), 5, "Trojan.Gen.2", "C:\\Users\\amy\\AppData\\Local\\Temp\\a.exe", "amy", ""),
                       (F.sym_time(2024, 1, 1, 0, 0, 1), 7, "", "", "SYSTEM", "New virus definition file loaded."))
        self.assertEqual(kind(d), "antivirus_log")
        x = A.parse(d)
        a, b = x["events"]
        self.assertEqual((a["time"], a["kind"], a["threat"], a["user"], a["host"], a["action_code"], a["category"]),
                         ("2023-12-31T23:59:58", "detection", "Trojan.Gen.2", "amy", "WS-TEST01", "5/3/14", "event 5, category 1"))
        self.assertEqual((b["kind"], b["path"], b["text"]), ("info", None, "New virus definition file loaded."))

    def test_mcafee_am_pm_and_port_lines(self):
        d = F.mcafee(("1/2/2024", "12:05:00 AM", "Blocked by Access Protection rule ", "DOM\\bob", "C:\\x\\a.exe", "C:\\y\\b.exe", "Rule A", "Action blocked : Create"),
                     ("1/2/2024", "12:05:00 PM", "Would be blocked by Access Protection rule  (rule is currently not enforced) ", "DOM\\bob", "C:\\x\\a.exe",
                      "C:\\y\\b.exe", "Rule B", "Action blocked : Write"),
                     ("1/2/2024", "1:00:00 PM", "Would be blocked by port blocking rule  (rule is currently not enforced) ", "C:\\x\\c.exe", "Rule P", "10.0.0.5:25"))
        self.assertEqual(kind(d), "antivirus_log")
        e = A.parse(d)["events"]
        self.assertEqual([(v["time"], v["kind"]) for v in e], [("2024-01-02T00:05:00", "blocked"), ("2024-01-02T12:05:00", "would_block"),
                                                                ("2024-01-02T13:00:00", "would_block")])
        self.assertEqual((e[2]["process"], e[2]["rule"], e[2]["target"], e[2]["user"]), ("C:\\x\\c.exe", "Rule P", "10.0.0.5:25", None))

    def test_trend_scan_posix_or_local(self):
        d = F.trend_scan(("20240105", "930", "TROJ_X", "10", "C:\\temp\\", "a.exe", "1704447000"), ("20240105", "0931", "TROJ_X", "10", "C:\\temp\\", "b.exe", ""))
        self.assertEqual(kind(d), "antivirus_log")
        a, b = A.parse(d)["events"]
        self.assertEqual((a["time"], a["time_zone"], a["path"], a["action_code"]), ("2024-01-05T09:30:00Z", "UTC", "C:\\temp\\a.exe", "10"))
        self.assertEqual((b["time"], b["time_zone"]), ("2024-01-05T09:31:00", "none"))

    def test_trend_web_drops_query(self):
        d = F.trend_web(("20240105", "1000", "http://bad.example/p/x.exe?token=SECRET123#f", "4E", "Malware Accomplice", "C:\\u\\wget.exe", "1704448800"),
                        ("20240105", "1001", "https://bad.example/q", "4E", "Malware Accomplice", "C:\\u\\wget.exe", "1704448860"))
        self.assertEqual(kind(d), "antivirus_log")
        x = A.parse(d)
        self.assertEqual(x["product"], "trendmicro_webrep")
        self.assertEqual(x["events"][0]["url"], "http://bad.example/p/x.exe")
        self.assertNotIn("SECRET123", repr(x))

    def test_not_antivirus(self):
        for d in (b"hello world\nsecond line\n", b'127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET / HTTP/1.0" 200 2326\n' * 3,
                  "20240301 101500 backup job started\r\n20240301 101501 backup job done\r\n".encode("utf-16"),
                  b"1/2/2024\t1:00:00 PM\tsomething\tunrelated\n1/2/2024\t1:00:01 PM\tother\tline\n"):
            self.assertNotEqual(kind(d), "antivirus_log")
            with self.assertRaises(ValueError):
                A.parse(d)


class Rules(unittest.TestCase):
    def test_sophos_remediation_outcomes(self):
        r = run_av("ev", "0" * 64, A.parse(SOPHOS), False)
        f = {i.data["threat"]: i for i in finding(r, "av_threat_detected")}
        self.assertEqual((f["Troj/Agent-ABC"].severity, f["Troj/Agent-ABC"].data["remediation"]), ("medium", "deleted"))
        self.assertEqual((f["Mal/Generic-S"].severity, f["Mal/Generic-S"].data["remediation_failed"]), ("high", True))
        self.assertEqual(f["Troj/Agent-ABC"].basis[0].locator, "line 2")
        self.assertEqual(r.timeline, [])
        self.assertTrue(any("local clock" in w for w in r.warnings))
        self.assertTrue(any("1 line(s) did not match" in w for w in r.warnings))

    def test_multiple_locations_threshold(self):
        def log(n):
            return F.sophos(*[f"20240301 1015{i:02d} File \"C:\\share{i}\\w.exe\" belongs to virus/spyware 'W32/Worm-A'." for i in range(n)])
        self.assertNotIn("av_threat_multiple_locations", rules(run_av("ev", "0" * 64, A.parse(log(2)), False)))
        r = run_av("ev", "0" * 64, A.parse(log(3)), False)
        self.assertEqual(finding(r, "av_threat_multiple_locations")[0].data["locations"], 3)

    def test_tamper_attempt_enforced_and_not(self):
        rule = "Common Standard Protection:Prevent termination of McAfee processes"
        d = F.mcafee(("9/27/2013", "2:42:26 PM", "Blocked by Access Protection rule ", "DOM\\u", "C:\\t\\pe.exe", "C:\\McAfee\\a.exe", rule, "Action blocked : Terminate"),
                     ("9/27/2013", "2:43:00 PM", "Would be blocked by Access Protection rule  (rule is currently not enforced) ", "DOM\\u", "C:\\t\\kill.exe",
                      "C:\\McAfee\\b.exe", rule, "Action blocked : Terminate"),
                     ("9/27/2013", "2:44:00 PM", "Blocked by Access Protection rule ", "NT AUTHORITY\\SYSTEM", "C:\\Windows\\svchost.exe", "C:\\x.exe",
                      "Common Maximum Protection:Prevent creation of new executable files in the Windows folder", "Action blocked : Create"))
        r = run_av("ev", "0" * 64, A.parse(d), False)
        t = {i.data["process"]: i for i in finding(r, "av_tamper_attempt")}
        self.assertEqual((t["C:\\t\\pe.exe"].severity, t["C:\\t\\kill.exe"].severity), ("medium", "high"))
        self.assertEqual([i.data["process"] for i in finding(r, "av_access_protection_block")], ["C:\\Windows\\svchost.exe"])

    def test_web_block_and_timeline(self):
        d = F.trend_web(("20240105", "1000", "http://bad.example/x.exe?k=v", "4E", "Malware Accomplice", "C:\\u\\wget.exe", "1704448800"),
                        ("20240105", "1001", "http://bad.example/y.exe", "4E", "Malware Accomplice", "C:\\u\\wget.exe", ""),
                        ("20240105", "1002", "http://odd.example/", "27", "Gambling", "C:\\b\\chrome.exe", "1704448920"))
        r = run_av("ev", "0" * 64, A.parse(d), False)
        f = {i.data["host"]: i for i in finding(r, "av_web_reputation_block")}
        self.assertEqual((f["bad.example"].severity, f["bad.example"].data["count"], f["odd.example"].severity), ("medium", 2, "low"))
        self.assertEqual([(e.kind, e.normalized_utc) for e in r.timeline], [("av.web_block", "2024-01-05T10:00:00Z"), ("av.web_block", "2024-01-05T10:02:00Z")])

    def test_symantec_codes_warning(self):
        d = F.symantec((F.sym_time(2024, 2, 1, 8, 0, 0), 5, "Trojan.Gen.2", "C:\\a.exe", "amy", ""))
        r = run_av("ev", "0" * 64, A.parse(d), False)
        self.assertIn("not decoded", finding(r, "av_threat_detected")[0].detail)
        self.assertTrue(any("Symantec action" in w for w in r.warnings))


class Adversarial(unittest.TestCase):
    def test_bad_values_and_noise(self):
        d = F.trend_scan(("20241332", "2599", "TROJ_X", "10", "C:\\t\\", "a.exe", "99999999999999"), ("20240105", "0931", "TROJ_X", "10", "C:\\t\\", "b.exe", "x"),
                         *[("20240105", "0932", "TROJ_X", "10", "C:\\t\\", f"{i}.exe", "") for i in range(8)])
        x = A.parse(d + b"garbage line\n" + b"20240105<;>" + b"A" * 100000 + b"\n")
        self.assertEqual(x["events"][0]["time"], None)
        self.assertEqual(x["events"][1]["time"], "2024-01-05T09:31:00")
        self.assertEqual(x["unmatched_lines"], 2)
        self.assertTrue(all(len(v or "") <= A.MAX_FIELD for e in x["events"] for v in e.values() if isinstance(v, str)))
        run_av("ev", "0" * 64, x, False)

    def test_truncated_head_and_huge_lines(self):
        line = "20240301 101512 File \"C:\\" + "a" * 50000 + "\" belongs to virus/spyware 'X'."
        d = F.sophos("20240301 101500 Sophos on-access scan started.", line, "20240301 101513 The file \"C:\\q\" was cleaned.")
        self.assertEqual(kind(d[:3000]), "antivirus_log")
        x = A.parse(d)
        self.assertEqual([e["kind"] for e in x["events"]], ["info", "info", "remediation"])   # a 50,000-character path is cut, not matched
        self.assertLessEqual(len(x["events"][1]["text"]), 500)
        run_av("ev", "0" * 64, x, True)


class Reference(unittest.TestCase):
    SHA256 = {"sav.txt": "88523d5d84fd9948eb64119d7cc318610aee7d358a36703ead96454d6d405135",
              "Symantec.Log": "c2ffc87f57b69276ffdb351f1c1fb53ecfb3d10d38a823f0ef1586e1cc9e7e90",
              "AccessProtectionLog.txt": "2d80032134f19094bf422b619ac2a9fb831cea1e98c207373bf5023f4b2d2231",
              "pccnt35.log": "925909947957d937b282bde5d948132ce5819ca33a5fed7bd4b5762683e80ecd",
              "OfcUrlf.log": "e2f7a902ae42a550ac222124622bce8c743cdd0130aadadece75d1632d24d6d3"}

    def load(self, name):
        p = os.environ.get("ARGUS_AV_SAMPLES")
        if not p:
            self.skipTest("ARGUS_AV_SAMPLES not set")
        data = (Path(p) / name).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.SHA256[name])
        self.assertEqual(kind(data), "antivirus_log")
        x = A.parse(data)
        self.assertEqual(x["unmatched_lines"], 0)
        run_av("ev", "0" * 64, x, False)
        return x["events"]

    def test_sophos(self):
        e = self.load("sav.txt")
        self.assertEqual(len(e), 9)                                             # plaso: number_of_event_data == 9
        self.assertEqual((e[0]["time"], e[0]["text"]), ("2010-07-20T18:38:14",  # plaso: event 0 added_time, text
                         'File "C:\\Documents and Settings\\Administrator\\Desktop\\sxl_test_50.com" belongs to virus/spyware \'LiveProtectTest\'.'))

    def test_symantec(self):
        e = self.load("Symantec.Log")
        self.assertEqual(len(e), 8)                                             # plaso: 8
        self.assertEqual((e[1]["time"], e[1]["threat"], e[1]["path"], e[1]["user"], e[1]["host"], e[1]["action_code"]),  # plaso: event 1
                         ("2012-11-30T10:47:29", "W32.Changeup!gen33", "D:\\Twinkle_Prod$\\VM11 XXX\\outside\\test.exe.txt", "davnads", "SQLZZSERVEDD", "5/3/14"))

    def test_mcafee(self):
        e = self.load("AccessProtectionLog.txt")
        self.assertEqual(len(e), 14)                                            # plaso: 14
        self.assertEqual((e[0]["time"], e[0]["user"]), ("2013-09-27T14:42:26", "SOMEDOMAIN\\someUser"))  # plaso: event 0
        self.assertEqual((e[1]["time"], e[1]["process"], e[1]["target"], e[1]["rule"], e[1]["action"], e[1]["text"]),  # plaso: event 1
                         ("2013-09-27T14:42:39", "C:\\Windows\\System32\\procexp64.exe", "C:\\Program Files (x86)\\McAfee\\Common Framework\\FrameworkService.exe",
                          "Common Standard Protection:Prevent termination of McAfee processes", "Action blocked : Terminate", "Blocked by Access Protection rule"))

    def test_trend_scan(self):
        e = self.load("pccnt35.log")
        self.assertEqual(len(e), 3)                                             # plaso: 3
        self.assertEqual((e[1]["time"], e[1]["threat"], e[1]["action_code"], e[1]["category"], e[1]["path"]),  # plaso: event 1
                         ("2018-01-30T14:45:32Z", "Eicar_test_1", "10", "scan type 1", "C:\\temp\\eicar.com_.gstmp"))
        self.assertEqual((e[2]["time"], e[2]["time_zone"]), ("2018-01-30T14:46:00", "none"))  # plaso: event 2, local time

    def test_trend_webrep(self):
        e = self.load("OfcUrlf.log")
        self.assertEqual(len(e), 4)                                             # plaso: 4
        self.assertEqual((e[2]["time"], e[2]["url"], e[2]["category"], e[2]["process"], e[2]["action_code"]),  # plaso: event 2
                         ("2018-01-23T13:17:02Z", "http://www.eicar.org/download/eicar.com", "4E Malware Accomplice", "C:\\Users\\user\\Downloads\\wget.exe",
                          "block mode 1"))
        self.assertIn("credibility score 49", e[2]["text"])


if __name__ == "__main__":
    unittest.main()
