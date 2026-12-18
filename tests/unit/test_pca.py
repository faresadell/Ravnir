"""Windows 11 Program Compatibility Assistant logs. Logs here are SYNTHETIC (made-up paths in the documented line layout). A real-sample check
runs when ARGUS_PCA_SAMPLES names a folder holding plaso's test_data PcaAppLaunchDic.txt and PcaGeneralDb0.txt (downloaded in CI with pinned
sha256s, never committed); they are compared with the counts and field values that plaso's own winpca parser test asserts."""
import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core"), str(Path(__file__).resolve().parents[1])]
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import pca as P  # noqa: E402
from argus_core.engine.pca_rules import run_pca  # noqa: E402

DIC = ("C:\\Program Files\\Mozilla Firefox\\firefox.exe|2024-03-01 09:00:00.120\r\n"
       "C:\\Users\\bob\\Downloads\\PsExec64.exe|2024-03-01 10:15:42.007\r\n"
       "E:\\tools\\scan.exe|2024-03-01 10:20:00.000\r\n"
       "C:\\ProgramData\\x\\svc.exe|2024-03-01 10:21:00.5\r\n")
DB0 = ("2024-03-01 11:00:00.100|2|%programfiles%\\vendor\\app.exe|app|vendor inc|1.2.3|0000aaaa|Abnormal process exit with code 0x1\r\n"
       "2024-03-01 11:05:00.200|1|\\users\\bob\\appdata\\local\\temp\\rclone.exe||||0000bbbb|Abnormal process exit with code 0x2\r\n")


def kind(d):
    return classify_head(d[:4096], len(d))["evidence_type"]


def rules(r):
    return sorted((i.data["rule"], i.data["path"]) for i in r.items if i.kind == "finding")


class Parse(unittest.TestCase):
    def test_dic_utf8_utf16_bom_and_no_bom(self):
        for d in (DIC.encode(), DIC.encode("utf-16"), DIC.encode("utf-16-le")):
            self.assertEqual(kind(d), "windows_pca_log")
            x = P.parse(d)
            self.assertEqual((x["kind"], len(x["entries"]), x["unmatched_lines"]), ("pca_launch_dic", 4, 0))
            self.assertEqual((x["entries"][1]["path"], x["entries"][1]["time"]), ("C:\\Users\\bob\\Downloads\\PsExec64.exe", "2024-03-01T10:15:42.007"))
            self.assertEqual(x["entries"][3]["time"], "2024-03-01T10:21:00.500")

    def test_db0_fields(self):
        x = P.parse(DB0.encode("utf-16"))
        self.assertEqual(x["kind"], "pca_general_db")
        e = x["entries"][0]
        self.assertEqual((e["run_status"], e["path"], e["description"], e["vendor"], e["version"], e["program_id"], e["exit_message"]),
                         ("2", "%programfiles%\\vendor\\app.exe", "app", "vendor inc", "1.2.3", "0000aaaa", "Abnormal process exit with code 0x1"))
        self.assertEqual(x["entries"][1]["description"], None)

    def test_not_pca(self):
        for d in (b"a|b\nc|d\n", b"2024-03-01 11:00:00|x|y\n" * 3, b"name|2024-03-01 09:00:00.000\nother|2024-03-01 09:00:00.000\n",
                  b"C:\\x.exe|not a time\nC:\\y.exe|neither\n"):
            self.assertNotEqual(kind(d), "windows_pca_log")
            with self.assertRaises(ValueError):
                P.parse(d)


class Rules(unittest.TestCase):
    def test_dic_rules_and_timeline(self):
        r = run_pca("ev", "0" * 64, P.parse(DIC.encode("utf-16")), False)
        self.assertEqual(rules(r), [("pca_dual_use_tool", "C:\\Users\\bob\\Downloads\\PsExec64.exe"),
                                    ("pca_execution_other_drive", "E:\\tools\\scan.exe"),
                                    ("pca_execution_suspect_path", "C:\\ProgramData\\x\\svc.exe"),
                                    ("pca_execution_suspect_path", "C:\\Users\\bob\\Downloads\\PsExec64.exe")])
        f = next(i for i in r.items if i.kind == "finding" and i.data["rule"] == "pca_dual_use_tool")
        self.assertEqual(f.basis[0].locator, "line 2")
        self.assertEqual([(t.kind, t.normalized_utc) for t in r.timeline][1], ("win.pca_last_launch", "2024-03-01T10:15:42.007Z"))
        self.assertEqual(len(r.timeline), 4)
        self.assertTrue(any("community research" in w for w in r.warnings))

    def test_db0_rules(self):
        r = run_pca("ev", "0" * 64, P.parse(DB0.encode()), False)
        self.assertEqual(rules(r), [("pca_dual_use_tool", "\\users\\bob\\appdata\\local\\temp\\rclone.exe"),
                                    ("pca_execution_suspect_path", "\\users\\bob\\appdata\\local\\temp\\rclone.exe")])
        self.assertEqual({t.kind for t in r.timeline}, {"win.pca_compat_event"})
        self.assertEqual(r.items[0].data["exit_messages"], {"Abnormal process exit with code 0x1": 1, "Abnormal process exit with code 0x2": 1})


class Adversarial(unittest.TestCase):
    def test_noise_bad_times_and_odd_bytes(self):
        d = (DIC * 3 + "C:\\a.exe|2024-13-45 99:00:00.000\r\ngarbage\r\n" + "C:\\" + "a" * 100000 + ".exe|2024-03-01 09:00:00.000\r\n").encode("utf-16-le") + b"\x00"
        x = P.parse(d)
        self.assertEqual(x["unmatched_lines"], 2)
        self.assertTrue(all(len(e["path"]) <= P.MAX_FIELD for e in x["entries"]))
        run_pca("ev", "0" * 64, x, True)


class Reference(unittest.TestCase):
    SHA256 = {"PcaAppLaunchDic.txt": "ef1aba3b6e4ba8cae5b4a55e64e169c3758e19993158c2c3347ef04d81e59417",
              "PcaGeneralDb0.txt": "64a1b129a3ba922b1ad0da01d79afc72b5a7a9519a7cfb39b9f69e1324b9e870"}

    def load(self, name):
        p = os.environ.get("ARGUS_PCA_SAMPLES")
        if not p:
            self.skipTest("ARGUS_PCA_SAMPLES not set")
        data = (Path(p) / name).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.SHA256[name])
        self.assertEqual(kind(data), "windows_pca_log")
        x = P.parse(data)
        self.assertEqual(x["unmatched_lines"], 0)
        run_pca("ev", "0" * 64, x, False)
        return x["entries"]

    def test_dic(self):
        e = self.load("PcaAppLaunchDic.txt")
        self.assertEqual(len(e), 4)                                             # plaso: number_of_event_data == 4
        self.assertEqual((e[0]["path"], e[0]["time"]),                          # plaso: event 0 executable, last_execution_time (+00:00)
                         ("C:\\Program Files\\WindowsApps\\MicrosoftTeams_22287.702.1670.9453_x64__8wekyb3d8bbwe\\msteams.exe", "2022-11-15T00:02:08.476"))

    def test_db0(self):
        e = self.load("PcaGeneralDb0.txt")
        self.assertEqual(len(e), 3)                                             # plaso: 3
        self.assertEqual((e[0]["description"], e[0]["path"], e[0]["exit_message"], e[0]["time"], e[0]["program_id"], e[0]["run_status"], e[0]["vendor"],
                          e[0]["version"]),                                     # plaso: event 0
                         ("microsoft teams updater", "%programfiles%\\windowsapps\\microsoftteams_22287.702.1670.9453_x64__8wekyb3d8bbwe\\msteamsupdate.exe",
                          "Abnormal process exit with code 0x4c7", "2022-11-14T23:37:11.789", "0006132687b1e64961e910ee21d4352afe0800000904", "2",
                          "microsoft corporation", "22287.702.1670.9453"))


if __name__ == "__main__":
    unittest.main()
