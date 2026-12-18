"""Google Drive desktop client log. Logs here are SYNTHETIC (made-up account, folders and file names in the client's log layout). Real-sample checks run
when ARGUS_GDRIVE_SAMPLES names a folder holding plaso's test_data/gdrive_synclog/sync_log.log and sync_log-osx.log (downloaded in CI with pinned
sha256s, never committed); they are compared with the counts and values plaso's own tests assert."""
import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core")]
from argus_core.engine import rule_catalog as RC  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.gdrive_rules import artifact, run_gdrive  # noqa: E402
from argus_core.engine.parsers import gdrive as P  # noqa: E402
from argus_core.engine.results import Result, validate_result  # noqa: E402

ACCT = "someone@example.com"


def e(t, msg, src="drive_request.py:311", thread="6404:Worker-2", off="+0200"):
    return f"2026-03-03 {t},123 {off} INFO pid=4242 {thread}      {src} {msg}\n"


def ins(t, name, op="InsertFile", reason="CREATE_FILE"):
    return e(t, f"Drive request: {op}(parent_id='1abc', tags=Reason.{reason}(SyncType.UNKNOWN_SYNC_TYPE), name=u'{name}', modified=1) - Write request - {ACCT}")


LOG = (e("10:00:00", "OS: Windows/10.0", src="logging_config.py:295", thread="7780:MainThread")
       + e("10:00:00", "Backup and Sync (build 3.38.7642.3857)", src="logging_config.py:298", thread="7780:MainThread")
       + e("10:00:05", "Drive request: InsertUserFolder(machine_folder_doc_id=u'x', tags=Reason.CREATE_FOLDER(SyncType.UNKNOWN_SYNC_TYPE), name=u'Finance') - Write request - " + ACCT)
       + ins("10:01:00", "Q1 report.pdf")
       + "Response:\n{u'id': u'xyz'}\n"
       + ins("10:02:00", "customers_export.sql.7z")
       + ins("10:03:00", "\\u518d\\u898b.rtf")
       + ins("10:04:00", "Q1 report.pdf", op="UpdateFile", reason="CREATE_REVISION")
       + e("10:05:00", "Drive request: TrashItem(tags=Reason.TRASH_OBJECT(SyncType.UNKNOWN_SYNC_TYPE), item_id=u'q') - Write request - " + ACCT))


def run(text):
    k = P.parse(text)
    a = artifact(k)
    r = Result("ok", "t")
    run_gdrive(r, a, "ev", "0" * 64)
    return k, a, r


def findings(r):
    return sorted((i.data["rule"], i.severity) for i in r.items if i.kind == "finding")


class Parse(unittest.TestCase):
    def test_detect(self):
        self.assertEqual(classify_head(LOG.encode()[:2048], len(LOG))["evidence_type"], "gdrive_sync_log")
        other = "".join(f"2026-03-03 10:00:0{i},123 +0000 INFO pid=1 1:Main      app.py:1 hello\n" for i in range(5)).encode()
        self.assertIsNone(P.detect(other))                                               # the layout alone is not enough: no Drive marker

    def test_fields(self):
        k, _a, _r = run(LOG)
        self.assertEqual((len(k["entries"]), k["orphan_lines"]), (8, 0))
        self.assertEqual(k["entries"][3]["time"], "2026-03-03T08:01:00.123Z")         # +0200 converted to UTC
        self.assertEqual(k["entries"][3]["continuation_lines"], 2)                    # the response dump belongs to the entry before it
        self.assertEqual([(u["op"], u["name"]) for u in k["uploads"]],
                         [("InsertFile", "Q1 report.pdf"), ("InsertFile", "customers_export.sql.7z"), ("InsertFile", "\u518d\u898b.rtf"), ("UpdateFile", "Q1 report.pdf")])
        self.assertEqual([(x["op"], x["reason"]) for x in k["removals"]], [("TrashItem", "TRASH_OBJECT")])
        self.assertEqual([f["name"] for f in k["folders"]], ["Finance"])
        self.assertEqual(k["accounts"], {ACCT: 6})

    def test_rules(self):
        _k, a, r = run(LOG)
        self.assertEqual(findings(r), [("gdrive_archive_upload", "medium")])
        self.assertEqual([i.basis[0].locator for i in r.items if i.kind == "finding"], ["line 7"])
        self.assertEqual(len(r.timeline), 4)
        self.assertTrue(all(t.kind == "cloud.gdrive_upload" for t in r.timeline))
        self.assertTrue(all(RC.lookup(i.data["rule"]) for i in r.items if i.kind == "finding"))
        self.assertEqual(sum(1 for i in r.items if i.kind == "observation" and i.data.get("artifact") == "gdrive_backup_folder"), 1)
        validate_result(r, allowed_evidence=frozenset({"ev"}))

    def test_bulk(self):
        text = LOG + "".join(ins(f"11:{i // 60:02d}:{i % 60:02d}", f"doc{i}.docx") for i in range(60))
        _k, a, r = run(text)
        self.assertIn(("gdrive_bulk_upload", "medium"), findings(r))
        self.assertEqual(len(r.timeline), 64)
        validate_result(r, allowed_evidence=frozenset({"ev"}))

    def test_ordinary_is_quiet(self):
        text = LOG.replace("customers_export.sql.7z", "notes.txt")
        _k, _a, r = run(text)
        self.assertEqual(findings(r), [])

    def test_bounds(self):
        text = LOG + "".join(ins("12:00:00", f"f{i}.txt") for i in range(400)) + "x" * 20000 + "\n"
        k, a, r = run(text)
        self.assertLessEqual(len(r.timeline), 300)
        self.assertLessEqual(len(a["entries"]), 200)
        self.assertLessEqual(max(len(x["message"]) for x in k["entries"]), P.MAX_ENTRY)
        self.assertTrue(any("only the first 300" in w for w in r.warnings))
        validate_result(r, allowed_evidence=frozenset({"ev"}))


SHAS = {"sync_log.log": "a4cae0b93c699fdbab7f85b10cd1959bc4dd2f9bc744fca012513807691cb771",
        "sync_log-osx.log": "8d03a002fb1bd861f0599e0cb76196c175e4684c168db86cf7cd8bba384e43be"}


class Reference(unittest.TestCase):
    def setUp(self):
        self.dir = os.environ.get("ARGUS_GDRIVE_SAMPLES")
        if not self.dir:
            self.skipTest("ARGUS_GDRIVE_SAMPLES not set")

    def read(self, name):
        data = (Path(self.dir) / name).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), SHAS[name])
        self.assertEqual(classify_head(data[:2048], len(data))["evidence_type"], "gdrive_sync_log")
        return data.decode("utf-8")

    def test_windows(self):
        k = P.parse(self.read("sync_log.log"))
        self.assertEqual(len(k["entries"]), 2190)                                      # plaso: 2190 event_data
        e = k["entries"][2]                                                            # plaso event 2
        self.assertEqual((e["time"], e["level"], e["pid"], e["thread"], e["source"], e["message"]),
                         ("2018-01-25T02:25:08.456Z", "INFO", 2376, "7780:MainThread", "logging_config.py:299", "SSL: OpenSSL 1.0.2m  2 Nov 2017"))
        self.assertEqual([u["name"] for u in k["uploads"] if u["op"] == "InsertFile"], ["Cloud_Storage_Forensics_Mattia_Eppifani.pdf", "Test from Local.txt"])
        _k, _a, r = run(self.read("sync_log.log"))
        self.assertEqual(findings(r), [])
        validate_result(r, allowed_evidence=frozenset({"ev"}))

    def test_macos(self):
        k = P.parse(self.read("sync_log-osx.log"))
        self.assertEqual(len(k["entries"]), 2338)                                      # plaso: 2338 event_data
        e = k["entries"][0]                                                            # plaso event 0
        self.assertEqual((e["time"], e["pid"], e["thread"], e["source"], e["message"]),
                         ("2018-03-01T20:48:14.224Z", 1730, "140736280556352:MainThread", "logging_config.pyo:295", "OS: Darwin/10.13.3"))
        self.assertEqual(sorted({x["utc_offset"] for x in k["entries"]}), ["+0000", "-0800"])   # plaso: the local offset changes to UTC part way
        self.assertEqual([u["name"] for u in k["uploads"]], [" \u8c22\u8c22.rtf", "\u518d\u898b.rtf"])


if __name__ == "__main__":
    unittest.main()
