"""Windows Timeline (ActivitiesCache.db) on SYNTHETIC SQLite databases (tests/fixtures/timelinefix.py): FIXTURE tests, not data from a
Windows system."""
import calendar
import datetime
import json
import sqlite3
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import timelinefix as T  # noqa: E402
from argus_core.engine.parsers import wintimeline as WT  # noqa: E402


def t(*a):
    return calendar.timegm(datetime.datetime(*a).timetuple())


SECRET = b'[{"content":"SHVudGVyMnBhc3M=","formatName":"Text"}]'


class Parse(unittest.TestCase):
    def setUp(self):
        self.s = WT.parse(T.database([
            dict(app="{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\notepad.exe", type=5, start=t(2024, 6, 1, 10), display="notes.txt",
                 content="file:///C:/x/notes.txt?token=abc"),
            dict(app="C:\\Users\\bob\\Downloads\\rclone.exe", type=6, start=t(2024, 6, 1, 11), end=t(2024, 6, 1, 11, 30), duration=1800),
            dict(app="Microsoft.Windows.Explorer", type=10, start=t(2024, 6, 1, 12), clipboard=SECRET)], operations=2))

    def test_activities(self):
        s = self.s
        self.assertEqual((s["kind"], s["activities_total"], s["pending_operations"], s["truncated"]), ("windows_timeline", 3, 2, False))
        self.assertEqual(s["types"], {"open": 1, "in_focus": 1, "clipboard": 1})
        a = {x["type_name"]: x for x in s["activities"]}
        self.assertEqual((a["open"]["app"], a["open"]["display_text"], a["open"]["content"], a["open"]["start"]),
                         ("%System32%\\notepad.exe", "notes.txt", "file:///C:/x/notes.txt?[QUERY]", "2024-06-01T10:00:00Z"))
        self.assertEqual((a["in_focus"]["duration_s"], a["in_focus"]["end"]), (1800, "2024-06-01T11:30:00Z"))
        self.assertEqual([x["start"] for x in s["activities"]], sorted([x["start"] for x in s["activities"]], reverse=True))

    def test_clipboard_content_never_read_into_output(self):
        c = next(x for x in self.s["activities"] if x["type_name"] == "clipboard")
        self.assertEqual((c["clipboard_present"], c["clipboard_length"]), (True, len(SECRET)))
        self.assertNotIn("SHVudGVy", json.dumps(self.s))
        self.assertNotIn("token=abc", json.dumps(self.s))

    def test_app_of(self):
        self.assertEqual(WT.app_of(T.app_id("C:\\x.exe")), ("C:\\x.exe", "windows_win32"))
        self.assertEqual(WT.app_of('[{"application":"Microsoft.Office","platform":"packageId"}]'), ("Microsoft.Office", "packageId"))
        self.assertEqual(WT.app_of("not json"), (None, None))

    def test_bad_times_are_not_converted(self):
        s = WT.parse(T.database([dict(app="x.exe", type=5, start=12)]))
        self.assertIsNone(s["activities"][0]["start"])


class Refusals(unittest.TestCase):
    def test_other_sqlite_and_garbage(self):
        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE urls (id INT)")
        with self.assertRaisesRegex(ValueError, "not a Windows Timeline"):
            WT.parse(con.serialize())
        with self.assertRaises(ValueError):
            WT.parse(b"SQLite format 3\x00" + b"\xff" * 200)


if __name__ == "__main__":
    unittest.main()
