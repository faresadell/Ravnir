"""Windows Defender Firewall logs (pfirewall.log) in the network-log parser. Logs here are SYNTHETIC, written to the documented W3C-style layout.
A real-sample check runs when ARGUS_WINFW_SAMPLE names plaso's test_data/windows_firewall.log (downloaded in CI with a pinned sha256, never
committed); it is compared with the record count and the values plaso's own Windows Firewall parser test asserts."""
import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core")]
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import netlogs as N  # noqa: E402

HEAD = ("#Version: 1.5\n#Software: Microsoft Windows Firewall\n#Time Format: Local\n"
        "#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid\n\n")


def line(act, proto, src, dst, sp, dp, path="RECEIVE", t="2026-10-10 10:00:00"):
    return f"{t} {act} {proto} {src} {dst} {sp} {dp} 52 S 1 0 64240 - - - {path} 4"


class Parse(unittest.TestCase):
    def test_records_actions_and_local_time(self):
        txt = HEAD + "\n".join([line("DROP", "TCP", "203.0.113.5", "10.0.0.5", 51234, 3389), line("ALLOW", "UDP", "10.0.0.5", "10.0.0.1", 55000, 53, "SEND"),
                                "2026-10-10 10:00:02 INFO-EVENTS-LOST - - - - - - - - - - - - 12 - 0", "garbage line"]) + "\n"
        self.assertEqual(classify_head(txt.encode(), len(txt))["signature"], "netlog_windows_firewall")
        p = N.parse(txt.encode())
        a, b = p["events"]
        self.assertEqual((a["source"], a["category"], a["time"], a["time_zone"], a["action"], a["src_ip"], a["dst_port"], a["proto"], a["detail"]),
                         ("windows_firewall", "firewall", "2026-10-10T10:00:00", "none", "deny", "203.0.113.5", 3389, "tcp", "in"))
        self.assertEqual((b["action"], b["detail"]), ("allow", "out"))
        self.assertEqual((p["ignored_lines"], p["unrecognised_lines"]), (1, 1))

    def test_fields_header_is_required(self):
        txt = "#Version: 1.5\n#Software: Microsoft Windows Firewall\n" + line("DROP", "TCP", "1.2.3.4", "10.0.0.5", 1, 2) + "\n"
        self.assertNotEqual(classify_head(txt.encode(), len(txt))["signature"], "netlog_windows_firewall")

    def test_iis_fields_are_not_firewall(self):
        txt = "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time s-ip cs-method cs-uri-stem c-ip sc-status\n"
        self.assertIsNone(N.detect(txt.encode()))


class Reference(unittest.TestCase):
    SHA256 = "186f62517ea40367d77e1c7d4a8111271939123dd5592cb576f75c9241f25600"

    def test_plaso_sample(self):
        p = os.environ.get("ARGUS_WINFW_SAMPLE")
        if not p:
            self.skipTest("ARGUS_WINFW_SAMPLE not set")
        data = Path(p).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.SHA256)
        x = N.parse(data)
        # plaso tests/parsers/text_plugins/winfirewall.py: 15 records (we keep 11 connection records; 3 CLOSE and 1 INFO-EVENTS-LOST are recognised
        # and ignored), and record 7 (the 8th) is 123.45.78.90:80 -> 123.156.78.90:1774 at 2005-04-11T08:06:26
        self.assertEqual((len(x["events"]), x["ignored_lines"], x["unrecognised_lines"]), (11, 4, 0))
        e = next(e for e in x["events"] if e["record"] == 12)
        self.assertEqual((e["time"], e["src_ip"], e["src_port"], e["dst_ip"], e["dst_port"], e["proto"], e["action"]),
                         ("2005-04-11T08:06:26", "123.45.78.90", 80, "123.156.78.90", 1774, "tcp", "deny"))


if __name__ == "__main__":
    unittest.main()
