"""TeamViewer logs. Logs here are SYNTHETIC (made-up IDs, accounts and messages in the documented layouts). A real-sample check runs when
ARGUS_TEAMVIEWER_SAMPLES names a folder holding plaso's test_data/teamviewer files connections_incoming.txt, Connections.txt and
TeamViewer15_Logfile.log (downloaded in CI with pinned sha256s, never committed); they are compared with the counts and values plaso's own
TeamViewer parser tests assert."""
import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core")]
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import teamviewer as T  # noqa: E402
from argus_core.engine.teamviewer_rules import run_teamviewer  # noqa: E402

G1, G2 = "{11111111-2222-3333-4444-555555555555}", "{66666666-7777-8888-9999-000000000000}"
INCOMING = (f"\r\n111222333\tSupport Desk\t01-03-2024 10:15:00\t01-03-2024 10:45:30\tbob\tRemoteControl\t{G1}\t\r\n"
            f"999888777\t\t02-03-2024 23:01:00\t02-03-2024 23:59:59\tSYSTEM\tFileTransfer\t{G2}\t\r\n")
OUTGOING = f"111222333                      01-03-2024 11:00:00             01-03-2024 11:05:00             bob                             RemoteControl                   {G1}\r\n"


def applog(*msgs, offset="UTC+01:00"):
    out = ["2024/03/01 10:00:00.000  100       200  0   Logger started.", "Start:              2024/03/01 10:00:00.000 (" + offset + ")",
           "Version:            15.51.6 (64-bit)"]
    for i, m in enumerate(msgs):
        out.append(f"2024/03/01 10:{10 + i:02d}:00.000  100       200 S0   {m}")
    return ("\r\n".join(out) + "\r\n").encode()


def kind(d):
    c = classify_head(d[:4096], len(d))
    return c["evidence_type"], c["signature"]


def rules(r):
    return sorted((i.data["rule"], i.severity) for i in r.items if i.kind == "finding")


class Parse(unittest.TestCase):
    def test_incoming(self):
        d = INCOMING.encode()
        self.assertEqual(kind(d), ("teamviewer_log", "teamviewer_incoming"))
        x = T.parse(d)
        a, b = x["connections"]
        self.assertEqual((a["line"], a["partner_id"], a["partner_name"], a["start"], a["end"], a["local_account"], a["type"], a["guid"]),
                         (2, "111222333", "Support Desk", "2024-03-01T10:15:00Z", "2024-03-01T10:45:30Z", "bob", "RemoteControl", G1))
        self.assertEqual((b["partner_name"], b["type"]), (None, "FileTransfer"))

    def test_outgoing_utf16(self):
        d = OUTGOING.encode("utf-16")
        self.assertEqual(kind(d), ("teamviewer_log", "teamviewer_outgoing"))
        (c,) = T.parse(d)["connections"]
        self.assertEqual((c["direction"], c["partner_id"], c["start"], c["local_account"]), ("outgoing", "111222333", "2024-03-01T11:00:00Z", "bob"))

    def test_app_log_events_and_offset(self):
        d = applog("CommandHandlerRouting[2]::CreatePassiveSession(): incoming session via de-fra-r1.router.teamviewer.com, protocol Tcp",
                   "Negotiating session encryption: client hello received from 444555666, RSA key length = 4096",
                   *[f"AuthenticationBlocker::Allocate: allocate ok for DyngateID 444555666, attempt number {n}" for n in range(1, 7)],
                   "AuthenticationPasswordLogin_Passive::RunAuthenticationMethod: authentication using fixed password was successful",
                   "Write file C:\\Users\\bob\\Desktop\\tool.exe", "TcpConnectorv4[2]::ConnectEndpoint(): Connecting to endpoint 192.0.2.10:5938")
        self.assertEqual(kind(d), ("teamviewer_log", "teamviewer_app"))
        a = T.parse(d)["app"]
        self.assertEqual(a["utc_offsets"], ["UTC+01:00"])
        self.assertEqual(a["event_counts"], {"incoming_session": 1, "partner": 1, "auth_attempt": 6, "auth_success": 1, "file_transfer": 1, "endpoint": 1})
        f = next(e for e in a["events"] if e["kind"] == "file_transfer")
        self.assertEqual((f["path"], f["local_time"], f["utc"]), ("C:\\Users\\bob\\Desktop\\tool.exe", "2024-03-01T10:19:00.000", "2024-03-01T09:19:00.000Z"))

    def test_not_teamviewer(self):
        for d in (b"a\tb\tc\n", b"2024/03/01 10:00:00.000  100  200  0   hello\n2024/03/01 10:00:01.000  100  200  0   world\n",
                  b"123\tname\t2024-03-01 10:00:00\t2024-03-01 10:00:00\tbob\tRemoteControl\tnot-a-guid\n"):
            self.assertNotEqual(kind(d)[0], "teamviewer_log")
            with self.assertRaises(ValueError):
                T.parse(d)


class Rules(unittest.TestCase):
    def test_connection_findings_and_timeline(self):
        r = run_teamviewer("ev", "0" * 64, T.parse(INCOMING.encode()), False)
        self.assertEqual(rules(r), [("tv_incoming_connection", "medium"), ("tv_incoming_connection", "medium")])
        self.assertEqual([(t.kind, t.normalized_utc) for t in r.timeline], [("win.teamviewer_incoming", "2024-03-01T10:15:00Z"),
                                                                           ("win.teamviewer_incoming", "2024-03-02T23:01:00Z")])
        r = run_teamviewer("ev", "0" * 64, T.parse(OUTGOING.encode()), False)
        self.assertEqual(rules(r), [("tv_outgoing_connection", "low")])

    def test_app_rules(self):
        d = applog("HandleSessionIncoming: Connection incoming, sessionID = 12345",
                   *[f"AuthenticationBlocker::Allocate: allocate ok for DyngateID 444555666, attempt number {n}" for n in range(1, 7)],
                   "authentication using fixed password failed", "Write file C:\\Users\\bob\\Desktop\\tool.exe")
        r = run_teamviewer("ev", "0" * 64, T.parse(d), False)
        self.assertEqual(rules(r), [("tv_app_auth_attempts", "high"), ("tv_app_auth_failure", "medium"), ("tv_app_file_transfer", "medium"),
                                    ("tv_app_incoming_session", "medium")])
        self.assertEqual(sorted({t.kind for t in r.timeline}), ["win.teamviewer_auth_failure", "win.teamviewer_file_transfer", "win.teamviewer_incoming_session"])

    def test_app_without_offset_stays_local(self):
        d = applog("HandleSessionIncoming: Connection incoming, sessionID = 1").replace(b"Start:              2024/03/01 10:00:00.000 (UTC+01:00)\r\n", b"")
        r = run_teamviewer("ev", "0" * 64, T.parse(d), False)
        self.assertEqual(r.timeline, [])
        self.assertTrue(any("stay local" in w for w in r.warnings))


class Adversarial(unittest.TestCase):
    def test_long_lines_and_noise(self):
        d = applog("HandleSessionIncoming: Connection incoming, sessionID = 1", "Version check", "Write file C:\\" + "a" * 100000, "x" * 200000,
                   "client hello received from " + "9" * 50) + b"\xff\xfe garbage\r\n" * 10
        x = T.parse(d)
        self.assertTrue(all(len(e["path"] or "") <= T.MAX_FIELD for e in x["app"]["events"]))
        run_teamviewer("ev", "0" * 64, x, True)

    def test_bad_dates(self):
        d = INCOMING.replace("01-03-2024 10:15:00", "45-13-2024 99:15:00").encode()
        x = T.parse(d)
        self.assertEqual(x["connections"][0]["start"], None)
        run_teamviewer("ev", "0" * 64, x, False)


class Reference(unittest.TestCase):
    SHA256 = {"connections_incoming.txt": "efba1216907ce20e5fb21284deb418a8cde2c33b45d359bf1c09cae93a7ede7d", "Connections.txt": "5ccd255377d2d440bb1cd71dd5e352ac08f012e541f57691545cbea7173a5595", "TeamViewer15_Logfile.log": "7f982f46753070dd78bee9f61d99c1e230e1a03d39c90b6b683a4c08089392cf"}

    def load(self, name):
        p = os.environ.get("ARGUS_TEAMVIEWER_SAMPLES")
        if not p:
            self.skipTest("ARGUS_TEAMVIEWER_SAMPLES not set")
        data = (Path(p) / name).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.SHA256[name])
        self.assertEqual(kind(data)[0], "teamviewer_log")
        x = T.parse(data)
        run_teamviewer("ev", "0" * 64, x, False)
        return x

    def test_incoming(self):
        (c,) = self.load("connections_incoming.txt")["connections"]           # plaso: 1 event
        self.assertEqual((c["type"], c["partner_name"], c["guid"], c["end"], c["local_account"], c["partner_id"], c["start"]),  # plaso: event 0 values
                         ("RemoteControl", "TestUserRedacted", "{b3a4df33-d027-44d5-b50f-4e61115494d4}", "2024-02-16T14:18:36Z", "IEUser", "1660360496",
                          "2024-02-16T14:16:32Z"))

    def test_outgoing(self):
        (c,) = self.load("Connections.txt")["connections"]                    # plaso: 1 event
        self.assertEqual((c["type"], c["guid"], c["partner_id"], c["end"], c["local_account"], c["start"]),  # plaso: event 0 values
                         ("RemoteControl", "{b35110b2-7dc5-4bb9-8d54-ca80953f65f8}", "1660360496", "2024-02-20T13:11:52Z", "IEUser", "2024-02-20T13:10:33Z"))

    def test_app_log(self):
        a = self.load("TeamViewer15_Logfile.log")["app"]
        self.assertEqual(a["entries"], 1013)                                    # plaso: number_of_event_data == 1013
        self.assertEqual(a["utc_offsets"], ["UTC-08:00"])
        inc = next(e for e in a["events"] if e["kind"] == "incoming_session")
        self.assertEqual(inc["utc"], "2024-02-16T14:16:32.444Z")               # agrees with connections_incoming.txt start 14:16:32 UTC
        self.assertEqual(next(e for e in a["events"] if e["kind"] == "auth_success")["method"], "dynamic password")


if __name__ == "__main__":
    unittest.main()
