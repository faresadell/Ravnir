"""macOS network logs (wifi.log, appfirewall.log). Logs here are SYNTHETIC (made-up hosts, networks and addresses in the layouts airportd and
socketfilterfw write). Real-sample checks run when ARGUS_MACNET_SAMPLES names a folder holding plaso's test_data/wifi.log, wifi_turned_over.log and
appfirewall.log (downloaded in CI with pinned sha256s, never committed); they are compared with the counts and values plaso's own tests assert."""
import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core")]
from argus_core.engine import rule_catalog as RC  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.macnet_rules import artifact, run_macnet  # noqa: E402
from argus_core.engine.parsers import macnet as P  # noqa: E402
from argus_core.engine.results import Result, validate_result  # noqa: E402

WIFI = """Thu Mar  5 08:00:00.001 ***Starting Up***
Thu Mar  5 08:00:01.100 <airportd[91]> airportdProcessDLILEvent: en0 attached (up)
Thu Mar  5 08:00:05.200 <airportd[91]> _processSystemPSKAssoc: No password for network <CWNetwork: 0x7f01> [ssid=CafeFree, bssid=02:11:22:33:44:55, security=None, rssi=-40, channel=<CWChannel: 0x7f02> [channelNumber=6(2GHz), channelWidth={20MHz}], ibss=0] in the system keychain
Thu Mar  5 08:00:09.300 <airportd[91]> _doAutoJoin: Already associated to \u201cCafeFree\u201d. Bailing on auto-join.
Thu Mar  5 09:10:00.400 <airportd[91]> _processSystemPSKAssoc: No password for network <CWNetwork: 0x7f03> [ssid=CorpNet, bssid=02:aa:bb:cc:dd:ee, security=WPA2 Enterprise, rssi=-50, channel=<CWChannel: 0x7f04> [channelNumber=36(5GHz), channelWidth={40MHz}], ibss=0] in the system keychain
Thu Mar  5 09:10:03.500 <airportd[91]> _doAutoJoin: Already associated to \u201cCorpNet\u201d. Bailing on auto-join.
Thu Mar  5 09:20:00.600 <kernel> wl0: powerChange: system wake
"""


def fw(t, msg, pid=87):
    return f"Mar  5 {t} mac-01.local socketfilterfw[{pid}] <Info>: {msg}\n"


FW = (fw("08:00:00", "Dropbox: Allow TCP LISTEN  (in:0 out:1)")
      + fw("08:00:01", "Dropbox: Allow TCP LISTEN  (in:0 out:1)")
      + "Mar  5 08:00:02 --- last message repeated 4 times ---\n"
      + fw("08:01:00", "Skype: Allow TCP CONNECT (in:1 out:0)")
      + fw("08:02:00", "python3.11: Allow TCP LISTEN  (in:0 out:1)")
      + fw("08:02:30", "nc: Allow TCP CONNECT (in:1 out:0)")
      + fw("08:03:00", "Safari: Allow TCP CONNECT (in:0 out:1)")
      + "".join(fw(f"08:1{i // 10}:{i % 10:02d}", f"Stealth Mode connection attempt to TCP 192.168.1.5:{1000 + i} from 198.51.100.7:4{i:04d}") for i in range(25))
      + fw("08:20:00", "Stealth Mode connection attempt to UDP 192.168.1.5:137 from 192.168.1.20:137")
      + fw("08:21:00", "Deny smbd data in from 192.168.1.30:50000 to port 445 proto=6"))


def run(text, kind):
    k = P.parse_wifi(text) if kind == "wifi" else P.parse_appfirewall(text)
    a = artifact(k)
    r = Result("ok", "t")
    run_macnet(r, a, "ev", "0" * 64)
    return a, r


def findings(r):
    return sorted((i.data["rule"], i.severity) for i in r.items if i.kind == "finding")


class Detect(unittest.TestCase):
    def test_types(self):
        self.assertEqual(classify_head(WIFI.encode()[:2048], len(WIFI))["evidence_type"], "macos_wifi_log")
        self.assertEqual(classify_head(FW.encode()[:2048], len(FW))["evidence_type"], "macos_appfirewall_log")
        one = b"Nov  2 04:07:35 DarkTemplar-2.local socketfilterfw[112] <Error>: Logging: creating /var/log/appfirewall.log\n"
        self.assertEqual(P.detect(one)[0], "macos_appfirewall_log")                    # plaso's one-line format check
        other = b"Jan 22 07:52:33 myhostname.myhost.com client[30840]: INFO No new content in image.dd.\n"
        self.assertIsNone(P.detect(other))                                             # plaso's non-matching line, for both plugins
        self.assertIsNone(P.detect(b"Thu Mar  5 08:00:00.001 just some text\nThu Mar  5 08:00:00.002 more text\n"))   # no airportd/kernel/start-up marker


class Wifi(unittest.TestCase):
    def test_fields_and_rules(self):
        a, r = run(WIFI, "wifi")
        d = a["digest"]
        self.assertEqual((a["entries_total"], a["unmatched_lines"], d["startups"]), (7, 0, 1))
        self.assertEqual([(s["ssid"], s["count"], s["first_line"]) for s in d["associated"]], [("CafeFree", 1, 4), ("CorpNet", 1, 6)])
        self.assertEqual([(n["ssid"], n["bssid"], n["security"]) for n in d["networks"]],
                         [("CafeFree", "02:11:22:33:44:55", "None"), ("CorpNet", "02:aa:bb:cc:dd:ee", "WPA2 Enterprise")])
        self.assertEqual(findings(r), [("macwifi_weak_network_join", "low")])
        self.assertEqual([i.basis[0].locator for i in r.items if i.kind == "finding"], ["line 4"])
        self.assertEqual(r.timeline, [])                                               # no year, no zone
        self.assertTrue(all(RC.lookup(i.data["rule"]) for i in r.items if i.kind == "finding"))
        validate_result(r, allowed_evidence=frozenset({"ev"}))

    def test_described_but_not_joined_is_quiet(self):
        text = WIFI.replace("Already associated to \u201cCafeFree\u201d", "Scan found \u201cCafeFree\u201d")
        _a, r = run(text, "wifi")
        self.assertEqual(findings(r), [])


class Firewall(unittest.TestCase):
    def test_fields_and_rules(self):
        a, r = run(FW, "fw")
        d = a["digest"]
        drop = {x["app"]: x for x in d["apps"]}
        self.assertEqual(drop["Dropbox"]["allow"], 6)                                  # 2 lines + "repeated 4 times"
        self.assertEqual(drop["Skype"]["inbound_accepted"], 1)
        self.assertEqual([(x["app"], x["op"]) for x in d["shellish"]], [("python3.11", "LISTEN"), ("nc", "CONNECT")])
        self.assertEqual([(p["src"], p["count"], p["ports"], p["public"]) for p in d["probes"]], [("198.51.100.7", 25, 25, True)])
        self.assertEqual((d["stealth_total"], d["stealth_sources"], d["deny_total"]), (26, 2, 1))
        self.assertEqual(findings(r), [("macfw_interpreter_listening", "medium"), ("macfw_interpreter_listening", "medium"), ("macfw_stealth_probes", "medium")])
        self.assertEqual(r.timeline, [])
        self.assertTrue(all(RC.lookup(i.data["rule"]) for i in r.items if i.kind == "finding"))
        validate_result(r, allowed_evidence=frozenset({"ev"}))

    def test_outbound_only_is_quiet(self):
        text = fw("08:00:00", "python3: Allow TCP CONNECT (in:0 out:1)") + fw("08:00:01", "bash: Allow UDP CONNECT (in:0 out:1)")
        a, r = run(text, "fw")
        self.assertEqual(findings(r), [])

    def test_bounds(self):
        big = "".join(fw("08:00:00", f"Stealth Mode connection attempt to TCP 10.0.0.1:{p} from 10.9.9.{p % 200}:1") for p in range(3000))
        a, r = run(big, "fw")
        self.assertLessEqual(len(a["entries"]), 300)
        self.assertLessEqual(len(a["digest"]["probes"]), 50)
        noise = "garbage\n" * 50 + FW
        a, _r = run(noise, "fw")
        self.assertEqual(a["unmatched_lines"], 50)


class LongValues(unittest.TestCase):
    def test_long_names_give_a_valid_result(self):
        _a, r = run(fw("08:00:00", "/" + "a" * 200 + "/bin/" + "python3" + ": Allow TCP LISTEN  (in:0 out:1)") + fw("08:00:01", "x" * 255 + ": Allow TCP LISTEN  (in:0 out:1)"), "fw")
        validate_result(r, allowed_evidence=frozenset({"ev"}))
        self.assertEqual(findings(r), [("macfw_interpreter_listening", "medium")])
        long_ssid = WIFI.replace("CafeFree", "C" * 64)
        _a, r = run(long_ssid, "wifi")
        self.assertTrue(all(len(i.title) <= 300 for i in r.items))
        validate_result(r, allowed_evidence=frozenset({"ev"}))


SHAS = {"wifi.log": "846f1657369d52ce385206ebcf6009be7c81a54d9b04d240bf2dfb0de72055c6",
        "wifi_turned_over.log": "117d15daf69ef2d3c68a5ed3a8fd80add71a405b419c016ead4b89b62a523f87",
        "appfirewall.log": "74dd5a6ffefc70dc7ba3d97832476473a6346a2c3a6713ecbaee0f340b6c2890"}


class Reference(unittest.TestCase):
    def setUp(self):
        self.dir = os.environ.get("ARGUS_MACNET_SAMPLES")
        if not self.dir:
            self.skipTest("ARGUS_MACNET_SAMPLES not set")

    def read(self, name):
        data = (Path(self.dir) / name).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), SHAS[name])
        return data

    def test_wifi(self):
        data = self.read("wifi.log")
        self.assertEqual(classify_head(data[:2048], len(data))["evidence_type"], "macos_wifi_log")
        k = P.parse_wifi(data.decode("utf-8"))
        self.assertEqual((len(k["events"]), k["unmatched_lines"]), (10, 0))            # plaso: 10 event_data, no warnings
        e1 = k["events"][1]
        self.assertEqual((e1["time_local"], e1["process"], e1["pid"]), ("Nov 14 20:36:37.222", "airportd", 88))   # plaso event 1
        self.assertTrue(e1["message"].startswith("airportdProcessDLILEvent: en0 attached (up)"))
        self.assertEqual((k["associations"][-1]["line"], k["associations"][-1]["ssid"]), (10, "AndroidAP"))      # plaso event 9: connected to AndroidAP
        self.assertEqual([(n["ssid"], n["security"]) for n in k["networks"]], [("AndroidAP", "WPA2 Personal")])
        _a, r = run(data.decode("utf-8"), "wifi")
        self.assertEqual(findings(r), [])
        validate_result(r, allowed_evidence=frozenset({"ev"}))

    def test_wifi_turned_over(self):
        data = self.read("wifi_turned_over.log")
        self.assertEqual(classify_head(data[:2048], len(data))["evidence_type"], "macos_wifi_log")
        k = P.parse_wifi(data.decode("utf-8"))
        self.assertEqual((len(k["events"]), k["unmatched_lines"]), (5, 1))             # the newsyslog turn-over line is not a Wi-Fi entry

    def test_appfirewall(self):
        data = self.read("appfirewall.log")
        self.assertEqual(classify_head(data[:2048], len(data))["evidence_type"], "macos_appfirewall_log")
        k = P.parse_appfirewall(data.decode("utf-8"))
        rep = sum(e.get("repeated", 0) and 1 for e in k["events"])
        self.assertEqual((len(k["events"]) + rep, k["unmatched_lines"]), (47, 0))       # plaso: 47 event_data (46 lines + one "repeated" entry)
        e = k["events"][38]                                                            # plaso event 38
        self.assertEqual((e["time_local"], e["host"], e["pid"], e["level"], e["app"], e["action"], e["proto"], e["op"]),
                         ("Nov 29 22:17:30", "DarkTemplar-2.local", 87, "Info", "Spotify", "allow", "TCP", "LISTEN"))
        self.assertEqual(e.get("repeated"), 1)                                         # plaso event 39 repeats it
        a, r = run(data.decode("utf-8"), "fw")
        self.assertEqual(findings(r), [])                                              # Dropbox, Skype, Spotify, iTunes...: nothing interpreter-like
        validate_result(r, allowed_evidence=frozenset({"ev"}))


if __name__ == "__main__":
    unittest.main()
