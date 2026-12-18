"""Debian/Ubuntu package logs (dpkg.log, apt history.log). Logs here are SYNTHETIC (made-up users and versions in the documented layouts).
A real-sample check runs when ARGUS_PKGLOG_SAMPLES names a folder holding plaso's test_data/dpkg.log and test_data/apt_history.log
(downloaded in CI with pinned sha256s, never committed); they are compared with the counts and values plaso's own parser tests assert."""
import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core")]
from argus_core.engine.classify import LINUX_TYPES, classify_head  # noqa: E402
from argus_core.engine.package_rules import artifact, run_packages  # noqa: E402
from argus_core.engine.parsers import pkglog as P  # noqa: E402
from argus_core.engine.results import Result  # noqa: E402

DPKG = ("2026-03-01 09:00:00 startup archives unpack\n"
        "2026-03-01 09:00:01 install nmap:amd64 <none> 7.94+git20230807-3\n"
        "2026-03-01 09:00:02 status half-installed nmap:amd64 7.94+git20230807-3\n"
        "2026-03-01 09:00:03 configure nmap:amd64 7.94+git20230807-3 <none>\n"
        "2026-03-01 09:00:04 status installed nmap:amd64 7.94+git20230807-3\n"
        "2026-03-01 09:05:00 upgrade openssl:amd64 3.0.2-0ubuntu1.14 3.0.2-0ubuntu1.15\n"
        "2026-03-01 09:06:00 remove auditd:amd64 1:3.0.7-1build1 <none>\n"
        "2026-03-01 09:06:01 purge auditd:amd64 1:3.0.7-1build1 <none>\n"
        "2026-03-01 09:07:00 conffile /etc/ssh/sshd_config keep\n"
        "2026-03-01 09:08:00 trigproc man-db:amd64 2.10.2-1 <none>\n")

APT = ("Start-Date: 2026-03-02  10:00:00\n"
       "Commandline: apt-get install -y socat netcat-openbsd\n"
       "Requested-By: mallory (1001)\n"
       "Install: socat:amd64 (1.7.4.1-3ubuntu4), netcat-openbsd:amd64 (1.218-4ubuntu1, automatic)\n"
       "End-Date: 2026-03-02  10:00:05\n"
       "\n"
       "Start-Date: 2026-03-02  10:10:00\n"
       "Commandline: apt-get purge rsyslog\n"
       "Requested-By: mallory (1001)\n"
       "Purge: rsyslog:amd64 (8.2112.0-2ubuntu2.2)\n"
       "End-Date: 2026-03-02  10:10:02\n"
       "\n"
       "Start-Date: 2026-03-02  10:20:00\n"
       "Commandline: apt-get upgrade -y\n"
       "Upgrade: curl:amd64 (7.81.0-1ubuntu1.15, 7.81.0-1ubuntu1.16)\n"
       "Error: Sub-process /usr/bin/dpkg returned an error code (1)\n"
       "End-Date: 2026-03-02  10:20:30\n")


def run(text):
    a = artifact(P.parse(text))
    r = Result("ok", "t")
    run_packages(r, a, "ev", "0" * 64)
    return a, r


def rules(r):
    return sorted((i.data["rule"], i.data["package"]) for i in r.items if i.kind == "finding")


class Detect(unittest.TestCase):
    def test_types(self):
        self.assertIn("linux_package_log", LINUX_TYPES)
        self.assertEqual(classify_head(DPKG.encode(), len(DPKG))["signature"], "dpkg_log_lines")
        self.assertEqual(classify_head(APT.encode(), len(APT))["signature"], "apt_history_block")
        self.assertEqual(classify_head(b"2009-02-25 11:45:23 conffile /etc/X11/Xsession keep\n", 52)["evidence_type"], "linux_package_log")  # plaso's one-line check

    def test_not_package_logs(self):
        for t in (b"Jan 22 07:52:33 myhostname.myhost.com client[30840]: INFO No new content in image.dd.\n",          # plaso's negative case
                  b"2026-03-01 09:00:00 started\n2026-03-01 09:00:01 install went fine\nsome other line\nanother\nmore\n",
                  b"Start-Date: 2026-03-02  10:00:00\nhello\n", b""):
            self.assertNotEqual(classify_head(t, len(t))["evidence_type"], "linux_package_log", t)


class Parse(unittest.TestCase):
    def test_dpkg(self):
        k = P.parse(DPKG)
        self.assertEqual((k["flavor"], len(k["entries"]), k["unmatched_lines"]), ("dpkg", 10, 0))
        self.assertEqual([(c["action"], c["package"], c["version"]) for c in k["changes"]],
                         [("install", "nmap", "7.94+git20230807-3"), ("upgrade", "openssl", "3.0.2-0ubuntu1.15"), ("remove", "auditd", "1:3.0.7-1build1"),
                          ("purge", "auditd", "1:3.0.7-1build1")])
        e = k["entries"]
        self.assertEqual((e[2]["state"], e[8]["path"], e[9]["version"]), ("half-installed", "/etc/ssh/sshd_config", "2.10.2-1"))
        self.assertTrue(all(x["time_zone"] == "none" for x in e))

    def test_apt(self):
        k = P.parse(APT)
        t = k["transactions"]
        self.assertEqual([(x["start"], x["end"], x["user"], x["uid"], x["counts"]) for x in t],
                         [("2026-03-02T10:00:00", "2026-03-02T10:00:05", "mallory", 1001, {"install": 2}),
                          ("2026-03-02T10:10:00", "2026-03-02T10:10:02", "mallory", 1001, {"purge": 1}),
                          ("2026-03-02T10:20:00", "2026-03-02T10:20:30", "", None, {"upgrade": 1})])
        up = next(c for c in k["changes"] if c["package"] == "curl")
        self.assertEqual((up["old_version"], up["version"], up["automatic"]), ("7.81.0-1ubuntu1.15", "7.81.0-1ubuntu1.16", False))
        self.assertTrue(next(c for c in k["changes"] if c["package"] == "netcat-openbsd")["automatic"])
        self.assertIn("error code (1)", t[2]["error"])


class Rules(unittest.TestCase):
    def test_dpkg_rules(self):
        a, r = run(DPKG)
        self.assertEqual(rules(r), [("pkg_offensive_tool_installed", "nmap"), ("pkg_security_tool_removed", "auditd"), ("pkg_security_tool_removed", "auditd")])
        self.assertEqual(r.timeline, [])                                        # local time with no zone: never placed on the UTC timeline
        self.assertTrue(any("host local time" in w for w in r.warnings))
        f = next(i for i in r.items if i.kind == "finding" and i.data["rule"] == "pkg_offensive_tool_installed")
        self.assertEqual((f.basis[0].locator, f.severity, f.data["class"]), ("line 2", "medium", "scanner"))

    def test_apt_rules(self):
        a, r = run(APT)
        self.assertEqual(rules(r), [("pkg_offensive_tool_installed", "socat"), ("pkg_security_tool_removed", "rsyslog")])   # netcat-openbsd is a default package
        f = next(i for i in r.items if i.kind == "finding" and i.data["package"] == "rsyslog")
        self.assertIn("mallory (uid 1001)", f.title)
        self.assertIn("apt-get purge rsyslog", f.detail)
        obs = [i.data for i in r.items if i.kind == "observation"]
        self.assertEqual([o["artifact"] for o in obs], ["package_log", "apt_error", "apt_transaction", "apt_transaction"])

    def test_ordinary_log_is_quiet(self):
        t = "".join(f"2026-03-01 09:00:{i:02d} install libfoo{i}:amd64 <none> 1.{i}\n" for i in range(20))
        a, r = run(t)
        self.assertEqual(rules(r), [])


class Adversarial(unittest.TestCase):
    def test_noise_and_huge_lines(self):
        t = DPKG + "garbage line\n" + "2026-03-01 09:09:00 install " + "a" * 100000 + " <none> 1\n" + "\x00\xff" * 50 + "\n"
        a, r = run(t)
        self.assertGreaterEqual(a["unmatched_lines"], 2)
        self.assertTrue(all(len(c["package"]) <= 200 for c in P.parse(t)["changes"]))

    def test_apt_orphan_lines_and_bounded_output(self):
        t = "Start-Date: 2026-03-02  10:00:00\nCommandline: apt-get install x\nInstall: " + ", ".join(f"p{i}:amd64 (1.{i})" for i in range(5000)) + "\nEnd-Date: 2026-03-02  10:00:05\nInstall: orphan (1)\n"
        a, r = run(t)
        self.assertEqual(a["changes_total"], 5000)
        self.assertLessEqual(len(a["entries"]), 300)
        self.assertEqual(rules(r), [])


class Reference(unittest.TestCase):
    SHA256 = {"dpkg.log": "a90cf2c00d5b4e4954ee1058c0f6a4ef1cf55c64879c458ec211fd3a2b622956",
              "apt_history.log": "a24ba7159aa5f816f61bd21bfb512cee004f5257e87180d1fe32f00742220cf6"}

    def load(self, name):
        p = os.environ.get("ARGUS_PKGLOG_SAMPLES")
        if not p:
            self.skipTest("ARGUS_PKGLOG_SAMPLES not set")
        data = (Path(p) / name).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.SHA256[name])
        self.assertEqual(classify_head(data[:2048], len(data))["evidence_type"], "linux_package_log")
        k = P.parse(data.decode("utf-8"))
        a = artifact(k)
        r = Result("ok", "t")
        run_packages(r, a, "ev", "0" * 64)
        return k, r

    def test_dpkg(self):
        k, r = self.load("dpkg.log")
        self.assertEqual((len(k["entries"]), k["unmatched_lines"]), (4, 0))                     # plaso: 4 event_data, no warnings
        e = k["entries"][0]
        self.assertEqual((e["time"], e["action"], e["text"]), ("2009-02-25T11:45:23", "conffile", "/etc/X11/Xsession keep"))  # plaso event 0
        self.assertEqual(rules(r), [])

    def test_apt_history(self):
        k, r = self.load("apt_history.log")
        self.assertEqual(sum(len(t["actions"]) for t in k["transactions"]), 10)                 # plaso: 10 event_data (one per transaction action)
        self.assertEqual(k["unmatched_lines"], 0)
        t = next(x for x in k["transactions"] if x["start"] == "2019-07-11T12:20:55")          # plaso's checked event
        self.assertEqual((t["end"], t["commandline"], list(t["actions"])),
                         ("2019-07-11T12:21:28", "apt-get -y install python-pip python3-pip python-dev python3-dev git tmux screen joe", ["install"]))
        self.assertEqual(t["actions"]["install"][0], {"package": "libmpc3", "arch": "amd64", "version": "1.0.3-1+b2", "old_version": "", "automatic": True})
        rm = next(x for x in k["transactions"] if x["commandline"] == "apt-get remove volatility")
        self.assertEqual((rm["user"], rm["uid"], rm["counts"]), ("jxs", 1005, {"remove": 2}))
        self.assertEqual(rules(r), [])                                                          # forensic tools and ordinary removals: no findings


if __name__ == "__main__":
    unittest.main()
