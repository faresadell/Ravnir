"""Confluence, Jira and Bitbucket access logs through the web access-log parser, and the Atlassian exploitation rules. Lines here are SYNTHETIC
(made-up addresses, users and paths in the products' documented layouts; exploit strings are the public shapes from vendor advisories, never run).
A real-sample check runs when ARGUS_ATLASSIAN_SAMPLES names a folder holding plaso's test_data Confluence, Jira and Bitbucket access logs
(downloaded in CI with pinned sha256s, never committed); it is compared with the counts and values plaso's own parser tests assert."""
import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core")]
from argus_core.engine import rule_catalog as RC  # noqa: E402
from argus_core.engine import webaccess_rules as WR  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import webaccess as W  # noqa: E402
from argus_core.engine.results import Result  # noqa: E402


def cf(ip, target, status=200, method="GET", user="-", fwd=None, t="03/Mar/2026:10:00:00 +0100"):
    f = f"{fwd} " if fwd else ""
    return f"[{t}] {f}{user} http-nio-8090-exec-1 {ip} {method} {target} HTTP/1.1 {status} 12ms 512 - Mozilla/5.0 (X11; Linux x86_64)\n"


def bb(ip, user, action, status=200, rid="o@1AB2x600x1x0", labels="-", t="2026-03-03 10:00:00,123", proto="https"):
    return f'{ip} | {proto} | {rid} | {user} | {t} | "{action}" | "" "git/2.44.0" | {status} | 10 | 2000 | {labels} | 40 | sess1 |\n'


CONF = (cf("10.0.0.8", "/index.action", user="alice")
        + cf("203.0.113.9", "/%24%7B%40java.lang.Runtime%40getRuntime%28%29.exec%28%22id%22%29%7D/", status=302)
        + cf("203.0.113.9", "/server-info.action?bootstrapStatusProvider.applicationConfig.setupComplete=false")
        + cf("203.0.113.9", "/setup/setupadministrator.action", method="POST", status=302)
        + cf("203.0.113.10", "/json/setup-restore.action?synchronous=true", method="POST", status=200)
        + cf("198.51.100.4", "/s/x/_/;/WEB-INF/web.xml", status=200)
        + cf("203.0.113.9", "/rest/plugins/1.0/?token=abcSECRET", method="POST", status=202, user="evil")
        + cf("203.0.113.9", "/rest/plugins/1.0/?token=x", method="POST", status=403, user="bob")
        + cf("203.0.113.9", "/admin/users/docreateuser.action", method="POST", status=302, user="evil")
        + cf("10.0.0.9", "/display/X", user="carol", fwd="192.0.2.50"))
BB = ("".join(bb("192.0.2.77", "ci-bot", f"GET /scm/prj/repo{i}.git/info/refs?service=git-upload-pack HTTP/1.1", labels="access-token:id:7") for i in range(21))
      + bb("203.0.113.66", "-", "GET /rest/api/latest/projects/P/repos/r/archive?filename=x&at=main&path=x&prefix=ax%00--exec=%60id%60%00--remote=origin HTTP/1.1", status=500)
      + bb("10.0.0.5", "dev", "SSH - git-upload-pack '/prj/core.git'", proto="ssh")
      + bb("10.0.0.5", "dev", "GET /projects HTTP/1.1", rid="i@1AB2x600x9x0", status="-")
      + "10.0.0.6 | grpc | o@X | @Y | admin | 2026-03-03 10:00:01,000 | \"HostingService/HttpBackend\" | - | 0 | 2 | 1 | 2 | 3 | - | 4 |\n")


def run(text):
    a = W.parse(text)
    a["digest"] = WR.digest(a)
    r = Result("ok", "t")
    WR.run_web(r, a, "ev", "0" * 64)
    return a, r


def findings(r):
    return {i.data["rule"]: i for i in r.items if i.kind == "finding"}


class Parse(unittest.TestCase):
    def test_detect(self):
        for t in (CONF, BB):
            self.assertEqual(classify_head(t.encode(), len(t))["evidence_type"], "web_access_log")
        one = cf("10.0.0.8", "/index.action")
        self.assertEqual(classify_head(one.encode(), len(one))["evidence_type"], "web_access_log")      # a whole one-line file
        self.assertNotEqual(classify_head(b"[03/Mar/2026:10:00:00 +0100] something else\n", 50)["evidence_type"], "web_access_log")

    def test_confluence_fields(self):
        k = W.parse(CONF)
        rq = k["requests"]
        self.assertEqual((k["log_format"], len(rq), k["unmatched_lines"]), ("atlassian_access", 10, 0))
        e = rq[0]
        self.assertEqual((e["client"], e["user"], e["time"], e["method"], e["path"], e["status"], e["bytes"], e["thread"], e["duration_ms"]),
                         ("10.0.0.8", "alice", "2026-03-03T09:00:00Z", "GET", "/index.action", 200, 512, "http-nio-8090-exec-1", 12))
        self.assertEqual((rq[-1]["client"], rq[-1]["forwarded_chain"]), ("192.0.2.50", ["10.0.0.9"]))
        self.assertNotIn("abcSECRET", repr(k))                                     # query strings never leave the parser
        self.assertEqual(rq[1]["atl"], ["ognl_injection"])

    def test_bitbucket_fields(self):
        k = W.parse(BB)
        rq = k["requests"]
        self.assertEqual((k["log_format"], len(rq), k["connections"], k["inbound_records"], k["unmatched_lines"]), ("bitbucket_access", 23, 1, 1, 0))
        e = rq[0]
        self.assertEqual((e["client"], e["user"], e["time"], e["time_local"], e["repo"], e["git_op"], e["labels"], e["bytes"]),
                         ("192.0.2.77", "ci-bot", None, "2026-03-03T10:00:00.123", "prj/repo0", "git-upload-pack", "access-token:id:7", 2000))
        s = rq[-1]
        self.assertEqual((s["method"], s["path"], s["repo"], s["git_op"]), ("SSH", "/prj/core.git", "prj/core", "git-upload-pack"))


class Rules(unittest.TestCase):
    def test_confluence_rules(self):
        a, r = run(CONF)
        f = findings(r)
        self.assertEqual(sorted(f), ["atlassian_ognl_injection", "atlassian_plugin_upload", "atlassian_setup_reentry", "atlassian_setup_restore",
                                     "atlassian_user_created", "atlassian_webinf_access"])
        self.assertEqual((f["atlassian_setup_reentry"].data["count"], f["atlassian_setup_reentry"].basis[0].locator), (2, "line 3"))
        self.assertEqual(f["atlassian_webinf_access"].severity, "high")             # answered 2xx
        self.assertEqual((f["atlassian_plugin_upload"].data["count"], f["atlassian_plugin_upload"].data["users"]), (1, ["evil"]))   # the 403 is not counted
        self.assertTrue(all(RC.lookup(k) for k in f))
        tl = [t for t in r.timeline if t.kind == "web.atlassian_exploit"]
        self.assertEqual(len(tl), 3)                                                # the high indicators, UTC from the written offset

    def test_bitbucket_rules(self):
        a, r = run(BB)
        f = findings(r)
        self.assertEqual(sorted(f), ["atlassian_bitbucket_archive_injection", "bitbucket_bulk_clone", "web_attack_pattern"])   # the payload also matches command_injection
        b = f["bitbucket_bulk_clone"]
        self.assertEqual((b.data["user"], b.data["repo_count"], b.severity), ("ci-bot", 21, "medium"))
        self.assertFalse(any(t.kind == "web.atlassian_exploit" for t in r.timeline))      # Bitbucket times have no zone
        self.assertTrue(any("no zone" in w for w in r.warnings))

    def test_ordinary_is_quiet(self):
        t = cf("10.0.0.8", "/index.action", user="alice") + cf("10.0.0.9", "/rest/api/content/123", user="bob") + cf("10.0.0.9", "/rest/plugins/1.0/", user="bob")
        a, r = run(t)
        self.assertEqual(findings(r), {})


class Adversarial(unittest.TestCase):
    def test_noise(self):
        t = CONF + "garbage\n" + cf("1.2.3.4", "/" + "a" * 9000) + "[03/Mar/2026:10:00:00 +0100] a b c GET\n" + "x | https | y | z | not a time | a | b | c |\n"
        k = W.parse(t)
        self.assertGreaterEqual(k["unmatched_lines"], 3)


class Reference(unittest.TestCase):
    SHA256 = {"confluence_access.log": "a06bdf4113a687e89966d6dfebfe45d88052d9763259716c962d6b1fc503bd4e",
              "confluence_access_post7.11.log": "dfc58c9b97b4650f5fad36145ada4b37e29341b7f49b6ab7ff57082e2465f0a6",
              "jira_access.log": "882e48402345941741d17a449bf08b1a99c2c69f783b67d0abf642559f453d07",
              "jira_access_post9.4.log": "78cd810d03d8ece2e888685e4f9aca32d29aeca0fafcd363f8496a98fdd459e3",
              "jira_access_months.log": "3d766d34f58619b68b9e0621383d94d5aeb727fc61e89000879719728f820e30",
              "atlassian-bitbucket-access.log": "24fe4306af7dcd406b13a662c2b5584e99e1be8cd4bea51fe39b062001abf151"}

    def load(self, name):
        d = os.environ.get("ARGUS_ATLASSIAN_SAMPLES")
        if not d:
            self.skipTest("ARGUS_ATLASSIAN_SAMPLES not set")
        data = (Path(d) / name).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.SHA256[name])
        self.assertEqual(classify_head(data[:2048], len(data))["evidence_type"], "web_access_log", name)
        return W.parse(data.decode("utf-8"))

    def test_counts(self):                                                          # plaso: 3, 1, 4, 2, 12 and 8 event_data
        for name, n in (("confluence_access.log", 3), ("confluence_access_post7.11.log", 1), ("jira_access.log", 4), ("jira_access_post9.4.log", 2),
                        ("jira_access_months.log", 12)):
            k = self.load(name)
            self.assertEqual((len(k["requests"]), k["unmatched_lines"]), (n, 0), name)
        k = self.load("atlassian-bitbucket-access.log")
        self.assertEqual((len(k["requests"]) + k["connections"] + k["inbound_records"], k["unmatched_lines"]), (8, 0))

    def test_values(self):
        e = self.load("confluence_access.log")["requests"][0]                     # plaso event 0: recorded_time 2021-06-17T12:57:26+02:00
        self.assertEqual((e["client"], e["user"], e["thread"], e["method"], e["path"], e["protocol"], e["status"], e["duration_ms"], e["bytes"],
                          e["referer_host"], e["time"]),
                         ("192.168.192.1", "user", "http-nio-8080-exec-6", "GET", "/index.action", "HTTP/1.1", 200, 1020, 7881, "localhost", "2021-06-17T10:57:26Z"))
        e = self.load("confluence_access_post7.11.log")["requests"][0]            # forwarded_for 192.168.1.15, remote_name ::1
        self.assertEqual((e["client"], e["forwarded_chain"], e["user"]), ("192.168.1.15", ["0:0:0:0:0:0:0:1"], "testuser"))
        e = self.load("jira_access.log")["requests"][3]                           # the -0500 entry
        self.assertEqual((e["method"], e["status"], e["bytes"], e["time"]), ("DELETE", 204, None, "2022-10-03T14:02:00Z"))
        months = [x["time"][5:7] for x in self.load("jira_access_months.log")["requests"]]
        self.assertEqual(months, [f"{m:02d}" for m in range(1, 13)])
        b = self.load("atlassian-bitbucket-access.log")["requests"][0]            # plaso event 0
        self.assertEqual((b["client"], b["forwarded_chain"], b["transport"], b["request_id"], b["user"], b["time_local"], b["method"], b["path"], b["user_agent"],
                          b["status"], b["bytes"], b["labels"]),
                         ("63.246.22.199", ["172.16.1.187"], "https", "o@9K7Z3NNx6x3112x1", "eaccru", "2012-10-29T00:06:26.838", "GET",
                          "/git/STASH/mina-sshd-fork.git/info/refs", "git/1.7.4.1", 200, 0, "refs, cache:hit"))


if __name__ == "__main__":
    unittest.main()
