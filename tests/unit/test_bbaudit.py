"""Bitbucket Server / Data Center audit log. Logs here are SYNTHETIC (made-up users, projects and addresses in the pipe-separated audit layout). A
real-sample check runs when ARGUS_BBAUDIT_SAMPLE names plaso's test_data/atlassian-bitbucket-audit.log (downloaded in CI with a pinned sha256, never
committed); it is compared with the count and values plaso's own test asserts."""
import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core")]
from argus_core.engine import rule_catalog as RC  # noqa: E402
from argus_core.engine.bbaudit_rules import artifact, run_bbaudit  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import bbaudit as P  # noqa: E402
from argus_core.engine.results import Result, validate_result  # noqa: E402

T0 = 1772532000000                      # 2026-03-03T10:00:00Z


def ln(i, event, user="admin", addr="198.51.100.20", entity="-", details="-"):
    return f"{addr} | {event} | {user} | {T0 + i * 1000} | {entity} | {details} | @REQ{i} | sess{i}\n"


LOG = (ln(0, "UserLoggedInEvent", addr="10.0.0.5")
       + ln(1, "UserCreatedEvent", details='{"name":"svc-backup","email":"x@example.com"}')
       + ln(2, "GlobalPermissionGrantedEvent", details='{"user":"svc-backup","permission":"SYS_ADMIN"}')
       + ln(3, "RepositoryPermissionGrantedEvent", entity="PROJECT/web", details='{"user":"svc-backup","permission":"REPO_READ"}')
       + ln(4, "SshKeyCreatedEvent", user="svc-backup", details='{"label":"laptop","key":"ssh-ed25519 AAAAC3SeCrEtKeyMaterial"}')
       + ln(5, "RestrictedRefRemovedEvent", entity="PROJECT/web", details='{"value":"refs/heads/main"}')
       + ln(6, "RepositoryDeletedEvent", entity="PROJECT/web", details='{"name":"payments"}')
       + ln(7, "RepositoryCreatedEvent", entity="PROJECT/web")
       + "".join(ln(10 + i, "AuthenticationFailureEvent", user=f"u{i % 3}", addr="203.0.113.66,10.0.0.2") for i in range(12)))


def run(text):
    k = P.parse(text)
    a = artifact(k)
    r = Result("ok", "t")
    run_bbaudit(r, a, "ev", "0" * 64)
    return k, a, r


def findings(r):
    return sorted((i.data["rule"], i.severity) for i in r.items if i.kind == "finding")


class Parse(unittest.TestCase):
    def test_detect(self):
        self.assertEqual(classify_head(LOG.encode()[:2048], len(LOG))["evidence_type"], "bitbucket_audit_log")
        bad_time = b'0:0:0:0:0:0:0:1 | RestrictedRefAddedEvent | admin | 9999999999999 | BITBUCKET/bitbucket | {"id":1} | @8KJQ | 6ywzi6\n'
        self.assertIsNone(P.detect(bad_time))                                          # plaso: unsupported date and time value
        self.assertIsNone(P.detect(b"Jan 22 07:52:33 myhostname.myhost.com client[30840]: INFO No new content in image.dd.\n"))
        bb_access = b"10.0.0.1 | https | i@1ABC2x123x0 | admin | 2026-03-03 10:00:00,000 | \"GET /rest/api/1.0/projects HTTP/1.1\" | \"\" \"curl\" | - | - | - | - |\n"
        self.assertNotEqual((P.detect(bb_access) or ("",))[0], "bitbucket_audit_log")  # the access log is a different layout

    def test_fields(self):
        k, _a, _r = run(LOG)
        self.assertEqual((len(k["events"]), k["unmatched_lines"]), (20, 0))
        e = k["events"][1]
        self.assertEqual((e["time"], e["event"], e["user"], e["client"], e["entity"]), ("2026-03-03T10:00:01.000Z", "UserCreatedEvent", "admin", "198.51.100.20", None))
        self.assertEqual(k["events"][-1]["addresses"], ["203.0.113.66", "10.0.0.2"])

    def test_rules(self):
        _k, a, r = run(LOG)
        self.assertEqual(findings(r), [("bbaudit_auth_failures", "medium"), ("bbaudit_branch_protection_removed", "low"), ("bbaudit_credential_added", "medium"),
                                       ("bbaudit_deletion", "medium"), ("bbaudit_permission_granted", "high"), ("bbaudit_permission_granted", "medium"),
                                       ("bbaudit_user_created", "medium")])
        g = [i for i in r.items if i.kind == "finding" and i.data["rule"] == "bbaudit_permission_granted"]
        self.assertEqual(sorted((i.basis[0].locator, i.data["admin"]) for i in g), [("line 3", True), ("line 4", False)])   # SYS_ADMIN raises it to high
        b = [i for i in r.items if i.kind == "finding" and i.data["rule"] == "bbaudit_auth_failures"][0]
        self.assertEqual((b.data["client"], b.data["count"], b.data["users"]), ("203.0.113.66", 12, ["u0", "u1", "u2"]))
        self.assertEqual(len(r.timeline), 6)                                           # interpreted events on the UTC timeline
        self.assertTrue(all(e.kind.startswith("bitbucket.") for e in r.timeline))
        self.assertTrue(all(RC.lookup(i.data["rule"]) for i in r.items if i.kind == "finding"))
        self.assertNotIn("SeCrEtKeyMaterial", repr(a) + repr([i.title for i in r.items]))
        validate_result(r, allowed_evidence=frozenset({"ev"}))

    def test_ordinary_is_quiet(self):
        text = "".join(ln(i, e) for i, e in enumerate(["UserLoggedInEvent", "RepositoryCreatedEvent", "PullRequestOpenedEvent", "RestrictedRefAddedEvent"] * 3))
        text += "".join(ln(20 + i, "AuthenticationFailureEvent") for i in range(9))  # below the burst threshold
        _k, _a, r = run(text)
        self.assertEqual(findings(r), [])

    def test_bounds(self):
        big = "".join(ln(i, "UserCreatedEvent", user=f"a{i}") for i in range(400))
        _k, a, r = run(big)
        self.assertLessEqual(len(a["entries"]), 300)
        self.assertLessEqual(sum(1 for i in r.items if i.kind == "finding"), 50)
        k, a, _r = run("garbage line\n" * 5 + ln(0, "UserCreatedEvent", details="{" + "x" * 70000))
        self.assertEqual(k["unmatched_lines"], 5)
        self.assertLessEqual(len(a["entries"][0]["details"] or ""), 400)
        long = ln(0, "UserCreatedEvent", user="u" * 255, entity="PROJECT/" + "p" * 500, addr="203.0.113.1," * 40 + "10.0.0.1")
        _k, _a, r = run(long)                                                          # long user, entity and address fields still give a valid result
        validate_result(r, allowed_evidence=frozenset({"ev"}))


class Reference(unittest.TestCase):
    def test_plaso_sample(self):
        p = os.environ.get("ARGUS_BBAUDIT_SAMPLE")
        if not p:
            self.skipTest("ARGUS_BBAUDIT_SAMPLE not set")
        data = Path(p).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), "5ad2db74d092ff139e422d19aefe8248f2e77b869a807146161997c6a1973272")
        self.assertEqual(classify_head(data[:2048], len(data))["evidence_type"], "bitbucket_audit_log")
        k = P.parse(data.decode("utf-8"))
        self.assertEqual((len(k["events"]), k["unmatched_lines"]), (5, 0))             # plaso: 5 event_data, no warnings
        e = k["events"][0]                                                             # plaso event 0
        self.assertEqual((e["time"], e["client"], e["event"], e["user"], e["entity"], e["request_id"], e["session_id"]),
                         ("2014-05-21T14:09:21.906Z", "0:0:0:0:0:0:0:1", "RestrictedRefAddedEvent", "admin", "BITBUCKET/bitbucket", "@8KJQAGx969x538x0", "6ywzi6"))
        self.assertEqual(e["details"], '{"id":1,"value":"refs/heads/random-cleanups","users":["user"]}')
        self.assertIsNone(k["events"][4]["user"])                                      # '-' is no user
        _k, _a, r = run(data.decode("utf-8"))
        self.assertEqual(findings(r), [("bbaudit_branch_protection_removed", "low"), ("bbaudit_user_created", "medium")])
        validate_result(r, allowed_evidence=frozenset({"ev"}))


if __name__ == "__main__":
    unittest.main()
