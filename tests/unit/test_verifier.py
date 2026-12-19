"""Verifier gate (engine/verifier.py): a report with an unsupported finding is blocked.
  UNIT    - deliberately broken findings, one check at a time, on a report body produced by the real report builder.
  SERVICE - a real investigation is run, then its STORED result is damaged the way a bug or tampering could (no evidence basis, wrong hash, ...): the
            report is refused, the refusal is audited, and the Verifier record lists what failed. An undamaged result passes."""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "tests")]
from support import DEV_USERS, force_remove  # noqa: E402

from argus_core.devauth import DevIdentityAuthenticator  # noqa: E402
from argus_core.engine.verifier import verify_findings  # noqa: E402
from argus_core.errors import ValidationError  # noqa: E402
from argus_core.service import EvidenceService  # noqa: E402

AUTH_LOG = ("2025-11-28T10:00:01+00:00 web1 sshd[11]: Failed password for root from 203.0.113.7 port 4000 ssh2\n"
            "2025-11-28T10:00:05+00:00 web1 sshd[11]: Accepted password for deploy from 203.0.113.7 port 4001 ssh2\n")


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="argus-verifier-"))
        cls.auth = DevIdentityAuthenticator([dict(u) for u in DEV_USERS])
        cls.svc = EvidenceService.open(cls.tmp / "data", cls.auth)
        a = cls.auth.authenticate
        cls.ex, cls.ad = a({"username": "examiner1"}), a({"username": "admin1"})
        cls.case = cls.svc.create_case(cls.ex, "Verifier case")
        src = cls.tmp / "auth.log"
        src.write_text(AUTH_LOG)
        cls.ev = cls.svc.ingest(cls.ex, cls.case.id, src)
        cls.req = cls.svc.submit_investigation(cls.ex, cls.case.id, [cls.ev.id])["id"]
        cls.svc.engine_run_pending(cls.ex, 1)
        cls.good = cls.svc.engine_report(cls.ex, cls.req)

    @classmethod
    def tearDownClass(cls):
        force_remove(cls.tmp)


class Unit(Base):
    def broken(self, mutate):
        rep = copy.deepcopy(self.good)
        rep.pop("verification", None)
        rep.pop("sha256", None)
        mutate(rep["findings"][0], rep)
        return verify_findings(rep)

    def checks(self, v):
        return {p["check"] for p in v["problems"]}

    def test_a_real_report_passes_with_the_locator_noted_as_a_warning(self):
        self.assertEqual(self.good["verification"]["verdict"], "passed")
        self.assertGreaterEqual(self.good["verification"]["checked"], 1)
        self.assertEqual(self.good["verification"]["problem_count"], 0)

    def test_no_evidence_basis_blocks(self):
        v = self.broken(lambda f, r: f.update(basis=[]))
        self.assertEqual((v["verdict"], self.checks(v)), ("blocked", {"basis"}))

    def test_evidence_the_report_does_not_cover_blocks(self):
        v = self.broken(lambda f, r: f.update(basis=[{"evidence_id": "someone-elses"}]))
        self.assertIn("basis", self.checks(v))

    def test_a_hash_that_differs_from_the_recorded_one_blocks(self):
        v = self.broken(lambda f, r: f.update(basis=[{**f["basis"][0], "sha256": "0" * 64}]))
        self.assertIn("hash", self.checks(v))
        v = self.broken(lambda f, r: f.update(basis=[{**f["basis"][0], "sha256": "xyz"}]))
        self.assertIn("hash", self.checks(v))

    def test_a_missing_run_or_tool_blocks(self):
        v = self.broken(lambda f, r: f["explanation"]["produced_by"].update(task_id=""))
        self.assertIn("run", self.checks(v))
        v = self.broken(lambda f, r: f["explanation"].update(tools=[]))
        self.assertIn("tool", self.checks(v))
        v = self.broken(lambda f, r: f["explanation"].update(tools=[{"tool": "x", "version": None}]))
        self.assertIn("tool", self.checks(v))

    def test_a_rule_without_a_catalogue_entry_blocks(self):
        def m(f, r):
            f["rule"] = "made_up_rule"
            f["explanation"].update(catalogued=False, rule_entry={})
        self.assertIn("rule", self.checks(self.broken(m)))

    def test_hypotheses_and_ai_agents_may_not_present_findings(self):
        self.assertIn("nature", self.checks(self.broken(lambda f, r: f.update(kind="hypothesis"))))
        rep = copy.deepcopy(self.good)
        rep.pop("verification")
        agent = rep["findings"][0]["explanation"]["produced_by"]["agent"]
        self.assertIn("nature", {p["check"] for p in verify_findings(rep, ai_agents=[agent])["problems"]})

    def test_rating_and_identity(self):
        self.assertIn("rating", self.checks(self.broken(lambda f, r: f.update(severity="catastrophic"))))
        self.assertIn("rating", self.checks(self.broken(lambda f, r: f.update(confidence=1.5))))
        self.assertIn("rating", self.checks(self.broken(lambda f, r: f.update(confidence=True))))
        self.assertIn("identity", self.checks(self.broken(lambda f, r: r["findings"].append(copy.deepcopy(f)))))
        self.assertIn("identity", self.checks(self.broken(lambda f, r: f.update(item_id=""))))

    def test_no_findings_passes_and_says_what_it_checked(self):
        v = verify_findings({"evidence": [], "findings": []})
        self.assertEqual((v["verdict"], v["checked"]), ("passed", 0))
        self.assertIn("does not judge whether a finding is right", v["note"])


class Service(Base):
    def damage(self, fn):
        """Simulate a defect upstream of the report: the consolidated result handed to the report builder is damaged before it is built. (The stored result
        itself cannot be edited: the database refuses changes to a finished request, and this test does not weaken that.)"""
        from argus_core.engine import report as R
        real = R.build_report

        def wrapped(**kw):
            cons = copy.deepcopy(kw["consolidated"])
            fn(cons)
            return real(**{**kw, "consolidated": cons})
        R.build_report = wrapped
        self.addCleanup(setattr, R, "build_report", real)

    def test_zz_an_unsupported_finding_blocks_the_report_and_is_audited(self):
        self.assertEqual(self.svc.engine_verify(self.ex, self.req)["verdict"], "passed")
        self.assertIsInstance(self.svc.engine_report(self.ex, self.req, "html"), tuple)
        rendered = len(self.svc.list_audit_events(self.ad, limit=100, action="engine_report_rendered"))
        self.damage(lambda res: res["findings"][0].update(basis=[]))
        v = self.svc.engine_verify(self.ex, self.req)
        self.assertEqual(v["verdict"], "blocked")
        self.assertEqual({p["check"] for p in v["problems"]}, {"basis"})
        for fmt in ("json", "html", "pdf", "timesketch"):
            with self.assertRaises(ValidationError, msg=fmt) as cm:
                self.svc.engine_report(self.ex, self.req, fmt)
            self.assertIn("blocked by the verifier", str(cm.exception))
        rows = self.svc.list_audit_events(self.ad, limit=50, action="engine_report_blocked")
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0]["details"]["checks"], ["basis"])
        self.assertEqual(len(self.svc.list_audit_events(self.ad, limit=100, action="engine_report_rendered")), rendered)      # nothing was rendered after the block


if __name__ == "__main__":
    unittest.main()
