"""Advisor (engine/advisor.py): proposals only. Pure-function tests plus a real investigation through the service."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "tests")]
from support import DEV_USERS, force_remove  # noqa: E402

from argus_core.devauth import DevIdentityAuthenticator  # noqa: E402
from argus_core.engine import advisor as A  # noqa: E402
from argus_core.errors import AuthorizationError, ValidationError  # noqa: E402
from argus_core.service import EvidenceService  # noqa: E402

AUTH_LOG = ("2025-11-28T10:00:01+00:00 web1 sshd[11]: Failed password for root from 203.0.113.7 port 4000 ssh2\n"
            "2025-11-28T10:00:05+00:00 web1 sshd[11]: Accepted password for deploy from 203.0.113.7 port 4001 ssh2\n")


def lib(h_id, requires):
    return {h_id: {"hunt": {"id": h_id, "title": h_id, "attack": ["T1070.001"], "requires": requires}}}


class Pure(unittest.TestCase):
    RES = {"findings": [{"item_id": "f1", "title": "Failed logon burst then success", "data": {"rule": "ssh.password_spray"}, "basis": []}],
           "observations": [], "timeline": [{"event_id": "e1", "kind": "linux.auth_failure", "description": "x", "basis": []}],
           "indicators": [{"type": "ip", "value": "203.0.113.7"}, {"type": "ip", "value": "203.0.113.7"}, {"type": "sha256", "value": "zz"}]}

    def test_hunt_needs_present_data(self):
        recs = A._records(self.RES, "r1")
        got = A.propose_hunts(recs, {**lib("a", [{"source": "event", "type": "linux.auth_failure"}]), **lib("b", [{"source": "event", "type": "win.log_cleared"}])})
        self.assertEqual([p["library_id"] for p in got], ["a"])
        self.assertTrue(all(p["proposed_only"] for p in got))

    def test_playbook_matches_category(self):
        pbs = {"x": {"playbook": {"id": "acct", "title": "t", "categories": ["account_compromise"], "steps": [{"id": "s", "requires_approval": True}]}},
               "y": {"playbook": {"id": "ran", "title": "t", "categories": ["ransomware"], "steps": []}}}
        got = A.propose_playbooks(self.RES, pbs)
        self.assertEqual([p["playbook_id"] for p in got], ["acct"])
        self.assertEqual(got[0]["approval_steps"], ["s"])
        self.assertEqual(A.propose_playbooks({"findings": []}, pbs), [])

    def test_collections_by_platform_and_approval_stays_visible(self):
        cat = {"l": {"profile": {"id": "linux_auth", "title": "t", "platform": "linux", "requires_approval": True, "max_files": 5, "max_total_bytes": 9}},
               "w": {"profile": {"id": "win_ev", "title": "t", "platform": "windows", "requires_approval": True, "max_files": 5, "max_total_bytes": 9}}}
        res = {"timeline": [{"event_id": "e", "kind": "linux.auth_failure"}]}
        got = A.propose_collections(A._records(res, "r"), cat)
        self.assertEqual([p["profile_id"] for p in got], ["linux_auth"])
        self.assertTrue(got[0]["requires_approval"])

    def test_iocs_are_offline_deduplicated_and_bad_values_listed(self):
        o = A.propose_iocs(self.RES)
        self.assertEqual(o["count"], 1)
        self.assertEqual(len(o["skipped"]), 1)
        self.assertTrue(o["offline"])
        self.assertIn("203.0.113.7", o["csv"])
        self.assertEqual(A.propose_iocs({})["csv"], "")

    def test_module_holds_no_network_or_process_imports(self):
        src = Path(A.__file__).read_text()
        for bad in ("import socket", "import subprocess", "urllib", "requests", "http.client", "os.system"):
            self.assertNotIn(bad, src)


class Service(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="argus-advisor-"))
        cls.auth = DevIdentityAuthenticator([dict(u) for u in DEV_USERS])
        cls.svc = EvidenceService.open(cls.tmp / "data", cls.auth)
        a = cls.auth.authenticate
        cls.ex, cls.ex2, cls.ad, cls.nr = a({"username": "examiner1"}), a({"username": "examiner2"}), a({"username": "admin1"}), a({"username": "norole"})
        cls.case = cls.svc.create_case(cls.ex, "Advisor case")
        src = cls.tmp / "auth.log"
        src.write_text(AUTH_LOG)
        cls.ev = cls.svc.ingest(cls.ex, cls.case.id, src)
        cls.req = cls.svc.submit_investigation(cls.ex, cls.case.id, [cls.ev.id])["id"]

    @classmethod
    def tearDownClass(cls):
        force_remove(cls.tmp)

    def test_1_unfinished_request_is_refused(self):
        with self.assertRaises(ValidationError):
            self.svc.engine_advise(self.ex, self.req)

    def test_2_advice_creates_nothing_and_is_audited(self):
        self.svc.engine_run_pending(self.ex, 1)
        before = (len(self.svc.list_case_hunts(self.ex, self.case.id)), len(self.svc.list_case_incidents(self.ex, self.case.id)),
                  len(self.svc.list_ioc_sets(self.ex, self.case.id)), len(self.svc.list_case_collections(self.ex, self.case.id)))
        out = self.svc.engine_advise(self.ex, self.req)
        after = (len(self.svc.list_case_hunts(self.ex, self.case.id)), len(self.svc.list_case_incidents(self.ex, self.case.id)),
                 len(self.svc.list_ioc_sets(self.ex, self.case.id)), len(self.svc.list_case_collections(self.ex, self.case.id)))
        self.assertEqual(before, after)
        self.assertFalse(out["ai_assisted"])
        for k in ("hunts", "playbooks", "collections"):
            self.assertTrue(all(p["proposed_only"] for p in out[k]))
        self.assertTrue(any(a["action"] == "engine_advice_read" for a in self.svc.list_audit_events(self.ad, action="engine_advice_read")))

    def test_3_other_examiner_without_access_and_norole_are_refused(self):
        with self.assertRaises(AuthorizationError):
            self.svc.engine_advise(self.nr, self.req)
        with self.assertRaises(AuthorizationError):
            self.svc.engine_advise(self.ex2, self.req)


if __name__ == "__main__":
    unittest.main()
