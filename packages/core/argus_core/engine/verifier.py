"""The Verifier: a deterministic quality gate over a built investigation report. No model is consulted and nothing is changed.

It re-checks, from the report body alone, the promises the rest of the engine makes about a finding, so that a record that was damaged, tampered with or
produced by a future bug cannot reach an examiner or a client looking like a verified result. The engine already refuses most of these at the time a task
finishes (`results.validate_result`); this is the second, independent check at the point where findings are presented as a report.

A finding BLOCKS the report when any of these is false:
  basis        it cites at least one evidence item, and every cited item is one of the evidence items the report covers;
  hash         where a cited hash is given, it equals the hash recorded for that evidence at ingest;
  run          it names the agent, the task node and the task id that produced it;
  tool         it names at least one tool and version that ran for that task (the provenance the engine recorded, not something an agent wrote);
  rule         if it names a rule, that rule has a catalogue entry that says what it means, what is benign and what its limits are;
  nature       it is a finding, not a hypothesis, and it was not produced by an AI-assisted agent;
  rating       severity is a known level and confidence, if given, is a number in [0, 1];
  identity     its id is unique within the report.
Softer observations (a citation without a locator) never block; they are listed as warnings so the examiner can see them.

The result is part of the report (`verification`), so it is covered by the report hash. A report with `verdict: blocked` is not rendered or served by the
service; `Service.engine_verify` returns the same record so the examiner can see exactly what failed."""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from .results import SEVERITIES

HEX64 = re.compile(r"^[0-9a-f]{64}$")
MAX_LISTED = 50


def verify_findings(report: Mapping[str, Any], *, ai_agents: Iterable[str] = ()) -> dict:
    """`report` is the dict `report.build_report` assembles (before its hash is computed). `ai_agents` are ids of registered agents declared ai_assisted."""
    ai = set(ai_agents)
    evidence = {e["evidence_id"]: e for e in report.get("evidence", [])}
    problems: list = []
    warnings: list = []
    seen: dict = {}

    def bad(f, check, msg):
        problems.append({"item_id": f.get("item_id", ""), "title": str(f.get("title", ""))[:120], "check": check, "message": msg})

    findings = list(report.get("findings", []))
    for f in findings:
        iid = f.get("item_id", "")
        if not iid:
            bad(f, "identity", "the finding has no id")
        elif iid in seen:
            bad(f, "identity", "its id appears more than once in the report")
        seen[iid] = True
        basis = f.get("basis") or []
        if not basis:
            bad(f, "basis", "it cites no evidence")
        for b in basis:
            eid = b.get("evidence_id")
            ev = evidence.get(eid)
            if ev is None:
                bad(f, "basis", f"it cites evidence {str(eid)[:60]!r}, which this report does not cover")
                continue
            h = b.get("sha256")
            if h:
                if not HEX64.match(str(h)) or h != ev.get("sha256"):
                    bad(f, "hash", f"the hash it cites for evidence {eid} differs from the hash recorded at ingest")
            if not b.get("locator"):
                warnings.append({"item_id": iid, "check": "locator", "message": "a citation has no locator (where in the evidence); the evidence item as a whole is cited"})
        ex = f.get("explanation") or {}
        pb = ex.get("produced_by") or {}
        if not (pb.get("agent") and pb.get("task_node") and pb.get("task_id")):
            bad(f, "run", "it does not say which agent, task and run produced it")
        tools = [t for t in ex.get("tools", []) if t.get("tool") and t.get("version")]
        if not tools:
            bad(f, "tool", "no tool and version is recorded for the task that produced it")
        if f.get("rule"):
            entry = ex.get("rule_entry") or {}
            if not ex.get("catalogued") or not (entry.get("logic") or entry.get("note")):
                bad(f, "rule", f"rule {str(f['rule'])[:60]!r} has no catalogue entry that explains it")
        if f.get("kind", "finding") != "finding":
            bad(f, "nature", f"it is a {f.get('kind')}, not a finding")
        if pb.get("agent") in ai or f.get("origin") in ai:
            bad(f, "nature", "it was produced by an AI-assisted agent, which may only emit hypotheses")
        if f.get("severity") not in SEVERITIES:
            bad(f, "rating", f"severity {f.get('severity')!r} is not a known level")
        c = f.get("confidence")
        if c is not None and (isinstance(c, bool) or not isinstance(c, (int, float)) or not 0.0 <= float(c) <= 1.0):
            bad(f, "rating", "confidence is not a number between 0 and 1")
    verdict = "blocked" if problems else "passed"
    return {"verdict": verdict, "checked": len(findings), "problems": problems[:MAX_LISTED], "problem_count": len(problems),
            "warnings": warnings[:MAX_LISTED], "warning_count": len(warnings),
            "checks": ["basis", "hash", "run", "tool", "rule", "nature", "rating", "identity"],
            "note": ("Deterministic check of the evidence, run, tool, rule and rating behind every finding. It does not judge whether a finding is right: "
                     "that is the analyst's review.") + (" This report is blocked until the problems are resolved." if problems else "")}
