"""The Advisor (phase A3): proposals only, from recorded data, with no model and no network.

Given the result of a FINISHED investigation, it proposes four kinds of next step. A proposal is a suggestion with the reason it was made; it is never
an action. Nothing here creates a hunt, an incident, an IOC set or a collection job, runs a tool, or contacts anything:
  hunts        library hunts (deploy/hunts) that have at least one required record type present in this investigation's recorded data;
  playbook     incident playbooks (deploy/playbooks) whose categories match a category derived from the findings by fixed keyword rules;
  collections  endpoint collection profiles (deploy/collectors) for the platform the findings point to. The profile's own `requires_approval` and the
               existing approval flow still decide whether anything runs: this module only names the profile;
  iocs         the indicators already in the result, as a CSV the examiner can import into the case's own IOC sets. It is offline and
               it is not enrichment: no reputation, no lookup, nothing sent anywhere.
Every proposal carries `proposed_only: true` and the label that it was produced by fixed rules. The advisor holds no permission to act; the
examiner (or an approver, where the existing flow demands two people) does that through the normal, authorised, audited endpoints."""
from __future__ import annotations

import csv
import io
from typing import Any, Iterable, Mapping

from .. import hunting as H

LABEL = "proposed by fixed rules from recorded data; not a finding and not an action"
MAX_PROPOSALS = 20
MAX_IOCS = 500

# keyword -> playbook category. Whole-token match against finding rules and titles; the first category with the most hits wins.
_CATEGORY_WORDS = {
    "ransomware": ("ransom", "encrypted", "shadow"),
    "account_compromise": ("logon", "signin", "sign-in", "mfa", "password", "credential", "login", "brute", "ssh", "kerberos"),
    "phishing": ("phish", "mail", "attachment", "forwarding"),
    "malware": ("malware", "yara", "virus", "trojan", "av", "persistence", "autorun", "macro", "executable"),
    "network_intrusion": ("network", "inbound", "firewall", "dns", "beacon", "lateral", "rdp", "smb"),
    "data_exfiltration": ("exfil", "upload", "archive", "transfer"),
}
_PLATFORM_PREFIX = (("win", "windows"), ("windows", "windows"), ("linux", "linux"), ("auth", "linux"), ("ssh", "linux"), ("mac", "macos"),
                    ("macos", "macos"), ("launchd", "macos"), ("santa", "macos"))


def _tokens(s: str) -> set:
    out, cur = set(), ""
    for ch in s.lower():
        if ch.isalnum() or ch == "-":
            cur += ch
        else:
            if cur:
                out.add(cur)
            cur = ""
    if cur:
        out.add(cur)
    return out


def _records(result: Mapping[str, Any], request_id: str) -> list:
    recs, _ = H.records_from([], [{"id": request_id, "status": "completed", "result": result}])
    return recs


def propose_hunts(records: list, library: Mapping[str, Any]) -> list:
    inv = H.inventory(records)
    out = []
    for e in library.values():
        h = e["hunt"]
        cov = H.coverage(h["requires"], inv)
        if not cov["present"]:
            continue
        out.append({"kind": "hunt", "library_id": h["id"], "title": h["title"], "attack": list(h["attack"]),
                    "reason": f"{len(cov['present'])} of {len(h['requires'])} required record type(s) exist in this investigation",
                    "coverage": cov, "next": "POST /v1/cases/{case_id}/hunts with this library_id, then run it", "proposed_only": True})
    out.sort(key=lambda p: (-len(p["coverage"]["present"]), p["library_id"]))
    return out[:MAX_PROPOSALS]


def derive_categories(result: Mapping[str, Any]) -> list:
    """-> [(category, hits)], strongest first. Only findings count; hypotheses and observations do not choose a playbook."""
    hits: dict = {}
    for f in result.get("findings") or []:
        words = _tokens(str((f.get("data") or {}).get("rule") or "")) | _tokens(str(f.get("title") or ""))
        for cat, keys in _CATEGORY_WORDS.items():
            n = len(words & set(keys))
            if n:
                hits[cat] = hits.get(cat, 0) + n
    return sorted(hits.items(), key=lambda kv: (-kv[1], kv[0]))


def propose_playbooks(result: Mapping[str, Any], playbooks: Mapping[str, Any]) -> list:
    cats = derive_categories(result)
    if not cats:
        return []
    out = []
    for e in playbooks.values():
        pb = e["playbook"]
        matched = [c for c, _ in cats if c in pb["categories"]]
        if not matched:
            continue
        top = max(n for c, n in cats if c in matched)
        out.append({"kind": "playbook", "playbook_id": pb["id"], "title": pb["title"], "matched_categories": matched, "score": top,
                    "approval_steps": [s["id"] for s in pb["steps"] if s.get("requires_approval")],
                    "reason": "findings match category " + ", ".join(matched) + " by keyword; the examiner decides the incident category",
                    "next": "POST /v1/cases/{case_id}/incidents, then apply this playbook", "proposed_only": True})
    out.sort(key=lambda p: (-p["score"], p["playbook_id"]))
    return out[:MAX_PROPOSALS]


def _platforms(records: Iterable[Mapping]) -> dict:
    seen: dict = {}
    for r in records:
        t = str(r.get("type", "")).lower()
        for prefix, plat in _PLATFORM_PREFIX:
            if t.startswith(prefix + ".") or t.startswith(prefix + "_"):
                seen[plat] = seen.get(plat, 0) + 1
                break
    return seen


def propose_collections(records: list, catalog: Mapping[str, Any]) -> list:
    plats = _platforms(records)
    out = []
    for e in catalog.values():
        p = e["profile"]
        if p["platform"] not in plats:
            continue
        out.append({"kind": "collection", "profile_id": p["id"], "title": p["title"], "platform": p["platform"],
                    "requires_approval": bool(p["requires_approval"]), "limits": {"max_files": p["max_files"], "max_total_bytes": p["max_total_bytes"]},
                    "reason": f"{plats[p['platform']]} recorded item(s) point to a {p['platform']} system",
                    "next": "POST /v1/cases/{case_id}/collections for an enrolled endpoint; it needs the existing approval before anything is collected"
                            if p["requires_approval"] else "POST /v1/cases/{case_id}/collections for an enrolled endpoint",
                    "proposed_only": True})
    out.sort(key=lambda p: p["profile_id"])
    return out[:MAX_PROPOSALS]


def propose_iocs(result: Mapping[str, Any]) -> dict:
    """The result's own indicators as importable CSV. Values the hunting module cannot normalise are listed as skipped, never dropped silently."""
    rows, skipped, seen = [], [], set()
    for i in result.get("indicators") or []:
        t, v = str(i.get("type", "")).lower(), i.get("value")
        try:
            nv = H.normalize_ioc(t, v)
        except Exception as ex:  # noqa: BLE001 - any refusal means the value is not importable
            skipped.append({"type": t[:32], "reason": str(ex)[:120]})
            continue
        if (t, nv) in seen:
            continue
        seen.add((t, nv))
        rows.append((t, nv))
    truncated = len(rows) > MAX_IOCS
    rows = rows[:MAX_IOCS]
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["type", "value", "note"])
    for t, v in rows:
        w.writerow([t, v, "from the investigation result"])
    return {"kind": "iocs", "count": len(rows), "truncated": truncated, "skipped": skipped[:20], "csv": buf.getvalue() if rows else "",
            "offline": True, "enrichment": "none: no reputation lookup was made and nothing was sent anywhere",
            "next": "POST /v1/cases/{case_id}/ioc-sets with format csv, then hunt with it", "proposed_only": True}


def advise(request_id: str, result: Mapping[str, Any], *, hunt_library: Mapping[str, Any], playbooks: Mapping[str, Any],
           collection_catalog: Mapping[str, Any]) -> dict:
    recs = _records(result, request_id)
    return {"request_id": request_id, "label": LABEL, "ai_assisted": False,
            "hunts": propose_hunts(recs, hunt_library), "playbooks": propose_playbooks(result, playbooks),
            "collections": propose_collections(recs, collection_catalog), "iocs": propose_iocs(result),
            "notes": ["Nothing was created or run. Each proposal names the endpoint that does it, under the examiner's own permission.",
                      "Collections only name a profile; the profile's approval requirement and the two-person flow still decide whether anything is collected."]}
