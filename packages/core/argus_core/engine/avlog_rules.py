"""Rules for antivirus product logs (parsers/avlogs.py). Deterministic and hedged: an antivirus log records what the product detected, blocked
or failed to remediate. A detection name is the vendor's label, not proof the file ran; a block means it was stopped. Vendor action codes
are reported raw. Only POSIX (UTC) times are placed on the timeline; local-clock times stay in the findings."""
from __future__ import annotations

import re

from ..errors import ValidationError
from .results import EvidenceRef, Result
from .timeline import TimestampError

PRODUCTS = {"sophos_av": "Sophos Anti-Virus", "symantec_av": "Symantec Endpoint Protection", "mcafee_access_protection": "McAfee VirusScan Access Protection",
            "trendmicro_scan": "Trend Micro OfficeScan scan-result", "trendmicro_webrep": "Trend Micro OfficeScan web-reputation"}
TAMPER = re.compile(r"(?:termination|modification|disabling|stopping|uninstall\w*) of (?:McAfee|Symantec|Sophos|Trend|anti-?virus|security|protection)|"
                    r"protect (?:McAfee|anti-?virus|security) (?:processes|services|files)|self-?protection|tamper", re.I)
MULTI_PATHS = 3
MAX_THREATS = 50
MAX_BLOCKS = 30
MAX_TIMELINE = 500


def _where(e) -> str:
    return f"{e['time']} {'UTC' if e['time_zone'] == 'UTC' else 'local time'}" if e["time"] else "an unknown time"


def run_av(ev: str, sha: str, x: dict, truncated: bool) -> Result:
    whole = EvidenceRef(ev, sha)
    events, prod = x["events"], x["product"]
    name = PRODUCTS.get(prod, prod)

    def at(*lines):
        ls = sorted(set(lines))
        return [EvidenceRef(ev, sha, f"line {ls[0]}" if len(ls) == 1 else f"lines {ls[0]}-{ls[-1]}")]

    kinds: dict = {}
    for e in events:
        kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
    r = Result("partial" if truncated or x["truncated"] else "ok", f"{name} log: {len(events)} event(s)",
               output={"counts": {"events": len(events), **kinds}}, evidence_refs=[whole])
    r.observation(f"{name} log: {len(events)} event(s) - " + ", ".join(f"{k} {n}" for k, n in sorted(kinds.items(), key=lambda kv: -kv[1])), basis=[whole],
                  data={"artifact": "antivirus_log", "product": prod, "kinds": kinds,
                        "first": next((e["time"] for e in events if e["time"]), None), "last": next((e["time"] for e in reversed(events) if e["time"]), None)})

    # one finding per (threat, path) detected
    threats: dict = {}
    for e in events:
        if e["kind"] == "detection" and e["threat"]:
            threats.setdefault((e["threat"], (e["path"] or "").lower()), []).append(e)
    remediated = {(e["path"] or "").lower(): e for e in events if e["kind"] == "remediation" and e["path"] and e["action"] != "remediation failed"}
    threat_named_act = {e["threat"]: e for e in events if e["kind"] == "remediation" and e["threat"]}
    for (threat, _), es in list(threats.items())[:MAX_THREATS]:
        f = es[0]
        failed = any(e["action"] == "remediation failed" for e in es)
        rem = remediated.get((f["path"] or "").lower()) or threat_named_act.get(threat)
        users = sorted({e["user"] for e in es if e["user"]})
        hosts = sorted({e["host"] for e in es if e["host"]})
        outcome = ("the log says remediation failed" if failed else f"a later line says the file was {rem['action']} (line {rem['line']})" if rem
                   else f"vendor action codes {', '.join(sorted({e['action_code'] for e in es if e['action_code']}))} (not decoded)" if any(e["action_code"] for e in es)
                   else "no remediation line was found for it")
        r.finding(f"{name} detected '{threat}' in {f['path'] or 'an unnamed object'} at {_where(f)}", basis=at(*(e["line"] for e in es)),
                  severity="high" if failed else "medium", confidence=0.8,
                  detail=f"{len(es)} detection line(s); {outcome}." + (f" User(s): {', '.join(users)}." if users else "") + (f" Host(s): {', '.join(hosts)}." if hosts else "")
                         + " The name is the vendor's label; it says the product matched the file, not that it ran. Test files (EICAR) and potentially "
                           "unwanted tools are labelled the same way.",
                  data={"rule": "av_threat_detected", "product": prod, "threat": threat, "path": f["path"], "first": f["time"], "time_zone": f["time_zone"],
                        "detections": len(es), "remediation_failed": failed, "remediation": rem["action"] if rem else None, "users": users, "hosts": hosts})
    by_threat: dict = {}
    for (threat, p), es in threats.items():
        by_threat.setdefault(threat, {})[p] = es[0]
    for threat, paths in by_threat.items():
        if len(paths) >= MULTI_PATHS:
            es = list(paths.values())
            r.finding(f"'{threat}' was detected in {len(paths)} different locations", basis=at(*(e["line"] for e in es)), severity="medium", confidence=0.6,
                      detail="The same detection name on several paths can mean a copy spreading (shares, removable media, user folders) or a scan "
                             "of an archive or backup holding several copies. Paths: " + "; ".join(sorted(e["path"] or "?" for e in es)[:10]),
                      data={"rule": "av_threat_multiple_locations", "product": prod, "threat": threat, "locations": len(paths), "threshold": MULTI_PATHS})
    for e in [e for e in events if e["kind"] == "remediation" and e["action"] == "remediation failed" and not e["threat"]][:MAX_THREATS]:
        r.finding(f"{name} reported a failed clean-up at {_where(e)}", basis=at(e["line"]), severity="medium", confidence=0.7,
                  detail=f"Line text: {(e['text'] or '')[:300]}. A threat the product could not remove may still be present.",
                  data={"rule": "av_remediation_failed", "product": prod, "time": e["time"]})

    # access-protection blocks
    groups: dict = {}
    for e in events:
        if e["kind"] in ("blocked", "would_block"):
            groups.setdefault((e["rule"], e["process"], e["kind"]), []).append(e)
    n = 0
    for (rule, proc, kind), es in groups.items():
        targets = sorted({e["target"] for e in es if e["target"]})
        users = sorted({e["user"] for e in es if e["user"]})
        enforced = kind == "blocked"
        if rule and TAMPER.search(rule):
            r.finding(f"{proc or 'A process'} tried to stop or change the security product ({'blocked' if enforced else 'NOT blocked: rule not enforced'})",
                      basis=at(*(e["line"] for e in es)), severity="medium" if enforced else "high", confidence=0.7,
                      detail=f"Rule '{rule}' matched {len(es)} time(s) from {_where(es[0])}; targets: {', '.join(targets[:6]) or '?'}"
                             + (f"; user(s) {', '.join(users)}" if users else "") + ". Attackers terminate or alter antivirus before running tools; "
                             "administrators using process managers (Process Explorer, Task Manager) or uninstallers trigger it too.",
                      data={"rule": "av_tamper_attempt", "product": prod, "av_rule": rule, "process": proc, "enforced": enforced, "count": len(es), "targets": targets[:20],
                            "users": users})
        elif n < MAX_BLOCKS:
            n += 1
            r.finding(f"Access-protection rule {'blocked' if enforced else 'would have blocked (not enforced)'} {proc or 'a process'}: {rule or '?'}",
                      basis=at(*(e["line"] for e in es)), severity="low", confidence=0.6,
                      detail=f"{len(es)} line(s) from {_where(es[0])}; targets: {', '.join(targets[:6]) or '?'}"
                             + (f"; user(s) {', '.join(users)}" if users else "") + ". Products ship many such rules and legitimate software trips "
                             "them; the rule name says what was protected." + ("" if enforced else " The rule only reported: the action went ahead."),
                      data={"rule": "av_access_protection_block", "product": prod, "av_rule": rule, "process": proc, "enforced": enforced, "count": len(es),
                            "targets": targets[:20]})

    # web-reputation blocks, grouped by URL host and process
    webs: dict = {}
    for e in events:
        if e["kind"] == "web_block":
            host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", e["url"] or "", flags=re.I).split("/", 1)[0][:255] or "?"
            webs.setdefault((host.lower(), e["process"]), []).append(e)
    for (host, proc), es in list(webs.items())[:MAX_BLOCKS]:
        cats = sorted({e["category"] for e in es if e["category"]})
        r.finding(f"Web reputation blocked {proc or 'a process'} from reaching {host} ({', '.join(cats) or 'no category'})", basis=at(*(e["line"] for e in es)),
                  severity="medium" if any(re.search(r"malware|phish|c&c|command|ransom|spyware", c, re.I) for c in cats) else "low", confidence=0.6,
                  detail=f"{len(es)} blocked request(s) from {_where(es[0])}; URL(s) (query removed): " + "; ".join(sorted({e['url'] or '?' for e in es})[:5])
                         + ". A block shows something tried to reach the address; command-line downloaders (wget, curl, PowerShell, certutil, bitsadmin) "
                           "are more telling than browsers. The category is the vendor's rating.",
                  data={"rule": "av_web_reputation_block", "product": prod, "host": host, "process": proc, "count": len(es), "categories": cats})

    tl = 0
    for e in events:
        if tl >= MAX_TIMELINE:
            break
        if e["time_zone"] == "UTC" and e["kind"] in ("detection", "web_block"):
            desc = (f"{name}: '{e['threat']}' in {e['path'] or '?'}" if e["kind"] == "detection" else f"{name}: blocked {e['process'] or '?'} -> {e['url'] or '?'}")
            try:
                r.timeline_event("av.detection" if e["kind"] == "detection" else "av.web_block", desc[:400], e["time"], ts_kind="iso", basis=at(e["line"]),
                                 source_field="antivirus log POSIX time field (UTC)", data={"line": e["line"]})
                tl += 1
            except (ValidationError, TimestampError):
                pass
    if truncated or x["truncated"]:
        r.warnings.append("Not every line was read (size or event limit reached)")
    if x["unmatched_lines"]:
        r.warnings.append(f"{x['unmatched_lines']} line(s) did not match the {name} layout and were not interpreted")
    if any(e["time"] and e["time_zone"] != "UTC" for e in events):
        r.warnings.append("Times written in the machine's local clock (no zone in the log) are kept in findings and not placed on the UTC timeline")
    if prod == "symantec_av":
        r.warnings.append("Symantec action and event codes are reported as numbers; their meaning differs between product versions and is not decoded")
    if len(threats) > MAX_THREATS:
        r.warnings.append(f"{len(threats)} detections found; the first {MAX_THREATS} are reported")
    return r
