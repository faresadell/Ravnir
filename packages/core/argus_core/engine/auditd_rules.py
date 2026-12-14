"""Linux auditd log rules. `digest` runs in the tool over every parsed event and keeps a bounded summary; `run_auditd` turns it into findings
and timeline events. Deterministic and hedged: auditd records only what its rules (and audit-aware programs) asked for."""
from __future__ import annotations

from ..errors import ValidationError
from .parsers.linuxart import WRITABLE, classify_cmd, ips_in, redact
from .results import EvidenceRef, Result
from .timeline import TimestampError

BRUTE_MIN = 5
HIGH = ("reverse_shell", "encoded_payload", "download_and_execute", "anti_forensics")
MED = ("privilege_or_account_change", "defense_evasion")
ACCOUNT = ("ADD_USER", "DEL_USER", "ADD_GROUP", "DEL_GROUP", "USER_CHAUTHTOK", "USER_MGMT", "GRP_MGMT", "ACCT_LOCK", "ACCT_UNLOCK")
LOGIN = ("USER_LOGIN", "USER_AUTH")
MAX_EVENTS = 1000
EXECVE_SYSCALLS = ("59", "322", "11", "execve", "execveat")   # x86_64 execve/execveat, i386 execve, or the name with log_format=ENRICHED


def _loc(e) -> str:
    return f"line {e['line']} (audit serial {e['serial']})"


def tampering(e) -> bool:
    c = e["config"] or {}
    if e["type"] == "CONFIG_CHANGE" and (c.get("audit_enabled") == "0" or (c.get("op") or "").strip('"') in ("remove_rule", "remove_watch", "remove_all")):
        return True
    text = e["argv"] or e["cmd"] or e["proctitle"] or ""
    return text.startswith(("auditctl -D", "auditctl -e 0", "/sbin/auditctl -D", "/sbin/auditctl -e 0", "/usr/sbin/auditctl -D", "/usr/sbin/auditctl -e 0")) \
        or e["type"] in ("DAEMON_END", "DAEMON_ABORT")


def digest(a: dict) -> dict:
    es = a["events"]
    fails: dict = {}
    logins, accounts, tamper, cmds_tl = [], [], [], []
    classes: dict = {}
    wexe: dict = {}
    keys: dict = {}
    seen: set = set()
    for e in es:
        if e["key"] and e["key"] != "(null)":
            keys[e["key"]] = keys.get(e["key"], 0) + 1
        if e["type"] in LOGIN and e["addr"]:
            ok = (e["res"] or "").lower() in ("success", "yes", "1")
            if not ok:
                x = fails.setdefault(e["addr"], {"addr": e["addr"], "count": 0, "accounts": set(), "first": _loc(e), "first_time": e["time"]})
                x["count"] += 1
                x["accounts"].add(e["acct"] or "?")
                x["last"], x["last_time"] = _loc(e), e["time"]
            elif e["type"] == "USER_LOGIN" and len(logins) < 500:
                f = fails.get(e["addr"], {})
                logins.append({"loc": _loc(e), "time": e["time"], "acct": e["acct"], "addr": e["addr"], "exe": e["exe"], "terminal": e["terminal"],
                               "failures_before": f.get("count", 0), "first_failure": f.get("first")})
        if e["type"] in ACCOUNT and len(accounts) < 200:
            accounts.append({"loc": _loc(e), "time": e["time"], "type": e["type"], "op": e["op"], "acct": e["acct"], "exe": e["exe"], "res": e["res"], "auid": e["auid"]})
        if tampering(e) and len(tamper) < 100:
            tamper.append({"loc": _loc(e), "time": e["time"], "type": e["type"], "detail": redact(e["argv"] or e["cmd"] or str(e["config"] or ""), 200),
                           "auid": e["auid"]})
        text = e["argv"] or e["cmd"] or e["proctitle"]
        if text:
            cl = classify_cmd(text) if text not in seen or e["cmd"] else []
            if len(seen) < 50000:
                seen.add(text)
            for c in cl:
                x = classes.setdefault(c, {"class": c, "count": 0, "first": _loc(e), "first_time": e["time"], "example": redact(text, 200), "ips": set(),
                                           "auid": e["auid"], "exe": e["exe"]})
                x["count"] += 1
                x["ips"].update(ips_in(text))
            if e["cmd"] or cl:
                cmds_tl.append(e)
        if e["exe"] and e["exe"].startswith(WRITABLE) and (e["syscall"] in EXECVE_SYSCALLS or "EXECVE" in e["types"]):
            x = wexe.get(e["exe"])
            if x is None and len(wexe) < 100:
                x = wexe[e["exe"]] = {"exe": e["exe"], "count": 0, "first": _loc(e), "first_time": e["time"], "auid": e["auid"], "uid": e["uid"],
                                      "argv": redact(e["argv"] or "", 160)}
            if x is not None:
                x["count"] += 1
    tl = []
    cmd_ids = {id(e) for e in cmds_tl}
    for e in es:
        if len(tl) >= MAX_EVENTS or not e["time"]:
            continue
        if e["type"] == "USER_LOGIN" and (e["res"] or "").lower() == "success":
            tl.append({"kind": "linux.audit_login", "description": f"login: {e['acct'] or '?'} from {e['addr'] or e['hostname'] or 'local'} via {e['exe'] or '?'}",
                       "loc": _loc(e), "time": e["time"]})
        elif e["type"] in ACCOUNT:
            tl.append({"kind": "linux.audit_account_change", "description": f"{e['type']} {e['op'] or ''} {e['acct'] or ''} ({e['res'] or '?'})".replace("  ", " "),
                       "loc": _loc(e), "time": e["time"]})
        elif tampering(e):
            tl.append({"kind": "linux.audit_tampering", "description": f"audit configuration/daemon change: {e['type']}", "loc": _loc(e), "time": e["time"]})
        elif id(e) in cmd_ids:
            tl.append({"kind": "linux.audit_command", "description": f"command (auid {e['auid'] or '?'}): {redact(e['argv'] or e['cmd'] or e['proctitle'], 160)}",
                       "loc": _loc(e), "time": e["time"]})
    times = [e["time"] for e in es if e["time"]]
    return {"events": len(es), "first_time": min(times) if times else None, "last_time": max(times) if times else None,
            "nodes": sorted({e["node"] for e in es if e["node"]})[:20], "keys": sorted(keys.items(), key=lambda kv: -kv[1])[:30],
            "failed_logins": sorted(({**x, "accounts": sorted(x["accounts"])[:20]} for x in fails.values()), key=lambda x: -x["count"])[:100],
            "logins": logins, "accounts": accounts, "tampering": tamper, "command_classes": [{**x, "ips": sorted(x["ips"])[:5]} for x in classes.values()],
            "writable_exe": sorted(wexe.values(), key=lambda x: -x["count"]), "timeline": tl}


def run_auditd(r: Result, a: dict, ev: str, sha: str) -> None:
    d = a["digest"]
    whole = EvidenceRef(ev, sha)

    def at(loc):
        return [EvidenceRef(ev, sha, loc)]

    r.observation(f"auditd log: {d['events']} event(s) from {a['lines']} line(s), {d['first_time']} to {d['last_time']}; record types: "
                  + ", ".join(f"{k} ({n})" for k, n in list(a["types"].items())[:8]), basis=[whole],
                  data={"artifact": "auditd", "types": a["types"], "keys": d["keys"], "nodes": d["nodes"]})
    for x in d["failed_logins"]:
        if x["count"] >= BRUTE_MIN:
            r.finding(f"{x['count']} failed authentications from {x['addr']} (accounts: {', '.join(x['accounts'][:5])})", basis=at(x["first"]), severity="medium",
                      confidence=0.85, detail=f"USER_AUTH/USER_LOGIN records with a failed result, {x['first_time']} to {x['last_time']} (last at {x['last']}); "
                                              f"the threshold is {BRUTE_MIN}. This states what auditd recorded, not intent.",
                      data={"rule": "auditd_failed_login_burst", "addr": x["addr"], "count": x["count"], "accounts": x["accounts"]})
    for x in d["logins"]:
        if x["failures_before"] >= BRUTE_MIN:
            r.finding(f"Successful login for '{x['acct']}' from {x['addr']} after {x['failures_before']} failed authentications from the same address",
                      basis=at(x["loc"]), severity="high", confidence=0.8,
                      detail=f"Login at {x['time']} via {x['exe'] or '?'} (first failure at {x['first_failure']}). The log does not show the same person made the attempts.",
                      data={"rule": "auditd_login_after_failures", "addr": x["addr"], "acct": x["acct"], "failures_before": x["failures_before"], "time": x["time"]})
    for x in d["accounts"][:30]:
        r.finding(f"Account change recorded: {x['type']} {x['acct'] or ''}".rstrip(), basis=at(x["loc"]), severity="low", confidence=0.9,
                  detail=f"At {x['time']} by {x['exe'] or '?'} (auid {x['auid'] or '?'}, op {x['op'] or '?'}, result {x['res'] or '?'}). Whether it was authorised is "
                         "not determinable from the log.",
                  data={"rule": "auditd_account_change", "type": x["type"], "acct": x["acct"], "time": x["time"], "res": x["res"]})
    if d["tampering"]:
        x = d["tampering"][0]
        r.finding(f"Audit configuration or daemon change: {len(d['tampering'])} record(s)", basis=at(x["loc"]), severity="high", confidence=0.7,
                  detail=f"First at {x['time']}: {x['type']} {x['detail']}. Rules removed, auditing disabled or the daemon stopped reduce what was recorded "
                         "afterwards; administrators and package upgrades do this too.",
                  data={"rule": "auditd_audit_tampering", "count": len(d["tampering"]), "records": [t["loc"] for t in d["tampering"][:20]]})
    for x in sorted(d["command_classes"], key=lambda x: x["class"]):
        sev = "high" if x["class"] in HIGH else "medium" if x["class"] in MED else "low"
        r.finding(f"auditd records {x['count']} command(s) matching '{x['class']}'", basis=at(x["first"]), severity=sev, confidence=0.75,
                  detail=f"First at {x['first_time']} (auid {x['auid'] or '?'}, exe {x['exe'] or '?'}; redacted): {x['example']}. "
                         "Recorded arguments show what was executed or requested; they do not show the outcome.",
                  data={"rule": "auditd_command_pattern", "class": x["class"], "count": x["count"], "ips": x["ips"]})
    for x in d["writable_exe"][:20]:
        r.finding(f"Program executed from a world-writable directory: {x['exe']}", basis=at(x["first"]), severity="medium", confidence=0.65,
                  detail=f"{x['count']} execution record(s), first at {x['first_time']} (auid {x['auid'] or '?'}, uid {x['uid'] or '?'}; arguments: {x['argv'] or '-'}). "
                         "Malware is often run from /tmp or /dev/shm; build and test tools sometimes are too.",
                  data={"rule": "auditd_exec_writable_dir", "exe": x["exe"], "count": x["count"], "auid": x["auid"]})
    for x in d["timeline"]:
        try:
            r.timeline_event(x["kind"], x["description"][:400], x["time"], ts_kind="iso", basis=at(x["loc"]),
                             source_field="msg=audit(epoch.ms:serial) (seconds since 1970, UTC)", data={"locator": x["loc"]})
        except (ValidationError, TimestampError):
            pass
    if len(d["timeline"]) >= MAX_EVENTS:
        r.warnings.append(f"Timeline limited to {MAX_EVENTS} auditd events")
    if a["truncated"]:
        r.warnings.append("Not every line was read (line or event limit reached)")
    r.warnings.append("auditd records only what its rules asked for (and what audit-aware programs reported): absence of a record is not absence of activity; "
                      "times are the logging host's clock; the ENRICHED name tail is not used")
