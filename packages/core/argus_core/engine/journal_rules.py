"""systemd journal rules. `digest` runs in the tool over every parsed entry and keeps a bounded summary (so the rules never depend on the
stored cut); `run_journal` turns the digest into findings and timeline events. Deterministic and hedged: the journal records what processes
logged and what journald attached, not intent; messages are matched on their literal text."""
from __future__ import annotations

from ..errors import ValidationError
from .parsers import authlog as AL
from .parsers.linuxart import WRITABLE, classify_cmd, ips_in, redact
from .results import EvidenceRef, Result
from .timeline import TimestampError

BRUTE_MIN = 5
HIGH = ("reverse_shell", "encoded_payload", "download_and_execute", "anti_forensics")
MED = ("privilege_or_account_change", "defense_evasion")
MAX_EVENTS = 1000
SAMPLE = 300


def _ident(f: dict) -> str:
    return f.get("SYSLOG_IDENTIFIER") or f.get("_COMM") or ""


def _top(d: dict, n: int) -> list:
    return sorted(d.items(), key=lambda kv: (-kv[1], kv[0]))[:n]


def digest(j: dict) -> dict:
    es = j["entries"]
    idents: dict = {}
    units: dict = {}
    boots: set = set()
    fails: dict = {}
    accepted, sudo, created, events = [], [], [], []
    classes: dict = {}
    wexe: dict = {}
    seen_cmd: set = set()
    times = [e["time"] for e in es if e["time"]]
    for e in es:
        f, seq, t = e["fields"], e["seqnum"], e["time"]
        ident = _ident(f)
        if ident:
            idents[ident] = idents.get(ident, 0) + 1
        u = f.get("_SYSTEMD_UNIT")
        if u:
            units[u] = units.get(u, 0) + 1
        boots.add(e["boot_id"])
        msg = f.get("MESSAGE", "")
        if ident.startswith("sshd"):
            m = AL.FAILED.match(msg)
            if m:
                x = fails.setdefault(m.group(4), {"ip": m.group(4), "count": 0, "users": set(), "first_seq": seq, "first_time": t})
                x["count"] += 1
                x["users"].add(m.group(3)[:64])
                x["last_seq"], x["last_time"] = seq, t
            m = AL.ACCEPTED.match(msg)
            if m and len(accepted) < 500:
                accepted.append({"seq": seq, "time": t, "method": m.group(1), "user": m.group(2)[:64], "ip": m.group(3),
                                 "failures_before": fails.get(m.group(3), {}).get("count", 0),
                                 "first_failure_seq": fails.get(m.group(3), {}).get("first_seq")})
                events.append(("linux.journal_ssh_login", f"SSH login accepted for {m.group(2)[:64]} from {m.group(3)} ({m.group(1)})", e))
        if ident == "sudo":
            m = AL.SUDO.match(msg)
            if m:
                cmd = redact(m.group(3), 200)
                cl = classify_cmd(m.group(3))
                if len(sudo) < 500:
                    sudo.append({"seq": seq, "time": t, "user": m.group(1)[:64], "target": m.group(2)[:64], "command": cmd, "classes": cl})
                events.append(("linux.journal_sudo", f"sudo by {m.group(1)[:64]} as {m.group(2)[:64]}: {cmd[:120]}", e))
                for c in cl:
                    x = classes.setdefault(c, {"class": c, "count": 0, "first_seq": seq, "first_time": t, "example": cmd, "source": "sudo", "seqs": [], "ips": set()})
                    x["count"] += 1
                    x["seqs"] = (x["seqs"] + [seq])[:20]
                    x["ips"].update(ips_in(m.group(3)))
        if ident in ("useradd", "adduser"):
            m = AL.USERADD.match(msg)
            if m and len(created) < 100:
                created.append({"seq": seq, "time": t, "user": m.group(1)[:64]})
                events.append(("linux.journal_user_created", f"account {m.group(1)[:64]} created", e))
        cmdline = f.get("_CMDLINE")
        if cmdline and cmdline not in seen_cmd and len(seen_cmd) < 20000:
            seen_cmd.add(cmdline)
            for c in classify_cmd(cmdline):
                x = classes.setdefault(c, {"class": c, "count": 0, "first_seq": seq, "first_time": t, "example": redact(cmdline, 200), "source": "_CMDLINE",
                                           "seqs": [], "ips": set()})
                x["count"] += 1
                x["seqs"] = (x["seqs"] + [seq])[:20]
                x["ips"].update(ips_in(cmdline))
        exe = f.get("_EXE", "")
        if exe.startswith(WRITABLE):
            x = wexe.get(exe)
            if x is None and len(wexe) < 100:
                x = wexe[exe] = {"exe": exe[:300], "count": 0, "first_seq": seq, "first_time": t, "comm": f.get("_COMM", "")[:64],
                                 "unit": f.get("_SYSTEMD_UNIT", "")[:120], "uid": f.get("_UID")}
            if x is not None:
                x["count"] += 1
    fl = sorted(({**x, "users": sorted(x["users"])[:20]} for x in fails.values()), key=lambda x: -x["count"])
    tl = [{"kind": k, "description": d, "seq": e["seqnum"], "time": e["time"]} for k, d, e in events if e["time"]][:MAX_EVENTS]
    sample = [{"seq": e["seqnum"], "time": e["time"], "identifier": _ident(e["fields"])[:64], "pid": e["fields"].get("_PID"),
               "priority": e["fields"].get("PRIORITY"), "message": redact(e["fields"].get("MESSAGE", ""), 300)} for e in es[-SAMPLE:]]
    return {"entries": len(es), "first_time": min(times) if times else None, "last_time": max(times) if times else None, "boots": len(boots),
            "identifiers": _top(idents, 30), "units": _top(units, 30), "ssh_failed": fl[:100], "ssh_failed_total": sum(x["count"] for x in fl),
            "ssh_accepted": accepted, "sudo": sudo, "users_created": created, "command_classes": [{**x, "ips": sorted(x["ips"])[:5]} for x in classes.values()],
            "writable_exe": sorted(wexe.values(), key=lambda x: -x["count"]), "timeline": tl, "timeline_total": len(events), "sample": sample}


def run_journal(r: Result, a: dict, ev: str, sha: str) -> None:
    d = a["digest"]
    whole = EvidenceRef(ev, sha)

    def at(seq, last=None):
        return [EvidenceRef(ev, sha, f"entry seqnum {seq}" if last in (None, seq) else f"entry seqnums {seq}-{last}")]

    r.observation(f"systemd journal ({a['state']}): {d['entries']} entr(y/ies), {d['boots']} boot(s), {d['first_time']} to {d['last_time']}; most frequent: "
                  + ", ".join(f"{k} ({n})" for k, n in d["identifiers"][:6]), basis=[whole],
                  data={"artifact": "systemd_journal", "machine_id": a["machine_id"], "flags": a["incompatible_flags"] + a["compatible_flags"],
                        "read_from": a["source"], "identifiers": d["identifiers"], "units": d["units"], "ssh_failed_total": d["ssh_failed_total"]})
    for x in d["ssh_failed"]:
        if x["count"] >= BRUTE_MIN:
            r.finding(f"{x['count']} failed SSH logins from {x['ip']} (accounts: {', '.join(x['users'][:5])}{'...' if len(x['users']) > 5 else ''})",
                      basis=at(x["first_seq"], x["last_seq"]), severity="medium", confidence=0.9,
                      detail=f"Counted from sshd 'Failed ...' journal messages, {x['first_time']} to {x['last_time']}; the threshold is {BRUTE_MIN}. "
                             "This states what the journal shows, not intent.",
                      data={"rule": "journal_ssh_failed_burst", "ip": x["ip"], "count": x["count"], "accounts": x["users"], "first_time": x["first_time"],
                            "last_time": x["last_time"]})
    for x in d["ssh_accepted"]:
        if x["failures_before"] >= BRUTE_MIN:
            r.finding(f"Successful SSH login for '{x['user']}' from {x['ip']} after {x['failures_before']} failed attempts from the same address",
                      basis=at(x["first_failure_seq"], x["seq"]), severity="high", confidence=0.85,
                      detail=f"Login at {x['time']} ({x['method']}). Order and addresses are taken from the journal; it does not show whether the same person "
                             "made the attempts.",
                      data={"rule": "journal_ssh_success_after_failures", "ip": x["ip"], "user": x["user"], "failures_before": x["failures_before"],
                            "time": x["time"], "method": x["method"]})
    for x in d["users_created"]:
        r.finding(f"Local account '{x['user']}' was created (useradd)", basis=at(x["seq"]), severity="low", confidence=0.95,
                  detail=f"Recorded at {x['time']}. Whether the creation was authorised is not determinable from the journal.",
                  data={"rule": "journal_user_created", "user": x["user"], "time": x["time"]})
    for x in sorted(d["command_classes"], key=lambda x: x["class"]):
        sev = "high" if x["class"] in HIGH else "medium" if x["class"] in MED else "low"
        r.finding(f"Journal records {x['count']} command(s) matching '{x['class']}' ({x['source']})", basis=at(x["first_seq"]), severity=sev, confidence=0.7,
                  detail=f"First at {x['first_time']} (redacted): {x['example']}. Pattern match on logged text: it does not prove the command succeeded.",
                  data={"rule": "journal_command_pattern", "class": x["class"], "source": x["source"], "count": x["count"], "seqs": x["seqs"], "ips": x["ips"]})
    for x in d["writable_exe"][:20]:
        r.finding(f"Process running from a world-writable directory logged to the journal: {x['exe']}", basis=at(x["first_seq"]), severity="medium",
                  confidence=0.6, detail=f"{x['count']} entr(y/ies) from it, first at {x['first_time']} (comm {x['comm'] or '?'}, unit {x['unit'] or '?'}, "
                                         f"uid {x['uid'] or '?'}). Malware is often run from /tmp or /dev/shm; build and test tools sometimes are too.",
                  data={"rule": "journal_exec_writable_dir", "exe": x["exe"], "count": x["count"], "unit": x["unit"], "uid": x["uid"]})
    n = 0
    for x in d["timeline"]:
        try:
            r.timeline_event(x["kind"], x["description"][:400], x["time"], ts_kind="iso", basis=at(x["seq"]),
                             source_field="journal entry __REALTIME_TIMESTAMP (microseconds, UTC)", data={"seqnum": x["seq"]})
            n += 1
        except (ValidationError, TimestampError):
            pass
    if d["timeline_total"] > len(d["timeline"]):
        r.warnings.append(f"Timeline limited to {len(d['timeline'])} of {d['timeline_total']} journal events")
    if a["source"] == "object_scan":
        r.warnings.append("The entry-array index was unusable; entries were read in file order from the ENTRY objects")
    if a["zstd_fields"]:
        r.warnings.append(f"{a['zstd_fields']} ZSTD-compressed field value(s) were not decoded (ZSTD is not supported); entries using them are incomplete")
    if a["errors"]:
        r.warnings.append(f"{len(a['errors'])} structural problem(s) while reading (first: {a['errors'][0]})")
    if a["truncated"]:
        r.warnings.append("Not every entry was read (entry or size limit reached)")
    if d["sudo"]:
        r.warnings.append("sudo command lines may contain sensitive data; they are redacted and only matched classes are reported")
    r.warnings.append("The journal holds what processes logged and journald attached (fields starting with '_' were added by journald); times are the logging "
                      "host's clock; rotation and vacuuming remove older entries; seals (FSS) are not verified")
