"""Rules over Santa (macOS) logs. Facts come from the recorded lines only; nothing is run. Santa writes UTC ('Z'), so events go on the timeline."""
from __future__ import annotations

from ..errors import ValidationError
from .parsers.linuxart import WRITABLE
from .results import EvidenceRef
from .timeline import TimestampError

MAX_FINDINGS = 50
HIGH = ("reverse_shell", "encoded_payload", "download_and_execute", "anti_forensics")
SUSPECT_DIRS = WRITABLE + ("/private/tmp/", "/private/var/tmp/", "/Users/Shared/")
LOG_DIRS = ("/var/db/santa/", "/private/var/db/santa/", "/var/log/", "/private/var/log/", "/var/audit/", "/private/var/audit/")
OWN_LOGS = ("/var/db/santa/", "/private/var/db/santa/", "/var/audit/", "/private/var/audit/")
LOG_WRITERS = ("newsyslog", "santad", "syslogd", "logd", "auditd", "aslmanager", "com.apple.santad", "launchd")
BLOCK = ("DENY", "BLOCK")


def suspect_path(p: str):
    if not p:
        return None
    if p.startswith(SUSPECT_DIRS):
        return "temporary or shared directory"
    if p.startswith("/Volumes/"):
        return "external or mounted volume"
    if "/." in p:
        return "hidden directory or file"
    return None


def log_tamper(e) -> bool:
    path = e["path"] or ""
    if e["action"] not in ("DELETE", "RENAME", "LINK", "WRITE") or not path.startswith(LOG_DIRS):
        return False
    if e["action"] == "WRITE" and not path.startswith(OWN_LOGS):        # many daemons write their own files under /var/log; only Santa's and the audit trail count
        return False
    proc = (e["process"] or (e["process_path"] or "").rsplit("/", 1)[-1] or "").strip()
    return proc not in LOG_WRITERS


def digest(k: dict) -> dict:
    """Computed in the tool on every event, so the stored output stays bounded and the rules never depend on the cut."""
    ev = k["events"]
    ex = [e for e in ev if e["action"] == "EXEC"]
    blocked = [e for e in ex if (e["decision"] or "") in BLOCK][:MAX_FINDINGS]
    unknown, seen = [], set()
    for e in ex:
        if e["decision"] == "ALLOW" and e["reason"] == "UNKNOWN" and (e["sha256"] or e["path"]) not in seen and len(unknown) < MAX_FINDINGS:
            seen.add(e["sha256"] or e["path"])
            unknown.append(e | {"runs": sum(1 for x in ex if (x["sha256"] or x["path"]) == (e["sha256"] or e["path"]))})
    sus, seen = [], set()
    for e in ex:
        why = suspect_path(e["path"])
        if why and e["path"] not in seen and len(sus) < MAX_FINDINGS:
            seen.add(e["path"])
            sus.append(e | {"why": why})
    args = [e for e in ex if e["classes"]][:MAX_FINDINGS]
    tamper = [e for e in ev if log_tamper(e)][:MAX_FINDINGS]
    quar, seen = [], set()
    for e in ex:
        if e["quarantine_url"] and (e["sha256"] or e["path"]) not in seen and len(quar) < 100:
            seen.add(e["sha256"] or e["path"])
            quar.append(e)
    disks = [e for e in ev if e["action"] == "DISKAPPEAR"][-100:]
    users = sorted({e["user"] for e in ex if e["user"]})[:50]
    times = [e["time"] for e in ev]
    return {"by_action": k["by_action"], "blocked": blocked, "unknown_allowed": unknown, "suspect_path": sus, "suspicious_args": args,
            "log_tamper": tamper, "quarantined": quar, "disks": disks, "users": users, "first": min(times) if times else "", "last": max(times) if times else "",
            "decisions": {d: sum(1 for e in ex if e["decision"] == d) for d in sorted({e["decision"] or "none" for e in ex} - {"none"})},
            "timeline_exec": (blocked + sus + args + quar + ex[-400:])[-600:]}


def artifact(k: dict) -> dict:
    ev = k["events"]
    return {"format": "santa", "unmatched_lines": k["unmatched_lines"], "truncated": k["truncated"], "entries_total": len(ev), "entries": ev[-300:],
            "digest": digest(k)}


def run_santa(r, a: dict, ev: str, sha: str) -> None:
    at = lambda line: [EvidenceRef(ev, sha, f"line {line}")]                 # noqa: E731
    d = a["digest"]
    who = lambda e: f" by {e['user']} (uid {e['uid']})" if e["user"] else (f" by uid {e['uid']}" if e["uid"] is not None else "")  # noqa: E731
    args = lambda e: f" Arguments (redacted): {e['args']}" if e["args"] else ""                                                 # noqa: E731
    span = f" from {d['first']} to {d['last']}" if d["first"] else ""
    r.observation(f"Santa log: {a['entries_total']} event(s) by action {d['by_action']}{span}; execution decisions {d['decisions']}; users: {', '.join(d['users']) or 'none'}",
                  basis=[EvidenceRef(ev, sha)], data={"artifact": "santa_log", "by_action": d["by_action"], "decisions": d["decisions"], "users": d["users"]})
    for e in d["blocked"]:
        r.finding(f"Santa blocked execution of {e['path']}{who(e)} at {e['time']} (reason {e['reason'] or 'not recorded'})", basis=at(e["line"]), severity="medium",
                  confidence=0.8, detail=f"Santa decision {e['decision']}; SHA-256 {e['sha256'] or 'not recorded'}; signer {e['cert_cn'] or 'unsigned or not recorded'}. "
                                         "The binary did not run, but something tried to run it: an unapproved download, a user installing software, or malware." + args(e),
                  data={"rule": "santa_exec_blocked", "path": e["path"], "sha256": e["sha256"], "decision": e["decision"], "reason": e["reason"], "user": e["user"],
                        "uid": e["uid"], "time": e["time"], "cert_cn": e["cert_cn"]})
    for e in d["unknown_allowed"]:
        r.finding(f"Santa allowed {e['path']}{who(e)}, which no rule covers ({e['runs']} run(s), first at {e['time']})", basis=at(e["line"]), severity="low", confidence=0.7,
                  detail=f"decision ALLOW with reason UNKNOWN means Santa ran in monitor mode and would have blocked this binary in lockdown mode. "
                         f"SHA-256 {e['sha256'] or 'not recorded'}; signer {e['cert_cn'] or 'unsigned or not recorded'}. Newly installed ordinary software also appears this way.",
                  data={"rule": "santa_unknown_binary_allowed", "path": e["path"], "sha256": e["sha256"], "runs": e["runs"], "user": e["user"], "time": e["time"],
                        "cert_cn": e["cert_cn"]})
    for e in d["suspect_path"]:
        r.finding(f"Program executed from a {e['why']}: {e['path']}{who(e)} at {e['time']}", basis=at(e["line"]), severity="medium", confidence=0.6,
                  detail=f"Santa decision {e['decision']} ({e['reason']}); SHA-256 {e['sha256'] or 'not recorded'}; signer {e['cert_cn'] or 'unsigned or not recorded'}. "
                         "macOS applications are installed under /Applications and system paths; dropped tools often run from /tmp, /Users/Shared, "
                         "a mounted disk image or a hidden folder. Installers and developer builds also run from such places." + args(e),
                  data={"rule": "santa_exec_suspect_path", "path": e["path"], "why": e["why"], "sha256": e["sha256"], "decision": e["decision"], "user": e["user"],
                        "time": e["time"]})
    for e in d["suspicious_args"]:
        hi = [c for c in e["classes"] if c in HIGH]
        r.finding(f"{e['path']}{who(e)} ran with arguments matching {', '.join(e['classes'])} at {e['time']}", basis=at(e["line"]),
                  severity="high" if hi else "medium", confidence=0.7,
                  detail="Pattern match on the arguments Santa recorded, shared with the shell-history rules; the command was not run here." + args(e),
                  data={"rule": "santa_suspicious_arguments", "path": e["path"], "classes": e["classes"], "ips": e["ips"], "user": e["user"], "time": e["time"],
                        "sha256": e["sha256"]})
    for e in d["log_tamper"]:
        tgt = f" to {e['new_path']}" if e["new_path"] else ""
        r.finding(f"Log file {e['path']} {e['action'].lower()}{tgt} by {e['process'] or e['process_path'] or 'an unnamed process'}{who(e)} at {e['time']}",
                  basis=at(e["line"]), severity="medium", confidence=0.55,
                  detail="Santa, system and audit logs are normally deleted or renamed only by newsyslog rotation, and Santa's and the audit logs written only "
                         "by their daemons. Another process doing so can be log tampering; an administrator's cleanup looks the same.",
                  data={"rule": "santa_log_file_tampering", "path": e["path"], "new_path": e["new_path"], "action": e["action"], "process": e["process"],
                        "process_path": e["process_path"], "user": e["user"], "time": e["time"]})
    for e in d["quarantined"]:
        r.observation(f"Downloaded program {e['path']} ran{who(e)} at {e['time']}; quarantine source {e['quarantine_url']}", basis=at(e["line"]),
                      data={"artifact": "santa_quarantined_exec", "path": e["path"], "sha256": e["sha256"], "url": e["quarantine_url"], "time": e["time"]})
    for e in d["disks"]:
        what = f"disk image {e['dmg_path']}" if e["dmg_path"] else f"{e['model'] or 'device'} on {e['bus'] or 'unknown bus'}"
        r.observation(f"Volume '{e['volume'] or '-'}' ({e['fs'] or '?'}) appeared at {e['time']}: {what}", basis=at(e["line"]),
                      data={"artifact": "santa_disk", "volume": e["volume"], "fs": e["fs"], "bus": e["bus"], "model": e["model"], "serial": e["serial"],
                            "dmg_path": e["dmg_path"], "mount": e["mount"]})
        try:
            r.timeline_event("macos.disk_appear", f"volume {e['volume'] or '-'} appeared ({what})"[:200], e["time"], ts_kind="iso", basis=at(e["line"]),
                             source_field="santa log time", data={"volume": e["volume"], "bus": e["bus"], "dmg_path": e["dmg_path"]})
        except (ValidationError, TimestampError):
            pass
    done = set()
    for e in d["timeline_exec"]:
        if e["line"] in done:
            continue
        done.add(e["line"])
        try:
            r.timeline_event("macos.santa_exec", f"{e['decision'] or '?'} {e['path'] or '-'}{who(e)}"[:200], e["time"], ts_kind="iso", basis=at(e["line"]),
                             source_field="santa log time", data={"path": e["path"], "decision": e["decision"], "reason": e["reason"], "sha256": e["sha256"]})
        except (ValidationError, TimestampError):
            pass
    if a.get("truncated"):
        r.warnings.append("the log has more lines than the parser reads: later lines were not analysed")
    r.warnings.append("Santa logs what its configuration asks for (file-operation logging is optional) and rotates santa.log; older events are in "
                      "santa.log.N.gz, which must be added separately. Root can stop Santa or edit its logs.")
