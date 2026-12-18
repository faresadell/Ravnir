"""Rules over vsftpd logs. Facts come from the recorded lines only. Times are host local time with no zone, so nothing goes on the UTC timeline."""
from __future__ import annotations

import re

from .parsers.netlogs import is_public
from .results import EvidenceRef

MAX_FINDINGS = 50
FAIL_BURST = 5
BULK_FILES = 100
BULK_BYTES = 1024 ** 3
_EXEC = re.compile(r"\.(?:php\d?|phtml|phar|jsp|jspx|asp|aspx|ashx|cgi|pl|py|sh|bash|exe|dll|so|elf|war|jar|ps1|vbs|bat|cmd|hta|scr)$", re.I)
_WEBROOT = re.compile(r"(?:^|/)(?:var/www|srv/www|htdocs|public_html|wwwroot|webroot|html)(?:/|$)", re.I)


def digest(k: dict) -> dict:
    ev = k["events"]
    fails: dict = {}
    for e in ev:
        if e["command"] == "LOGIN" and e["status"] == "FAIL":
            f = fails.setdefault(e["client"], {"client": e["client"], "count": 0, "users": set(), "first": e, "success_after": None})
            f["count"] += 1
            f["users"].add(e["user"] or "")
        elif e["command"] == "LOGIN" and e["status"] == "OK" and e["client"] in fails and fails[e["client"]]["count"] >= FAIL_BURST and not fails[e["client"]]["success_after"]:
            fails[e["client"]]["success_after"] = e
    bursts = [f | {"users": sorted(u for u in f["users"] if u)[:20]} for f in fails.values() if f["count"] >= FAIL_BURST][:MAX_FINDINGS]
    up = [e for e in ev if e["command"] == "UPLOAD" and e["status"] == "OK" and e["path"]]
    execs = [e | {"webroot": bool(_WEBROOT.search(e["path"]))} for e in up if _EXEC.search(e["path"])][:MAX_FINDINGS]
    anon_up = [e for e in up if e["anonymous"]]
    dl: dict = {}
    for e in ev:
        if e["command"] == "DOWNLOAD" and e["status"] == "OK":
            key = (e["user"] or "", e["client"])
            b = dl.setdefault(key, {"user": e["user"], "client": e["client"], "files": 0, "bytes": 0, "first": e})
            b["files"] += 1
            b["bytes"] += e["bytes"] or 0
    bulk = [b for b in dl.values() if b["files"] >= BULK_FILES or b["bytes"] >= BULK_BYTES][:MAX_FINDINGS]
    logins = [e for e in ev if e["command"] == "LOGIN" and e["status"] == "OK"]
    by: dict = {}
    for e in ev:
        k2 = f"{e['status'] + ' ' if e['status'] else ''}{e['command']}"
        by[k2] = by.get(k2, 0) + 1
    times = [e["time"] for e in ev if e["time"]]
    return {"by_command": by, "fail_bursts": bursts, "exec_uploads": execs, "anon_uploads": {"count": len(anon_up), "first": anon_up[0] if anon_up else None,
            "examples": [e["path"] for e in anon_up[:10]], "clients": sorted({e["client"] for e in anon_up})[:20]},
            "bulk_downloads": bulk, "external_logins": [e for e in logins if is_public(e["client"])][:100],
            "users": sorted({e["user"] for e in logins if e["user"]})[:50], "first": min(times) if times else "", "last": max(times) if times else ""}


def artifact(k: dict) -> dict:
    ev = k["events"]
    return {"format": "vsftpd", "unmatched_lines": k["unmatched_lines"], "truncated": k["truncated"], "entries_total": len(ev), "entries": ev[-300:],
            "digest": digest(k)}


def run_vsftpd(r, a: dict, ev: str, sha: str) -> None:
    at = lambda line: [EvidenceRef(ev, sha, f"line {line}")]                 # noqa: E731
    d = a["digest"]
    span = f" between {d['first']} and {d['last']} (host local time)" if d["first"] else ""
    r.observation(f"vsftpd log: {a['entries_total']} entr(y/ies) by command {d['by_command']}{span}; users who logged in: {', '.join(d['users']) or 'none'}",
                  basis=[EvidenceRef(ev, sha)], data={"artifact": "vsftpd_log", "by_command": d["by_command"], "users": d["users"]})
    for f in d["fail_bursts"]:
        r.finding(f"{f['count']} failed FTP logins from {f['client']}", basis=at(f["first"]["line"]), severity="medium", confidence=0.65,
                  detail=f"Accounts tried: {', '.join(f['users']) or 'not recorded'}. Password guessing against FTP looks like this.",
                  data={"rule": "ftp_login_failures", "ip": f["client"], "count": f["count"], "users": f["users"]})
        s = f["success_after"]
        if s:
            r.finding(f"FTP login as {s['user']} from {f['client']} succeeded after {f['count']} failures (at {s['time']})", basis=at(s["line"]), severity="high",
                      confidence=0.6, detail="A successful login from the same address after repeated failures suggests a guessed password; a user who "
                                             "finally remembered it looks the same. Linked by address (inferred).",
                      data={"rule": "ftp_login_after_failures", "ip": f["client"], "user": s["user"], "failures": f["count"], "time": s["time"], "link": "inferred"})
    for e in d["exec_uploads"]:
        r.finding(f"Script or executable {e['path']} uploaded over FTP by {e['user'] or 'an unrecorded user'} from {e['client']} at {e['time']}"
                  + (" into a web root" if e["webroot"] else ""), basis=at(e["line"]), severity="high" if e["webroot"] else "medium", confidence=0.6,
                  detail="Uploading server-side scripts or binaries is how web shells and tools are planted through FTP; developers deploying code do the same.",
                  data={"rule": "ftp_executable_upload", "path": e["path"], "user": e["user"], "ip": e["client"], "bytes": e["bytes"], "webroot": e["webroot"],
                        "time": e["time"]})
    au = d["anon_uploads"]
    if au["count"]:
        r.finding(f"{au['count']} file(s) uploaded by anonymous FTP users (from {', '.join(au['clients'])})", basis=at(au["first"]["line"]), severity="medium",
                  confidence=0.7, detail="A server that lets anonymous users write files can be used to stage malware or share illegal content. "
                                         f"Examples: {', '.join(au['examples'])}",
                  data={"rule": "ftp_anonymous_upload", "count": au["count"], "clients": au["clients"], "examples": au["examples"]})
    for b in d["bulk_downloads"]:
        r.finding(f"{b['user'] or 'An unrecorded user'} from {b['client']} downloaded {b['files']} file(s), {b['bytes']} bytes over FTP", basis=at(b["first"]["line"]),
                  severity="medium", confidence=0.5,
                  detail=f"At least {BULK_FILES} files or 1 GiB downloaded by one user from one address is the shape of bulk collection or exfiltration; "
                         "backups and mirrors look the same.",
                  data={"rule": "ftp_bulk_download", "user": b["user"], "ip": b["client"], "files": b["files"], "bytes": b["bytes"]})
    for e in d["external_logins"]:
        r.observation(f"FTP login as {e['user']} from public address {e['client']} at {e['time']}", basis=at(e["line"]),
                      data={"artifact": "ftp_login", "user": e["user"], "ip": e["client"], "time": e["time"]})
    if a.get("truncated"):
        r.warnings.append("the log has more lines than the parser reads: later lines were not analysed")
    r.warnings.append("vsftpd.log times are host local time with no zone: they are reported as written and not placed on the UTC timeline. "
                      "Only vsftpd's own log format is read (not xferlog), and only what vsftpd was configured to log appears.")
