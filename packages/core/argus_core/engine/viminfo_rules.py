"""Rules over Vim's .viminfo. Facts come from the recorded entries only; nothing is run. Vim 8+ entries carry Unix epoch times (UTC) and go on the
timeline; older entries have no time. Register contents are never read into results."""
from __future__ import annotations

import re

from ..errors import ValidationError
from .results import EvidenceRef
from .timeline import TimestampError

MAX_FINDINGS = 50
HIGH = ("reverse_shell", "encoded_payload", "download_and_execute", "anti_forensics")
SENSITIVE = (
    ("accounts", re.compile(r"^/etc/(?:passwd|shadow|group|gshadow)-?$|^/etc/sudoers(?:\.d/.*)?$")),
    ("ssh", re.compile(r"^/etc/ssh/sshd_config(?:\.d/.*)?$|/\.ssh/authorized_keys2?$")),
    ("scheduled_or_startup", re.compile(r"^/etc/(?:crontab|cron\.(?:d|hourly|daily|weekly|monthly)/.*|rc\.local|init\.d/.*)$|^/var/spool/cron/|"
                                        r"^/(?:etc|lib|usr/lib)/systemd/system/.*\.(?:service|timer)$|/\.config/systemd/user/.*\.(?:service|timer)$")),
    ("loader_or_pam", re.compile(r"^/etc/ld\.so\.preload$|^/etc/pam\.d/|^/(?:lib|usr/lib)(?:64)?/security/")),
    ("shell_profile", re.compile(r"/\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile|bash_logout)$|^/etc/(?:profile|bash\.bashrc|profile\.d/.*)$")),
    ("hosts_or_resolver", re.compile(r"^/etc/(?:hosts|resolv\.conf)$")),
    ("log_file", re.compile(r"^/var/log/")),
)
SEV = {"accounts": "medium", "ssh": "medium", "scheduled_or_startup": "medium", "loader_or_pam": "high", "shell_profile": "low", "hosts_or_resolver": "low",
       "log_file": "medium"}
_ESCAPE = re.compile(r"^\s*(?:silent!?\s*)?(?:!|r(?:ead)?\s*!|w(?:rite)?\s*!|\d*,?\d*!|ter(?:minal)?\b|sh(?:ell)?\b|py(?:thon)?3?\s|lua\s|perl\s|ruby\s)")


def sensitive_class(path: str):
    p = path or ""
    if p.startswith("~/"):
        p = "/home/user/" + p[2:]
    return next((c for c, rx in SENSITIVE if rx.search(p)), None)


def digest(k: dict) -> dict:
    items = k["items"]
    files: dict = {}
    for i in items:
        if i["path"]:
            c = sensitive_class(i["path"])
            if c:
                f = files.setdefault(i["path"], {"path": i["path"], "class": c, "first": i, "last_time": i["time"], "count": 0})
                f["count"] += 1
                if i["time"] and (f["last_time"] is None or i["time"] > f["last_time"]):
                    f["last_time"] = i["time"]
    esc = [i for i in items if i["kind"] == "command" and i["value"] and _ESCAPE.match(i["value"])][:MAX_FINDINGS]
    by: dict = {}
    for i in items:
        by[i["kind"]] = by.get(i["kind"], 0) + 1
    return {"by_kind": by, "sensitive_files": list(files.values())[:MAX_FINDINGS], "shell_escapes": esc,
            "timeline": [i for i in items if i["time"] and i["kind"] in ("command", "file_mark", "jump", "file_history")][-500:]}


def artifact(k: dict) -> dict:
    return {"format": "viminfo", "vim_version": k["vim_version"], "unmatched_lines": 0, "truncated": k["truncated"], "entries_total": len(k["items"]),
            "entries": k["items"][-400:], "items_without_time": k["items_without_time"], "digest": digest(k)}


def run_viminfo(r, a: dict, ev: str, sha: str) -> None:
    at = lambda line: [EvidenceRef(ev, sha, f"line {line}")]                 # noqa: E731
    d = a["digest"]
    r.observation(f"viminfo (Vim {a['vim_version'] or 'version not recorded'}): {a['entries_total']} entr(y/ies) by kind {d['by_kind']}",
                  basis=[EvidenceRef(ev, sha)], data={"artifact": "viminfo", "by_kind": d["by_kind"], "vim_version": a["vim_version"]})
    for f in d["sensitive_files"]:
        when = f" (last recorded {f['last_time']})" if f["last_time"] else ""
        r.finding(f"Vim was used on {f['class'].replace('_', ' ')} file {f['path']}{when}", basis=at(f["first"]["line"]), severity=SEV[f["class"]], confidence=0.6,
                  detail="viminfo keeps marks and jumps for files the user opened in Vim. Editing account, SSH, startup, loader/PAM or log files by hand is "
                         "how attackers add access or hide activity; administrators edit the same files. Opening is recorded, not what was changed.",
                  data={"rule": "vim_sensitive_file", "path": f["path"], "class": f["class"], "entries": f["count"], "last_time": f["last_time"]})
    for i in d["shell_escapes"]:
        hi = [c for c in i["classes"] if c in HIGH]
        what = f" matching {', '.join(i['classes'])}" if i["classes"] else ""
        r.finding(f"Vim command-line history runs an external command{what}: {i['value']}", basis=at(i["line"]), severity="high" if hi else "medium",
                  confidence=0.65, detail="':!cmd', ':r !cmd', ':w !cmd', ':terminal' and script interfaces run programs from inside Vim, which also escapes "
                                          "restricted shells and sudo rules that allow only an editor. The command text is redacted; it was not run here.",
                  data={"rule": "vim_shell_escape", "command": i["value"], "classes": i["classes"], "ips": i["ips"], "time": i["time"]})
    for i in d["timeline"]:
        desc = f"vim {i['kind'].replace('_', ' ')}: {i['value'] or i['path']}"
        try:
            r.timeline_event("vim." + i["kind"], desc[:200], i["time"], ts_kind="iso", basis=at(i["line"]), source_field="viminfo |-line epoch",
                             data={"path": i["path"]})
        except (ValidationError, TimestampError):
            pass
    if a["items_without_time"]:
        r.warnings.append(f"{a['items_without_time']} entr(y/ies) have no time (written by Vim before 8.0, or without the |-line): they are not on the timeline")
    r.warnings.append("viminfo is rewritten when Vim exits, keeps a limited history, and can be disabled or deleted; register contents are deliberately "
                      "not reported because they can hold passwords or keys.")
