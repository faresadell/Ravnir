"""Google/North Pole Santa (macOS binary authorization) text logs, /var/db/santa/santa.log, read as text and never executed.

Lines: "[YYYY-MM-DDTHH:MM:SS.mmmZ] I santad: action=EXEC|decision=ALLOW|reason=CERT|sha256=...|path=...|args=...". Santa writes UTC.
Other lines (newsyslog turnover, "*** LOG MESSAGE QUOTA EXCEEDED ***") are counted as not interpreted. Arguments are redacted like shell history."""
from __future__ import annotations

import re
from typing import Optional

from .linuxart import classify_cmd, ips_in, redact

MAX_LINES = 400_000
MAX_FIELD = 1024
ACTIONS = ("EXEC", "EXIT", "WRITE", "RENAME", "LINK", "DELETE", "DISKAPPEAR", "DISKDISAPPEAR", "FORK", "ALLOWLIST", "BUNDLE")
_LINE = re.compile(r"^\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z)\] [A-Z] santad: action=([A-Z]{2,20})(.{0,65536})$")
_SPLIT = re.compile(r"\|(?=[a-z_0-9]{1,24}=)")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_URL = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]{0,15}://[^/?#\s]{1,255})([^?#\s]{0,400})")


def _url(v):
    """Scheme, host and path only: query strings and fragments can carry tokens."""
    m = _URL.match(v or "")
    return (m.group(1) + m.group(2)) if m else None


def _head_lines(head: bytes) -> list:
    ls = head.decode("utf-8", "replace").split("\n")
    if len(head) >= 2048 and len(ls) > 1:
        ls = ls[:-1]
    return [x.rstrip("\r") for x in ls if x.strip()]


def detect(head: bytes) -> Optional[tuple]:
    if not head or b"\x00" in head[:512] or b"santad: action=" not in head:
        return None
    ls = _head_lines(head)[:10]
    good = sum(1 for x in ls if _LINE.match(x))
    if good >= 2 or (good == 1 and len(ls) <= 2):
        return ("macos_santa_log", "santa_log_lines", "Santa log: '[ISO-8601 UTC] I santad: action=...|key=value|...' lines")
    return None


def _fields(rest: str) -> dict:
    out = {}
    for part in _SPLIT.split(rest.lstrip("|")):
        k, sep, v = part.partition("=")
        if sep and k not in out:
            out[k] = v
    return out


def _int(v):
    return int(v) if v is not None and v.isdigit() and len(v) <= 10 else None


def _s(v, n=MAX_FIELD):
    return None if v in (None, "", "(null)") else v[:n]


def parse(text: str) -> dict:
    events, unmatched, by = [], 0, {}
    lines = text.split("\n")
    for n, raw in enumerate(lines[:MAX_LINES], 1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        m = _LINE.match(line)
        if not m:
            unmatched += 1
            continue
        ts, action, rest = m.groups()
        f = _fields(rest)
        by[action] = by.get(action, 0) + 1
        sha = f.get("sha256", "")
        e = {"line": n, "time": ts, "action": action, "decision": _s(f.get("decision"), 20), "reason": _s(f.get("reason"), 40),
             "explain": _s(f.get("explain"), 200), "sha256": sha if _HEX64.match(sha) else None,
             "cert_sha256": f.get("cert_sha256") if _HEX64.match(f.get("cert_sha256", "")) else None, "cert_cn": _s(f.get("cert_cn"), 200),
             "pid": _int(f.get("pid")), "ppid": _int(f.get("ppid")), "uid": _int(f.get("uid")), "user": _s(f.get("user"), 64), "gid": _int(f.get("gid")),
             "group": _s(f.get("group"), 64), "mode": _s(f.get("mode"), 4), "path": _s(f.get("path")), "new_path": _s(f.get("newpath")),
             "args": redact(f["args"], 300) if f.get("args") else None, "classes": classify_cmd(f["args"][:8192]) if f.get("args") else [],
             "ips": ips_in(f["args"][:8192]) if f.get("args") else [], "process": _s(f.get("process"), 200), "process_path": _s(f.get("processpath")),
             "quarantine_url": _url(f.get("quarantine_url")), "mount": _s(f.get("mount")), "volume": _s(f.get("volume"), 200),
             "bsd_name": _s(f.get("bsdname"), 40), "fs": _s(f.get("fs"), 40), "model": _s(f.get("model"), 200), "serial": _s(f.get("serial"), 100),
             "bus": _s(f.get("bus"), 60), "dmg_path": _s(f.get("dmgpath")), "appearance": _s(f.get("appearance"), 40)}
        events.append(e)
    return {"events": events, "by_action": by, "unmatched_lines": unmatched, "truncated": len(lines) > MAX_LINES}
