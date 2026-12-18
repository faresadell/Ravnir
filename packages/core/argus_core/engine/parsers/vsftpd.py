"""vsftpd's own log (/var/log/vsftpd.log, dual_log_enable / log_ftp_protocol off), read as text.

  Mon Jun  6 18:43:32 2016 [pid 1] [jean] OK LOGIN: Client "192.168.1.9"
  Mon Jun  6 18:43:59 2016 [pid 3] [jean] OK UPLOAD: Client "192.168.1.9", "/home/jean/x.png", 1884648 bytes, 41264.44Kbyte/sec
Times are host local time with no zone. Anonymous-login passwords (an e-mail address by convention) are never returned."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

MAX_LINES = 400_000
_LINE = re.compile(r"^(\w{3} \w{3} [ \d]\d \d\d:\d\d:\d\d \d{4}) \[pid (\d{1,10})\] (?:\[([^\]]{0,64})\] )?(?:(OK|FAIL) )?([A-Z][A-Z ]{1,20}): "
                   r"Client \"([^\"]{1,128})\"(.{0,4096})$")
_PATH = re.compile(r'^, "((?:[^"\\]|\\.){0,2048})"(?:, "((?:[^"\\]|\\.){0,2048})")?(?:, (\d{1,20}) bytes)?(?:, ([\d.]{1,20})Kbyte/sec)?')
ANON = ("ftp", "anonymous")


def _ip(c: str) -> str:
    return c[7:] if c.startswith("::ffff:") else c


def detect(head: bytes) -> Optional[tuple]:
    if not head or b"\x00" in head[:512] or b'Client "' not in head:
        return None
    ls = [x.rstrip("\r") for x in head.decode("utf-8", "replace").split("\n")[:10] if x.strip()]
    if len(head) >= 2048 and len(ls) > 1:
        ls = ls[:-1]
    good = sum(1 for x in ls if _LINE.match(x))
    if good >= 2 or (good == 1 and len(ls) == 1):
        return ("ftp_server_log", "vsftpd_log_lines", "vsftpd log: 'Www Mmm dd hh:mm:ss yyyy [pid N] [user] OK|FAIL COMMAND: Client \"addr\"' lines")
    return None


def parse(text: str) -> dict:
    events, unmatched = [], 0
    lines = text.split("\n")
    for n, raw in enumerate(lines[:MAX_LINES], 1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        m = _LINE.match(line)
        if not m:
            unmatched += 1
            continue
        ts, pid, user, status, cmd, client, rest = m.groups()
        try:
            t = datetime.strptime(" ".join(ts.split()), "%a %b %d %H:%M:%S %Y").strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            t = None
        p = _PATH.match(rest or "")
        e = {"line": n, "time": t, "time_zone": "none", "pid": int(pid), "user": user, "status": status, "command": cmd.strip(), "client": _ip(client),
             "path": None, "new_path": None, "bytes": None, "anonymous": bool(user and user.lower() in ANON)}
        if p:
            e["path"] = (p.group(1) or None) and p.group(1)[:1024]
            e["new_path"] = (p.group(2) or None) and p.group(2)[:1024]
            e["bytes"] = int(p.group(3)) if p.group(3) else None
        events.append(e)
    return {"events": events, "unmatched_lines": unmatched, "truncated": len(lines) > MAX_LINES}
