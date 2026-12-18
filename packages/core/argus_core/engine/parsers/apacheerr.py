"""Apache HTTP Server 2.4 error log (error.log, default ErrorLogFormat), read as text.

  [Mon Oct 06 09:17:44.551208 2025] [core:error] [pid 1188:tid 1204] [client 192.0.2.17:50432] AH00126: Invalid URI in request ...
  [Mon Oct 06 09:20:31.774900 2025] [:error] [pid 1190] [client 203.0.113.80:44310] PHP Warning:  ...
Times are host local time with no zone. Apache 2.2 lines (no module, no pid, no sub-seconds) and custom ErrorLogFormat layouts are not read."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

MAX_LINES = 400_000
LEVELS = ("emerg", "alert", "crit", "error", "warn", "notice", "info", "debug") + tuple(f"trace{i}" for i in range(1, 9))
_LINE = re.compile(r"^\[(\w{3} \w{3} \d\d \d\d:\d\d:\d\d\.\d{6} \d{4})\] \[(\w{0,64}):(\w{1,8})\] \[pid (\d{1,10})(?::tid (\d{1,20}))?\]"
                   r"(?: \[client (\[[0-9A-Fa-f:.]{2,64}\](?::\d{1,5})?|[^\]\s]{1,128})\])? ?(.{0,16384})$")
_AH = re.compile(r"^(AH\d{5}): ")
_REF = re.compile(r", referer: (\S{0,2048})$")


def _client(c: Optional[str]) -> tuple:
    if not c:
        return None, None
    m = re.match(r"^\[?([0-9A-Fa-f:.]{2,64}?)\]?:(\d{1,5})$", c)
    ip, port = (m.group(1), int(m.group(2))) if m else (c, None)
    return (ip[7:] if ip.startswith("::ffff:") else ip), port


def _time(ts: str) -> Optional[str]:
    try:
        return datetime.strptime(ts, "%a %b %d %H:%M:%S.%f %Y").strftime("%Y-%m-%dT%H:%M:%S.%f")
    except ValueError:
        return None


def _ok(line: str):
    m = _LINE.match(line)
    if not m or m.group(3) not in LEVELS or not _time(m.group(1)):
        return None
    return m


def detect(head: bytes) -> Optional[tuple]:
    if not head or b"\x00" in head[:512] or not head.startswith(b"[") or b"] [pid " not in head:
        return None
    ls = [x.rstrip("\r") for x in head.decode("utf-8", "replace").split("\n")[:10] if x.strip()]
    if len(head) >= 2048 and len(ls) > 1:
        ls = ls[:-1]
    good = sum(1 for x in ls if _ok(x))
    if good >= 2 or (good == 1 and len(ls) == 1):
        return ("apache_error_log", "apache_error_log_lines", "Apache 2.4 error log: '[Www Mmm dd hh:mm:ss.uuuuuu yyyy] [module:level] [pid N:tid M] [client addr]' lines")
    return None


def parse(text: str) -> dict:
    events, unmatched = [], 0
    lines = text.split("\n")
    for n, raw in enumerate(lines[:MAX_LINES], 1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        m = _ok(line)
        if not m:
            unmatched += 1
            continue
        ts, module, level, pid, tid, client, msg = m.groups()
        ip, port = _client(client)
        msg = msg or ""
        ref = _REF.search(msg)
        if ref:
            msg = msg[:ref.start()]
        code = _AH.match(msg)
        events.append({"line": n, "time": _time(ts), "time_zone": "none", "module": module or None, "level": level, "pid": int(pid),
                       "tid": int(tid) if tid else None, "client": ip, "client_port": port, "code": code.group(1) if code else None,
                       "message": msg[:4096], "referer": ref.group(1)[:1024] if ref else None})
    return {"events": events, "unmatched_lines": unmatched, "truncated": len(lines) > MAX_LINES}
