"""Kubernetes container logs in the CRI format (the kubelet's /var/log/pods/<ns>_<pod>_<uid>/<container>/<n>.log, /var/log/containers/*.log),
read as text:

  2024-04-16T06:21:39.0Z stdout F 10.0.2.1:59838 - - [Tue, 16 Apr 2024 06:21:39 UTC] "GET /readiness HTTP/1.1" kube-probe/1.27
  <RFC 3339 time, UTC or with an offset> <stdout|stderr> <P (partial) | F (full)> <message>

The runtime writes the time, so it is a real UTC instant. A long message is split into P records ended by an F record; records are kept one per line
(as plaso does) and the joined message is kept for matching."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

MAX_LINES = 400_000
MAX_MSG = 16384
_LINE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2}) (stdout|stderr) ([PF])(?:\:[\w:]{0,32})? ?(.{0,65536})$")


def _utc(base: str, frac: Optional[str], zone: str) -> Optional[str]:
    try:
        t = datetime.fromisoformat(base + ("+00:00" if zone == "Z" else zone))
    except ValueError:
        return None
    us = (frac or "").ljust(6, "0")[:6]
    t = t.replace(microsecond=int(us)).astimezone(timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _ok(line: str):
    m = _LINE.match(line)
    if not m or not _utc(m.group(1), m.group(2), m.group(3)):
        return None
    return m


def detect(head: bytes) -> Optional[tuple]:
    if not head or b"\x00" in head[:512] or not head[:4].isdigit():
        return None
    ls = [x.rstrip("\r") for x in head.decode("utf-8", "replace").split("\n")[:12] if x.strip()]
    if len(head) >= 2048 and len(ls) > 1:
        ls = ls[:-1]
    good = sum(1 for x in ls if _ok(x))
    if good >= 2 and good >= (len(ls) * 3) // 4 or (good == 1 and len(ls) == 1):
        return ("container_cri_log", "cri_log_lines", "Kubernetes container log (CRI format): '<RFC 3339 time> <stdout|stderr> <P|F> message' lines")
    return None


def parse(text: str) -> dict:
    records, messages, unmatched = [], [], 0
    lines = text.split("\n")
    pending: dict = {}                                   # stream -> (first line, time, parts)
    for n, raw in enumerate(lines[:MAX_LINES], 1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        m = _ok(line)
        if not m:
            unmatched += 1
            continue
        base, frac, zone, stream, flag, msg = m.groups()
        t = _utc(base, frac, zone)
        msg = msg[:MAX_MSG]
        records.append({"line": n, "time": t, "stream": stream, "flag": flag, "message": msg})
        first, t0, parts = pending.get(stream, (n, t, []))
        parts.append(msg)
        if flag == "F":
            messages.append({"line": first, "time": t0, "stream": stream, "message": "".join(parts)[:MAX_MSG]})
            pending.pop(stream, None)
        else:
            pending[stream] = (first, t0, parts if sum(len(p) for p in parts) < MAX_MSG else parts[:1])
    for stream, (first, t0, parts) in pending.items():                     # an unfinished partial message at the end of the file
        messages.append({"line": first, "time": t0, "stream": stream, "message": "".join(parts)[:MAX_MSG], "unfinished": True})
    messages.sort(key=lambda x: x["line"])
    return {"format": "cri", "records": records, "messages": messages, "unmatched_lines": unmatched, "truncated": len(lines) > MAX_LINES}
