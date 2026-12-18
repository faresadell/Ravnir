"""Bitbucket Server / Data Center audit log (atlassian-bitbucket-audit.log, the legacy pipe-separated audit file), read as text:

  63.246.22.199,172.16.1.187 | RepositoryCreatedEvent | jsmith | 1400681373433 | PROJECT/myproject | {"id":2,"name":"my-repo",...} | @8KJQAGx969x543x0 | tmpqqw
  <remote address(es)> | <event> | <user or -> | <epoch milliseconds, UTC> | <entity or -> | <details JSON or -> | <request id or -> | <session id or ->

The time is epoch milliseconds, a real UTC instant. Details are kept as text (bounded) and read as JSON only to pick out a few names."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Optional

MAX_LINES = 400_000
MAX_DETAILS = 4096
_LINE = re.compile(r"^([0-9A-Fa-f:.,\s\[\]-]{1,512}?) \| ([A-Za-z][\w.$]{1,128}) \| (\S{1,255}) \| (\d{10,14}) \| (\S{1,512}|-) \| (.{0,262144}?) \| (\S{1,128}) \| (\S{1,128})\s*$")


def _utc(ms: str) -> Optional[str]:
    try:
        t = datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None
    if not 2000 <= t.year <= 2100:
        return None
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def _ok(line: str):
    m = _LINE.match(line)
    if not m or not _utc(m.group(4)):
        return None
    return m


def detect(head: bytes) -> Optional[tuple]:
    if not head or b"\x00" in head[:512] or b" | " not in head[:600]:
        return None
    ls = [x.rstrip("\r") for x in head.decode("utf-8", "replace").split("\n")[:10] if x.strip()]
    if len(head) >= 2048 and len(ls) > 1:
        ls = ls[:-1]
    good = sum(1 for x in ls if _ok(x))
    if (good >= 2 and good >= (len(ls) * 3) // 4) or (good == 1 and len(ls) == 1):
        return ("bitbucket_audit_log", "bitbucket_audit_lines", "Bitbucket audit log: 'address | event | user | epoch ms | entity | details | request | session' lines")
    return None


def _none(v: str) -> Optional[str]:
    return None if v == "-" else v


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
        addrs, name, user, ms, entity, details, req, sess = m.groups()
        chain = [a.strip() for a in addrs.split(",") if a.strip()][:10]
        det = _none(details.strip())
        parsed = None
        if det and det.startswith("{") and len(det) <= 65536:
            try:
                parsed = json.loads(det)
            except ValueError:
                parsed = None
        events.append({"line": n, "time": _utc(ms), "addresses": chain, "client": chain[0] if chain else None, "event": name, "user": _none(user),
                       "entity": _none(entity), "details": det[:MAX_DETAILS] if det else None, "details_json": parsed if isinstance(parsed, dict) else None,
                       "request_id": _none(req), "session_id": _none(sess)})
    return {"format": "bitbucket_audit", "events": events, "unmatched_lines": unmatched, "truncated": len(lines) > MAX_LINES}
