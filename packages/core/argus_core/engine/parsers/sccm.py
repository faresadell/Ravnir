"""Microsoft Configuration Manager (SCCM / MECM) client logs in the CMTrace layout (AppEnforce.log, execmgr.log, CcmExec.log, SCClient_*.log, ...).

  <![LOG[message, possibly over several lines]LOG]!><time="HH:MM:SS.fff+bias" date="M-D-YYYY" component="X" context="" type="1" thread="8744" file="x.cpp:12">

Records are found with plain string searches (linear) and the attribute tail with one bounded regex. Times are the client's local time; the number after
the time is a time-zone bias in minutes, kept exactly as written (its sign convention is not settled between tools, so no UTC time is derived and
nothing goes on the UTC timeline). Message text is kept bounded; command lines are redacted before they can reach a finding."""
from __future__ import annotations

import re
from typing import Optional

MAX_RECORDS = 200_000
MAX_MSG = 8192
OPEN, CLOSE = "<![LOG[", "]LOG]!>"
_ATTR = re.compile(r'<time="(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d{1,7}))?([+-]\d{1,4})?" date="(\d{1,2})-(\d{1,2})-(\d{4})" component="([^"]{0,128})" '
                   r'context="([^"]{0,256})" type="(\d{0,2})" thread="(\d{0,10})" file="([^"]{0,256})">')
TYPES = {"0": "none", "1": "info", "2": "warning", "3": "error"}


def detect(head: bytes) -> Optional[tuple]:
    if not head or (head[:2] not in (b"\xff\xfe", b"\xfe\xff") and b"\x00" in head[:512]):
        return None
    t = text_of(head)
    i = t.find(OPEN)
    if i < 0 or t[:i].strip("\ufeff \r\n\t"):
        return None
    j = t.find(CLOSE, i)
    if j < 0 or not _ATTR.match(t, j + len(CLOSE)):
        return None
    return ("windows_sccm_log", "cmtrace_log_record", "Configuration Manager (CMTrace) log: '<![LOG[...]LOG]!><time=\"...\" date=\"...\" component=\"...\"' records")


def parse(text: str) -> dict:
    recs, bad = [], 0
    pos, n = 0, len(text)
    truncated = False
    line_no, last = 1, 0
    while True:
        i = text.find(OPEN, pos)
        if i < 0:
            break
        if len(recs) >= MAX_RECORDS:
            truncated = True
            break
        j = text.find(CLOSE, i + len(OPEN))
        if j < 0:
            bad += 1
            break
        m = _ATTR.match(text, j + len(CLOSE))
        if not m:
            bad += 1
            pos = j + len(CLOSE)
            continue
        hh, mi, ss, frac, bias, mo, dd, yy, comp, ctx, typ, thr, src = m.groups()
        msg = text[i + len(OPEN):j]
        line_no += text.count("\n", last, i)
        last = i
        local = None
        if 1 <= int(mo) <= 12 and 1 <= int(dd) <= 31 and int(hh) < 24 and int(mi) < 60 and int(ss) < 61:
            local = f"{yy}-{int(mo):02d}-{int(dd):02d}T{int(hh):02d}:{mi}:{ss}" + (f".{frac}" if frac else "")
        recs.append({"line": line_no, "time_local": local, "bias_minutes": int(bias) if bias else None,
                     "component": comp or None, "context": ctx or None, "type": TYPES.get(typ, typ or None), "thread": int(thr) if thr else None,
                     "source_file": src or None, "message": msg[:MAX_MSG], "message_truncated": len(msg) > MAX_MSG})
        pos = m.end()
    return {"records": recs, "unmatched_records": bad, "truncated": truncated, "chars": n}


def text_of(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")
