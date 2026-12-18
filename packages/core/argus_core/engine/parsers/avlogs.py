"""Antivirus product text logs, read as data (nothing in them is executed, resolved or looked up):

- Sophos Anti-Virus  ``sav.txt``                      UTF-16 lines ``YYYYMMDD HHMMSS message``                       local time
- Symantec Endpoint Protection  ``*.log`` (AV Man.)  comma-separated, first column 12 hex digits (years since 1970,  local time
                                                       month 0-based, day, hour, minute, second)
- McAfee VirusScan ``AccessProtectionLog.txt``       tab-separated: date, time AM/PM, status, user, process, target,   local time
                                                       rule, action (port-blocking lines carry 6 columns)
- Trend Micro OfficeScan ``pccnt35.log``             ``<;>``-separated scan results; a trailing POSIX time when present UTC (POSIX) or local
- Trend Micro OfficeScan ``OfcUrlf.log``             ``<;>``-separated web-reputation blocks                            UTC (POSIX) or local

Every event carries ``time`` and ``time_zone`` ("UTC" only for the POSIX field; "none" for the machine's local clock, which the log does not
record). Vendor action and category codes are kept as the raw numbers: their meaning differs between product versions and is not guessed.
URL query strings are removed before anything is returned."""
from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timezone
from typing import Optional

MAX_LINES = 1_000_000
MAX_EVENTS = 50_000
MAX_FIELD = 1024


def _text(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def _cut(s: Optional[str]) -> Optional[str]:
    if s is None:
        return None
    s = s.strip()
    return s[:MAX_FIELD] if s else None


def _url(u: Optional[str]) -> Optional[str]:
    u = _cut(u)
    if not u:
        return None
    return re.split(r"[?#]", u, maxsplit=1)[0]


def _local(y, mo, d, h, mi, s) -> Optional[str]:
    try:
        return datetime(y, mo, d, h, mi, s).strftime("%Y-%m-%dT%H:%M:%S")
    except (ValueError, OverflowError):
        return None


def _posix(v: str) -> Optional[str]:
    try:
        n = int(v, 10)
        if not 0 < n < 32503680000:
            return None
        return datetime.fromtimestamp(n, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):
        return None


def _ev(line, product, kind, time, tz, **kw) -> dict:
    e = {"line": line, "product": product, "kind": kind, "time": time, "time_zone": tz if time else None, "threat": None, "path": None, "action": None,
         "action_code": None, "user": None, "host": None, "process": None, "target": None, "rule": None, "url": None, "category": None, "text": None}
    e.update({k: _cut(v) if isinstance(v, str) else v for k, v in kw.items()})
    return e


# ---- detection -------------------------------------------------------------------------------------------------------------------------------
_SOPHOS_LINE = re.compile(r"^(\d{4})(\d{2})(\d{2}) (\d{2})(\d{2})(\d{2}) (\S.*)$")
_SOPHOS_WORDS = re.compile(r"virus/spyware|Sophos|detection engine|SAV error|Live Protection|on-access scan", re.I)
_SYM_LINE = re.compile(r"^[0-9A-Fa-f]{12},\d{1,5},\d{1,5},")
_MCAFEE_LINE = re.compile(r"^(\d{1,2})/(\d{1,2})/(\d{4})\t(\d{1,2}):(\d{2}):(\d{2}) ?([AP]M)\t", re.I)
_MCAFEE_WORDS = re.compile(r"blocked by (?:Access Protection|port blocking) rule|Access Protection", re.I)
_TREND_LINE = re.compile(r"^(\d{4})(\d{2})(\d{2})<;>(\d{1,2})(\d{2})<;>")


def _lines(t: str):
    return t.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _mostly(ls, rx, extra=lambda x: True) -> bool:
    """At least two of the first lines (or the only complete one) follow the layout, and at least 80 % of the first ten do."""
    first = ls[:10]
    n = sum(1 for x in first if rx.match(x) and extra(x))
    return (n >= 2 or n == len(first) == 1) and n * 5 >= len(first) * 4


def which(head: bytes) -> Optional[str]:
    t = _text(head)[:16384]
    ls = [x for x in _lines(t)[:40] if x.strip()]
    if len(ls) > 1 and not t.endswith(("\n", "\r")):
        ls = ls[:-1]                                    # the last line of a head sample may be cut short
    if not ls:
        return None
    if _mostly(ls, _TREND_LINE, lambda x: x.count("<;>") >= 8):
        f = next(x for x in ls if _TREND_LINE.match(x) and x.count("<;>") >= 8).split("<;>")
        if len(f) > 3 and re.match(r"^\d{1,3}$", f[2]) and re.match(r"^[a-z][a-z0-9+.-]{1,15}://", f[3], re.I):
            return "trendmicro_webrep"
        if len(f) > 4 and not re.match(r"^\d+$", f[2]) and re.match(r"^\d{1,4}$", f[3]):
            return "trendmicro_scan"
        return None
    if _mostly(ls, _MCAFEE_LINE) and _MCAFEE_WORDS.search(t):
        return "mcafee_access_protection"
    if _mostly(ls, _SYM_LINE, lambda x: x.count(",") >= 20):
        return "symantec_av"
    if _mostly(ls, _SOPHOS_LINE) and _SOPHOS_WORDS.search(t):
        return "sophos_av"
    return None


def detect(head: bytes) -> bool:
    return which(head) is not None


# ---- Sophos ----------------------------------------------------------------------------------------------------------------------------------
_S_BELONGS = re.compile(r"^File \"(?P<path>[^\"]{1,2048})\" belongs to virus/spyware '(?P<threat>[^']{1,256})'")
_S_DETECTED = re.compile(r"^Virus/spyware '(?P<threat>[^']{1,256})' (?:has been )?detected in (?:file )?['\"](?P<path>[^'\"]{1,2048})['\"]")
_S_CLEANED = re.compile(r"^The file \"(?P<path>[^\"]{1,2048})\" was (?P<act>cleaned|deleted|quarantined)")
_S_THREAT_ACT = re.compile(r"^The virus/spyware '(?P<threat>[^']{1,256})' was (?P<act>deleted|cleaned|quarantined)")
_S_MOVED = re.compile(r"^Infected file \"(?P<path>[^\"]{1,2048})\" moved (?:in|to) \"(?P<target>[^\"]{1,2048})\"")
_S_FAIL = re.compile(r"Cleaning impossible|could not be (?:cleaned|deleted|quarantined|moved)|failed to (?:clean|delete|quarantine)", re.I)
_S_ERROR = re.compile(r"returned a SAV error|^Error|could not (?:be )?(?:scan|open|access)", re.I)


def _sophos(lines) -> tuple:
    out, bad = [], 0
    for i, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s:
            continue
        m = _SOPHOS_LINE.match(s)
        if not m:
            bad += 1
            continue
        y, mo, d, h, mi, se = (int(m.group(k)) for k in range(1, 7))
        msg = m.group(7)[:8192]                        # longer messages are cut before the message patterns run
        t = _local(y, mo, d, h, mi, se)
        kw = {"text": msg[:500]}
        kind = "info"
        if mm := (_S_BELONGS.match(msg) or _S_DETECTED.match(msg)):
            kind, kw["threat"], kw["path"] = "detection", mm["threat"], mm["path"]
            if _S_FAIL.search(msg):
                kw["action"] = "remediation failed"
        elif mm := _S_CLEANED.match(msg):
            kind, kw["path"], kw["action"] = "remediation", mm["path"], mm["act"]
        elif mm := _S_THREAT_ACT.match(msg):
            kind, kw["threat"], kw["action"] = "remediation", mm["threat"], mm["act"]
        elif mm := _S_MOVED.match(msg):
            kind, kw["path"], kw["target"], kw["action"] = "remediation", mm["path"], mm["target"], "moved"
        elif _S_FAIL.search(msg):
            kind, kw["action"] = "remediation", "remediation failed"
        elif _S_ERROR.search(msg):
            kind = "error"
        out.append(_ev(i, "sophos_av", kind, t, "none", **kw))
    return out, bad


# ---- Symantec --------------------------------------------------------------------------------------------------------------------------------
def _sym_time(h: str) -> Optional[str]:
    if not re.match(r"^[0-9A-Fa-f]{12}$", h):
        return None
    y, mo, d, hh, mi, s = (int(h[k:k + 2], 16) for k in range(0, 12, 2))
    return _local(1970 + y, mo + 1, d, hh, mi, s)


def _symantec(lines) -> tuple:
    out, bad = [], 0
    for i, raw in enumerate(lines, 1):
        if not raw.strip():
            continue
        try:
            row = next(csv.reader(io.StringIO(raw)))
        except (csv.Error, StopIteration):
            bad += 1
            continue
        if len(row) < 14 or not _SYM_LINE.match(raw):
            bad += 1
            continue
        t = _sym_time(row[0])
        virus, path = _cut(row[6]), _cut(row[7])
        kind = "detection" if virus else "info"
        out.append(_ev(i, "symantec_av", kind, t, "none", threat=virus, path=path if virus else None, user=row[5], host=row[4],
                       action_code="/".join(x.strip() or "-" for x in (row[8], row[9], row[10])), category=f"event {row[1].strip()}, category {row[2].strip()}",
                       text=_cut(row[13])[:500] if _cut(row[13]) else None))
    return out, bad


# ---- McAfee ----------------------------------------------------------------------------------------------------------------------------------
def _mcafee(lines) -> tuple:
    out, bad = [], 0
    for i, raw in enumerate(lines, 1):
        s = raw.rstrip("\r\n")
        if not s.strip():
            continue
        m = _MCAFEE_LINE.match(s)
        f = s.split("\t")
        if not m or len(f) not in (6, 8):
            bad += 1
            continue
        mo, d, y, h, mi, se, ap = int(m[1]), int(m[2]), int(m[3]), int(m[4]), int(m[5]), int(m[6]), m[7].upper()
        if not 1 <= h <= 12:
            bad += 1
            continue
        h = (h % 12) + (12 if ap == "PM" else 0)
        t = _local(y, mo, d, h, mi, se)
        status = f[2].strip()
        enforced = not re.search(r"would be blocked|not enforced", status, re.I)
        if len(f) == 8:
            kw = {"user": f[3], "process": f[4], "target": f[5], "rule": f[6], "action": f[7]}
        else:                                           # port-blocking line: status, process, rule, remote address
            kw = {"process": f[3], "rule": f[4], "target": f[5]}
        out.append(_ev(i, "mcafee_access_protection", "blocked" if enforced else "would_block", t, "none", text=status, **kw))
    return out, bad


# ---- Trend Micro -----------------------------------------------------------------------------------------------------------------------------
def _trend_time(f) -> tuple:
    m = re.match(r"^(\d{4})(\d{2})(\d{2})$", f[0])
    tm = f[1].strip()
    t = None
    if m and re.match(r"^\d{3,4}$", tm):
        t = _local(int(m[1]), int(m[2]), int(m[3]), int(tm[:-2]), int(tm[-2:]), 0)
    return t


def _trend(lines, kind_of) -> tuple:
    out, bad = [], 0
    for i, raw in enumerate(lines, 1):
        s = raw.rstrip("\r\n")
        if not s.strip():
            continue
        f = s.split("<;>")
        if not _TREND_LINE.match(s) or len(f) < 8:
            bad += 1
            continue
        local = _trend_time(f)
        if kind_of == "trendmicro_scan":
            posix = _posix(f[9].strip()) if len(f) > 9 and f[9].strip() else None
            path = (f[6] or "") + (f[7] or "")
            out.append(_ev(i, kind_of, "detection", posix or local, "UTC" if posix else "none", threat=f[2], action_code=f[3].strip(),
                           category=f"scan type {f[4].strip()}", path=path or None))
        else:
            if len(f) < 12:
                bad += 1
                continue
            posix = _posix(f[12].strip()) if len(f) > 12 and f[12].strip() else None
            out.append(_ev(i, kind_of, "web_block", posix or local, "UTC" if posix else "none", url=_url(f[3]),
                           category=f"{f[4].strip()} {f[5].strip()}".strip(), process=f[8], action_code=f"block mode {f[2].strip()}",
                           text=f"credibility score {f[9].strip()}, rating {f[6].strip()}, threshold {f[11].strip()}"))
    return out, bad


def parse(data: bytes) -> dict:
    product = which(data[:16384])
    if not product:
        raise ValueError("not a supported antivirus log (Sophos sav.txt, Symantec AV log, McAfee AccessProtectionLog, Trend Micro pccnt35/OfcUrlf)")
    lines = _lines(_text(data))
    truncated = False
    if len(lines) > MAX_LINES:
        lines, truncated = lines[:MAX_LINES], True
    fn = {"sophos_av": _sophos, "symantec_av": _symantec, "mcafee_access_protection": _mcafee}.get(product)
    events, bad = fn(lines) if fn else _trend(lines, product)
    total = len(events)
    if total > MAX_EVENTS:
        events, truncated = events[:MAX_EVENTS], True
    return {"format": "av_log", "product": product, "events": events, "events_total": total, "unmatched_lines": bad, "truncated": truncated}
