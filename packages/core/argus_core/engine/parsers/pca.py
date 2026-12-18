"""Windows 11 Program Compatibility Assistant text logs (C:\\Windows\\appcompat\\pca), read as data:

- ``PcaAppLaunchDic.txt``  ``full path|YYYY-MM-DD HH:MM:SS.mmm``                                          one line per executable, its last launch
- ``PcaGeneralDb0.txt`` / ``PcaGeneralDb1.txt``  ``time|run status|path|description|vendor|version|program id|exit message``

Windows writes them as UTF-16LE (with or without a byte-order mark); copies converted to UTF-8 are read as well. Paths in the DB files use
environment variables (%programfiles%) and are lower-cased by Windows. Community research (not Microsoft documentation) reports the times as
UTC; the parser keeps them as written and says so."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

MAX_LINES = 500_000
MAX_FIELD = 1024
_TS = re.compile(r"^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?$")
_PATHISH = re.compile(r"^(?:[A-Za-z]:\\|\\\\|%[A-Za-z0-9_]{1,40}%\\|\\)")


def _text(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if len(data) >= 4 and data[1:2] == b"\x00" and data[3:4] == b"\x00" and data[0:1] != b"\x00":
        return data[: len(data) - (len(data) % 2)].decode("utf-16-le", "replace")
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def _ts(s: str) -> Optional[str]:
    m = _TS.match(s.strip())
    if not m:
        return None
    try:
        dt = datetime(*(int(m.group(k)) for k in range(1, 7)))
    except ValueError:
        return None
    ms = (m.group(7) or "0").ljust(3, "0")
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms}"


def _lines(t: str):
    return [x for x in t.replace("\r\n", "\n").replace("\r", "\n").split("\n")]


def _kind_of_line(x: str) -> Optional[str]:
    f = x.split("|")
    if len(f) == 2 and _PATHISH.match(f[0]) and _ts(f[1]):
        return "pca_launch_dic"
    if len(f) >= 8 and _ts(f[0]) and re.match(r"^\d{1,3}$", f[1].strip()) and _PATHISH.match(f[2]):
        return "pca_general_db"
    return None


def which(head: bytes) -> Optional[str]:
    t = _text(head)[:16384]
    ls = [x for x in _lines(t)[:20] if x.strip()]
    if len(ls) > 1 and not t.endswith(("\n", "\r")):
        ls = ls[:-1]
    if not ls:
        return None
    kinds = [_kind_of_line(x.strip()) for x in ls[:10]]
    k = kinds[0]
    if k and sum(1 for v in kinds if v == k) * 5 >= len(kinds) * 4:
        return k
    return None


def detect(head: bytes) -> bool:
    return which(head) is not None


def _cut(s: str) -> Optional[str]:
    s = s.strip()
    return s[:MAX_FIELD] if s else None


def parse(data: bytes) -> dict:
    kind = which(data[:16384])
    if not kind:
        raise ValueError("not a Program Compatibility Assistant log (PcaAppLaunchDic.txt or PcaGeneralDb0/1.txt)")
    lines = _lines(_text(data))
    truncated = len(lines) > MAX_LINES
    lines = lines[:MAX_LINES]
    entries, bad = [], 0
    for i, raw in enumerate(lines, 1):
        x = raw.strip()
        if not x:
            continue
        if _kind_of_line(x) != kind:
            bad += 1
            continue
        f = x.split("|")
        if kind == "pca_launch_dic":
            entries.append({"line": i, "time": _ts(f[1]), "path": _cut(f[0]), "run_status": None, "description": None, "vendor": None, "version": None,
                            "program_id": None, "exit_message": None})
        else:
            entries.append({"line": i, "time": _ts(f[0]), "run_status": f[1].strip(), "path": _cut(f[2]), "description": _cut(f[3]), "vendor": _cut(f[4]),
                            "version": _cut(f[5]), "program_id": _cut(f[6]), "exit_message": _cut("|".join(f[7:]))})
    return {"format": "pca", "kind": kind, "entries": entries, "unmatched_lines": bad, "truncated": truncated}
