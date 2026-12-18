"""Google Drive desktop client log ("Backup and Sync" / Drive File Stream era sync_log.log, Windows and macOS), read as text:

  2018-01-24 18:26:27,759 -0800 INFO pid=2376 6404:Worker-2        drive_request.py:311 Drive request: InsertFile(parent_id='...', tags=Reason.CREATE_FILE(...), name=u'report.pdf', ...)

Each entry starts with a local time and its UTC offset, so times are real instants (converted to UTC here). Lines that do not start an entry belong to
the entry before them (request and response dumps) and are kept, bounded, with it. Drive requests the client logged are interpreted: InsertFile (a new
file uploaded), UpdateFile (a new revision uploaded), TrashItem / DeleteItem (removal), InsertUserFolder (a local folder added to the backup)."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

MAX_LINES = 1_000_000
MAX_ENTRY = 8192
_ENTRY = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(\d{3}) ([+-]\d{4}) ([A-Z]{3,8}) pid=(\d{1,10}) (\S{1,128})\s+(\S{1,128}\.pyo?:\d{1,6}|\S{1,128}) ?(.{0,65536})$")
_MARK = re.compile(rb"Backup and Sync|googledrivesync|Google Drive|drive_request\.pyo?|sync_client_thread\.pyo?|GSyncAppDelegate|snapshot\.db|googleapis\.com/drive")
_REQ = re.compile(r"Drive request: ([A-Za-z]{2,64})\((.{0,4096})")
_NAME = re.compile(r"\bname=u?(?:'((?:[^'\\]|\\.){0,1024})'|\"((?:[^\"\\]|\\.){0,1024})\")")
_REASON = re.compile(r"\btags=Reason\.([A-Z_]{2,64})")
_ACCOUNT = re.compile(r" - (?:Write|Read) request - ([^\s@]{1,128}@[^\s@]{1,255})\s*$|^Request \(([^\s@()]{1,128}@[^\s@()]{1,255})\):")


_ESC = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|U([0-9a-fA-F]{8})|(['\"\\]))")


def _unescape(s: str) -> str:
    """Names are logged as Python literals (u'\\u8c22.rtf'): decode the escapes, nothing else."""
    def one(m):
        h = m.group(1) or m.group(2) or m.group(3)
        if h:
            cp = int(h, 16)
            return chr(cp) if cp <= 0x10FFFF and not 0xD800 <= cp <= 0xDFFF else "\ufffd"
        return m.group(4)
    return _ESC.sub(one, s)


def _utc(ts: str, ms: str, off: str) -> Optional[str]:
    try:
        t = datetime.strptime(f"{ts}.{ms}000 {off}", "%Y-%m-%d %H:%M:%S.%f %z")
    except ValueError:
        return None
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(ms):03d}Z"


def detect(head: bytes) -> Optional[tuple]:
    if not head or b"\x00" in head[:512] or not head[:4].isdigit():
        return None
    ls = [x.rstrip("\r") for x in head.decode("utf-8", "replace").split("\n")[:12] if x.strip()]
    if len(head) >= 2048 and len(ls) > 1:
        ls = ls[:-1]
    good = sum(1 for x in ls if _ENTRY.match(x))
    if good >= 2 and _MARK.search(head):
        return ("gdrive_sync_log", "gdrive_sync_log_lines", "Google Drive desktop client log: 'YYYY-MM-DD hh:mm:ss,mmm +zzzz LEVEL pid=N thread source message' entries")
    return None


def parse(text: str) -> dict:
    entries, orphan = [], 0
    lines = text.split("\n")
    for n, raw in enumerate(lines[:MAX_LINES], 1):
        line = raw.rstrip("\r")
        m = _ENTRY.match(line)
        if not m:
            if entries and len(entries[-1]["message"]) < MAX_ENTRY:
                entries[-1]["message"] = (entries[-1]["message"] + "\n" + line)[:MAX_ENTRY]
                entries[-1]["continuation_lines"] += 1
            elif line.strip() and not entries:
                orphan += 1
            continue
        ts, ms, off, level, pid, thread, src, msg = m.groups()
        entries.append({"line": n, "time": _utc(ts, ms, off), "time_local": f"{ts}.{ms}", "utc_offset": off, "level": level, "pid": int(pid),
                        "thread": thread, "source": src, "message": msg[:MAX_ENTRY], "continuation_lines": 0})
    uploads, removals, folders, accounts = [], [], [], {}
    for e in entries:
        first = e["message"].split("\n", 1)[0]
        a = _ACCOUNT.search(first)
        if a:
            acc = (a.group(1) or a.group(2)).lower()
            accounts[acc] = accounts.get(acc, 0) + 1
        r = _REQ.search(first)
        if not r:
            continue
        op, args = r.group(1), r.group(2)
        nm = _NAME.search(args)
        name = (nm.group(1) if nm and nm.group(1) is not None else (nm.group(2) if nm else None))
        rs = _REASON.search(args)
        item = {"line": e["line"], "time": e["time"], "op": op, "name": _unescape(name)[:255] if name else None, "reason": rs.group(1) if rs else None}
        if op in ("InsertFile", "UpdateFile") and len(uploads) < 100_000:
            uploads.append(item)
        elif (op in ("TrashItem", "DeleteItem", "DeleteFile") or (rs and rs.group(1) == "DELETE_OBJECT")) and len(removals) < 100_000:
            removals.append(item)
        elif op == "InsertUserFolder" and len(folders) < 1000:
            folders.append(item)
    return {"format": "gdrive_sync", "entries": entries, "uploads": uploads, "removals": removals, "folders": folders,
            "accounts": dict(sorted(accounts.items(), key=lambda kv: -kv[1])[:20]), "orphan_lines": orphan, "truncated": len(lines) > MAX_LINES}
