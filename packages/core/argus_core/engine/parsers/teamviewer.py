"""TeamViewer logs, read as data (nothing is contacted or resolved):

- ``Connections_incoming.txt``  tab-separated: partner TeamViewer ID, partner display name, start, end (``DD-MM-YYYY HH:MM:SS``), local
  account, connection type, connection GUID. Times are UTC (as plaso and DFIR practice read them).
- ``Connections.txt``  outgoing connections, space-padded columns: partner ID, start, end, local account, connection type, connection GUID.
- ``TeamViewer15_Logfile.log`` (and other ``TeamViewer<N>_Logfile.log``)  ``YYYY/MM/DD HH:MM:SS.mmm  pid  tid  flags  message`` with
  continuation lines; times are the machine's local clock, and each start block writes its UTC offset (``Start: ... (UTC-8:00)``).

From the application log only a few well-known messages are interpreted: incoming sessions, partner IDs, authentication results and
lock-outs, file transfers, and the TeamViewer endpoints connected to; everything else is counted."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional

MAX_LINES = 2_000_000
MAX_ENTRIES = 200_000
MAX_EVENTS = 20_000
MAX_FIELD = 1024
_DMY = r"\d{2}-\d{2}-\d{4} \d{2}:\d{2}:\d{2}"
_GUID = r"\{[0-9A-Fa-f-]{36}\}"
_IN = re.compile(rf"^(?P<id>\d{{1,12}})\t(?P<name>[^\t]{{0,256}})\t(?P<start>{_DMY})\t(?P<end>{_DMY})\t(?P<acct>[^\t]{{0,256}})\t(?P<type>[^\t]{{1,64}})\t(?P<guid>{_GUID})\t?\s*$")
_OUT = re.compile(rf"^(?P<id>\d{{1,12}})\s{{2,80}}(?P<start>{_DMY})\s{{2,80}}(?P<end>{_DMY})\s{{2,80}}(?P<acct>\S(?:[^\t]{{0,254}}?\S)?)\s{{2,80}}"
                  rf"(?P<type>\S{{1,64}})\s{{2,80}}(?P<guid>{_GUID})\s*$")
_APP = re.compile(r"^(?P<t>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{3})\s{1,12}(?P<pid>\d{1,10})\s{1,12}(?P<tid>\d{1,10})\s{1,6}(?P<flags>\S{1,8})\s{1,6}(?P<msg>.*)$")
_START = re.compile(r"^Start:\s{1,40}\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{3} \(UTC(?P<sign>[+-])(?P<h>\d{1,2}):(?P<m>\d{2})\)\s*$")
_IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
APP_PATTERNS = (
    ("auth_success", re.compile(r"authentication using (?P<method>[\w ]{1,60}?) was successful", re.I)),
    ("auth_failure", re.compile(r"authentication (?:using [\w ]{1,60} )?(?:failed|was not successful|denied)", re.I)),
    ("auth_attempt", re.compile(r"AuthenticationBlocker::Allocate: allocate ok for DyngateID (?P<aid>\d{1,12}), attempt number (?P<n>\d{1,5})", re.I)),
    ("lockout", re.compile(r"AuthenticationBlocker::(?:Block|Allocate: blocked)[^\n]{0,80}?(?:DyngateID (?P<bid>\d{1,12}))?", re.I)),
    ("incoming_session", re.compile(r"CreatePassiveSession\(\): incoming session via (?P<router>[\w.-]{1,255})|HandleSessionIncoming: Connection incoming, sessionID = (?P<sid>\d{1,15})", re.I)),
    ("partner", re.compile(r"client hello received from (?P<pid>\d{1,12})|participant (?P<pname>[^()\n]{1,128}) \(ID \[(?P<pid2>\d{1,12}),\d{1,15}\]\) was added with the role 6", re.I)),
    ("file_transfer", re.compile(r"\b(?:Write file|Send file|Download from|Upload to|FileTransfer[^\n]{0,40}?(?:file|path)[:=]?)\s+(?P<path>(?:[A-Za-z]:\\|\\\\|/)[^\n]{1,1024})", re.I)),
    ("endpoint", re.compile(rf"Connecting to endpoint (?P<ip>{_IPV4}):(?P<port>\d{{1,5}})", re.I)),
)


def _text(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def _lines(t: str) -> list:
    return t.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _dmy(s: str) -> Optional[str]:
    try:
        return datetime.strptime(s, "%d-%m-%Y %H:%M:%S").strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def which(head: bytes) -> Optional[str]:
    t = _text(head)[:16384]
    ls = [x for x in _lines(t)[:30] if x.strip()]
    if len(ls) > 1 and not t.endswith(("\n", "\r")) and not (_IN.match(ls[-1]) or _OUT.match(ls[-1])):
        ls = ls[:-1]
    if not ls:
        return None
    first = ls[:10]
    if all(_IN.match(x) for x in first):
        return "teamviewer_incoming"
    if all(_OUT.match(x) for x in first):
        return "teamviewer_outgoing"
    n = sum(1 for x in first if _APP.match(x))
    if n >= 2 and n * 2 >= len(first) and re.search(r"TeamViewer|Logger started|DyngateID|router\.teamviewer\.com|CParticipantManager", t):
        return "teamviewer_app"
    return None


def detect(head: bytes) -> bool:
    return which(head) is not None


def _cut(s: Optional[str]) -> Optional[str]:
    if s is None:
        return None
    s = s.strip()
    return s[:MAX_FIELD] if s else None


def _connections(lines: list, rx, kind: str) -> tuple:
    out, bad = [], 0
    for i, raw in enumerate(lines, 1):
        if not raw.strip():
            continue
        m = rx.match(raw.rstrip("\r\n"))
        if not m:
            bad += 1
            continue
        d = m.groupdict()
        out.append({"line": i, "direction": "incoming" if kind == "teamviewer_incoming" else "outgoing", "partner_id": d["id"],
                    "partner_name": _cut(d.get("name")), "start": _dmy(d["start"]), "end": _dmy(d["end"]), "local_account": _cut(d["acct"]),
                    "type": _cut(d["type"]), "guid": d["guid"]})
    return out, bad


def _fmt_off(o: timedelta) -> str:
    m = int(o.total_seconds() // 60)
    return f"UTC{'+' if m >= 0 else '-'}{abs(m) // 60:02d}:{abs(m) % 60:02d}"


def _app(lines: list) -> dict:
    entries, events, bad, offsets = 0, [], 0, set()
    cur_off: Optional[timedelta] = None
    pids, kinds = set(), {}
    for i, raw in enumerate(lines, 1):
        x = raw.rstrip("\r\n")
        if not x.strip():
            continue
        s = _START.match(x.strip())
        if s:
            cur_off = timedelta(hours=int(s["h"]), minutes=int(s["m"])) * (1 if s["sign"] == "+" else -1)
            offsets.add(cur_off)
            continue
        m = _APP.match(x)
        if not m:
            continue                                     # continuation lines of a multi-line message (start blocks, stack dumps)
        entries += 1
        if entries > MAX_ENTRIES:
            break
        pids.add(m["pid"])
        msg = m["msg"][:4096]
        for kind, rx in APP_PATTERNS:
            mm = rx.search(msg)
            if not mm or len(events) >= MAX_EVENTS:
                continue
            g = {k: v for k, v in mm.groupdict().items() if v}
            local = m["t"].replace("/", "-").replace(" ", "T")
            utc = None
            if cur_off is not None:
                try:
                    utc = (datetime.fromisoformat(local) - cur_off).replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
                except ValueError:
                    utc = None
            events.append({"line": i, "kind": kind, "local_time": local, "utc": utc, "pid": m["pid"],
                           "partner_id": g.get("pid") or g.get("pid2") or g.get("aid") or g.get("bid"), "partner_name": _cut(g.get("pname")),
                           "attempt": int(g["n"]) if g.get("n") else None, "method": _cut(g.get("method")), "router": _cut(g.get("router")),
                           "session_id": g.get("sid"), "path": _cut(g.get("path")), "ip": g.get("ip"), "port": int(g["port"]) if g.get("port") else None,
                           "message": _cut(msg)[:300] if _cut(msg) else None})
            kinds[kind] = kinds.get(kind, 0) + 1
            break
    return {"entries": min(entries, MAX_ENTRIES), "events": events, "event_counts": kinds, "utc_offsets": sorted(_fmt_off(o) for o in offsets),
            "processes": len(pids), "truncated": entries > MAX_ENTRIES}


def parse(data: bytes) -> dict:
    kind = which(data[:16384])
    if not kind:
        raise ValueError("not a TeamViewer log (Connections_incoming.txt, Connections.txt or TeamViewer<N>_Logfile.log)")
    lines = _lines(_text(data))
    truncated = len(lines) > MAX_LINES
    lines = lines[:MAX_LINES]
    if kind == "teamviewer_app":
        a = _app(lines)
        return {"format": "teamviewer", "kind": kind, "connections": [], "unmatched_lines": 0, "truncated": truncated or a["truncated"], "app": a}
    conns, bad = _connections(lines, _IN if kind == "teamviewer_incoming" else _OUT, kind)
    return {"format": "teamviewer", "kind": kind, "connections": conns, "unmatched_lines": bad, "truncated": truncated, "app": None}
