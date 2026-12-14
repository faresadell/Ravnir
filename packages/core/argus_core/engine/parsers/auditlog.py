"""Linux audit daemon log (/var/log/audit/audit.log, RAW or ENRICHED format): text lines
`[node=<host> ]type=<TYPE> msg=audit(<epoch>.<ms>:<serial>): key=value ...`. Records that share (epoch, serial) form one event.

Values the kernel or auditd hex-encodes (unquoted hex for EXECVE a0..aN, PROCTITLE proctitle, USER_CMD cmd, PATH name, and other
untrusted strings) are decoded; PROCTITLE NUL separators become spaces. User-space records (USER_LOGIN, USER_AUTH, USER_CMD, ADD_USER, ...)
carry their fields inside msg='...'; those are read too. The ENRICHED tail (after the 0x1D separator: names auditd resolved on the logging
host) is not used. Lines that do not match are counted, never interpreted.

What it shows: what the kernel audit rules and audit-aware programs recorded on that host (which depends entirely on the rules in force),
with the logging host's clock (epoch seconds, UTC)."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

MAX_LINES = 400_000
MAX_EVENTS = 200_000
LINE = re.compile(r"^(?:node=(\S+) )?type=([A-Z_0-9]+) msg=audit\((\d{9,11})\.(\d{3}):(\d+)\):\s?(.*)$")
KV = re.compile(r"""([A-Za-z_][A-Za-z0-9_\-]*)=("[^"]*"|'[^']*'|\S*)""")
HEX = re.compile(r"^(?:[0-9A-F]{2})+$")
ENCODED = re.compile(r"^(a\d+|proctitle|cmd|name|comm|exe|cwd|path|data|key|acct|hostname|terminal|ocomm|watch|dir|root_dir)$")


def detect(head: bytes) -> bool:
    try:
        lines = head.decode("utf-8", "replace").splitlines()
    except Exception:  # noqa: BLE001
        return False
    return sum(1 for ln in lines[:20] if LINE.match(ln)) >= 2


def _value(k: str, v: str, typ: str = "") -> str:
    if v.startswith(('"', "'")) and v.endswith(('"', "'")) and len(v) >= 2:
        return v[1:-1]
    if ENCODED.match(k) and HEX.match(v) and (typ == "EXECVE" or not (k[0] == "a" and k[1:].isdigit())):
        b = bytes.fromhex(v)
        if k == "proctitle":
            b = b.replace(b"\x00", b" ").rstrip()
        return b.decode("utf-8", "replace")
    return v


def fields(s: str, typ: str = "") -> dict:
    """key=value pairs; a quoted msg='...' (user-space record) is opened and its pairs merged (outer keys win on clash)."""
    out: dict = {}
    for k, v in KV.findall(s.split("\x1d", 1)[0]):
        if k == "msg" and v.startswith("'"):
            for k2, v2 in KV.findall(v[1:-1]):
                out.setdefault(k2, _value(k2, v2, typ))
            continue
        out.setdefault(k, _value(k, v, typ))
    return out


def _ts(epoch: int, ms: int) -> Optional[str]:
    if not 631152000 <= epoch <= 4102444800:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"


def _clean(s, n=400) -> str:
    s = "".join(c if c.isprintable() else "?" for c in str(s))
    return s[:n]


def parse(text: str) -> dict:
    lines = text.splitlines()
    truncated = len(lines) > MAX_LINES
    events: dict = {}
    unmatched = 0
    types: dict = {}
    for n, line in enumerate(lines[:MAX_LINES], 1):
        m = LINE.match(line)
        if not m:
            unmatched += bool(line.strip())
            continue
        node, typ, ep, ms, serial, rest = m.groups()
        types[typ] = types.get(typ, 0) + 1
        key = (int(ep), int(ms), int(serial), node or "")
        ev = events.get(key)
        if ev is None:
            if len(events) >= MAX_EVENTS:
                truncated = True
                continue
            ev = events[key] = {"serial": int(serial), "epoch": int(ep) + int(ms) / 1000, "time": _ts(int(ep), int(ms)), "node": node, "line": n,
                                "types": [], "records": {}}
        ev["types"].append(typ)
        f = fields(rest, typ)
        if typ in ev["records"]:                     # PATH and other repeated record types: keep the first two
            ev["records"].setdefault(typ + "#2", f)
        else:
            ev["records"][typ] = f
    out = []
    for ev in events.values():
        rec = ev["records"]
        sc = rec.get("SYSCALL", {})
        user = next((rec[t] for t in rec if t.startswith(("USER_", "ADD_", "DEL_", "CRED_", "LOGIN", "ANOM_", "GRP_", "ROLE_"))), {})
        argv = None
        if "EXECVE" in rec:
            ex = rec["EXECVE"]
            try:
                argc = int(ex.get("argc", "0"))
            except ValueError:
                argc = 0
            argv = " ".join(ex.get(f"a{i}", "") for i in range(min(argc, 64)))
        main = next((t for t in ev["types"] if t not in ("PROCTITLE", "PATH", "CWD", "EOE", "SOCKADDR", "BPRM_FCAPS")), ev["types"][0])
        out.append({"serial": ev["serial"], "time": ev["time"], "epoch": ev["epoch"], "node": ev["node"], "line": ev["line"], "type": main, "types": ev["types"][:12],
                    "syscall": sc.get("syscall"), "success": sc.get("success"), "exe": _clean(sc.get("exe") or user.get("exe") or "", 300) or None,
                    "comm": _clean(sc.get("comm") or "", 64) or None, "pid": sc.get("pid") or user.get("pid"), "ppid": sc.get("ppid"),
                    "uid": sc.get("uid") or user.get("uid"), "auid": sc.get("auid") or user.get("auid"), "key": _clean(sc.get("key") or "", 120) or None,
                    "argv": _clean(argv, 2000) if argv else None, "proctitle": _clean(rec.get("PROCTITLE", {}).get("proctitle", ""), 2000) or None,
                    "cmd": _clean(user.get("cmd", ""), 2000) or None, "op": _clean(user.get("op", ""), 80) or None,
                    "acct": _clean(user.get("acct") or user.get("id") or "", 64) or None, "addr": user.get("addr") if user.get("addr") not in (None, "?") else None,
                    "hostname": user.get("hostname") if user.get("hostname") not in (None, "?") else None,
                    "terminal": _clean(user.get("terminal", ""), 64) or None, "res": user.get("res") or user.get("result"),
                    "config": {k: rec["CONFIG_CHANGE"].get(k) for k in ("op", "audit_enabled", "old", "key", "list", "res") if k in rec["CONFIG_CHANGE"]}
                    if "CONFIG_CHANGE" in rec else None,
                    "path": _clean(rec.get("PATH", {}).get("name", ""), 300) or None})
    out.sort(key=lambda e: (e["epoch"], e["serial"]))
    return {"format": "auditd", "events": out, "lines": len(lines), "unmatched_lines": unmatched, "types": dict(sorted(types.items(), key=lambda kv: -kv[1])[:60]),
            "truncated": truncated}
