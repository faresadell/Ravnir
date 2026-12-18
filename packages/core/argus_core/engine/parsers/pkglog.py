"""Debian/Ubuntu package-manager logs, read as text and never executed: /var/log/dpkg.log and /var/log/apt/history.log.

dpkg.log: one line per dpkg action, "YYYY-MM-DD HH:MM:SS <action> <fields...>".
history.log: one block per apt transaction (Start-Date, Commandline, Requested-By, Install/Upgrade/Remove/Purge/..., Error, End-Date).
Both record host local time with no zone, so times are kept as written ("time_zone": "none") and never treated as UTC."""
from __future__ import annotations

import re
from typing import Optional

from .linuxart import redact

MAX_LINES = 400_000
MAX_CHANGES = 200_000

DPKG_ACTIONS = ("install", "upgrade", "remove", "purge", "configure", "trigproc", "status", "startup", "conffile")
_DPKG = re.compile(r"^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) (install|upgrade|remove|purge|configure|trigproc|status|startup|conffile) (\S.{0,4000})$")
_APT_DATE = re.compile(r"^(Start|End)-Date: (\d{4}-\d\d-\d\d)\s+(\d\d:\d\d:\d\d)\s*$")
_APT_KEY = re.compile(r"^(Commandline|Requested-By|Install|Upgrade|Downgrade|Reinstall|Remove|Purge|Error): ?(.*)$")
_APT_PKG = re.compile(r"([^\s,()]+) \(([^()]*)\)")
_REQ = re.compile(r"^(.{0,64}?) \((\d{1,10})\)$")
APT_ACTIONS = {"Install": "install", "Upgrade": "upgrade", "Downgrade": "downgrade", "Reinstall": "reinstall", "Remove": "remove", "Purge": "purge"}


def _lines(head: bytes) -> list:
    text = head.decode("utf-8", "replace")
    ls = text.split("\n")
    if len(head) >= 2048 and len(ls) > 1:                 # the last line of a cut head may be partial
        ls = ls[:-1]
    return [x.rstrip("\r") for x in ls if x.strip()]


def detect(head: bytes) -> Optional[tuple]:
    if not head or b"\x00" in head[:512]:
        return None
    ls = _lines(head)[:10]
    if not ls:
        return None
    if _APT_DATE.match(ls[0]) and ls[0].startswith("Start") and len(ls) >= 2 and _APT_KEY.match(ls[1]):
        return ("linux_package_log", "apt_history_block",
                "apt history.log: a 'Start-Date: YYYY-MM-DD  HH:MM:SS' line followed by a Commandline/Requested-By/action line")
    good = sum(1 for x in ls if _DPKG.match(x))
    if (good >= 2 or (good == 1 and len(ls) == 1 and head.endswith(b"\n"))) and good * 5 >= len(ls) * 4:
        return ("linux_package_log", "dpkg_log_lines", "dpkg.log: 'YYYY-MM-DD HH:MM:SS <install|upgrade|remove|purge|configure|status|...>' lines")
    return None


def _pkg(spec: str) -> tuple:
    name, _, arch = spec.partition(":")
    return name[:200], arch[:32]


def _ver(v: str) -> str:
    return "" if v == "<none>" else v[:200]


def parse_dpkg(text: str) -> dict:
    events, changes, unmatched = [], [], 0
    lines = text.split("\n")
    for n, raw in enumerate(lines[:MAX_LINES], 1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        m = _DPKG.match(line)
        if not m:
            unmatched += 1
            continue
        date, tm, action, rest = m.groups()
        f = rest.split()
        e = {"line": n, "time": f"{date}T{tm}", "time_zone": "none", "action": action, "package": "", "arch": "", "old_version": "",
             "version": "", "state": "", "path": "", "text": redact(rest, 300)}
        if action in ("install", "upgrade", "remove", "purge", "configure", "trigproc") and len(f) >= 2:
            e["package"], e["arch"] = _pkg(f[0])
            if action == "trigproc":
                e["version"] = _ver(f[1])
            elif len(f) >= 3:
                e["old_version"], e["version"] = _ver(f[1]), _ver(f[2])
        elif action == "status" and len(f) >= 3:
            e["state"] = f[0][:40]
            e["package"], e["arch"] = _pkg(f[1])
            e["version"] = _ver(f[2])
        elif action == "conffile" and f:
            e["path"] = f[0][:500]
            e["state"] = (f[1] if len(f) > 1 else "")[:20]
        elif action == "startup":
            e["state"] = " ".join(f)[:60]
        events.append(e)
        if action in ("install", "upgrade", "remove", "purge") and e["package"] and len(changes) < MAX_CHANGES:
            ch = "upgrade" if action == "install" and e["old_version"] else action
            changes.append({"line": n, "time": e["time"], "action": ch, "package": e["package"], "arch": e["arch"], "version": e["version"] or e["old_version"],
                            "old_version": e["old_version"], "automatic": None, "user": "", "uid": None, "commandline": ""})
    return {"flavor": "dpkg", "entries": events, "changes": changes, "transactions": [], "unmatched_lines": unmatched,
            "truncated": len(lines) > MAX_LINES}


def parse_apt(text: str) -> dict:
    tx, changes, unmatched, cur = [], [], 0, None
    lines = text.split("\n")

    def close(t):
        if t is not None:
            tx.append(t)

    for n, raw in enumerate(lines[:MAX_LINES], 1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        d = _APT_DATE.match(line)
        if d:
            if d.group(1) == "Start":
                close(cur)
                cur = {"line": n, "start": f"{d.group(2)}T{d.group(3)}", "end": "", "time_zone": "none", "commandline": "", "user": "", "uid": None,
                       "actions": {}, "error": ""}
            elif cur is not None:
                cur["end"] = f"{d.group(2)}T{d.group(3)}"
                close(cur)
                cur = None                            # lines after End-Date belong to no transaction
            else:
                unmatched += 1
            continue
        k = _APT_KEY.match(line)
        if not k or cur is None:
            unmatched += 1
            continue
        key, val = k.groups()
        if key == "Commandline":
            cur["commandline"] = redact(val, 300)
        elif key == "Requested-By":
            r = _REQ.match(val.strip())
            cur["user"], cur["uid"] = (r.group(1)[:64], int(r.group(2))) if r else (val.strip()[:64], None)
        elif key == "Error":
            cur["error"] = redact(val, 300)
        else:
            act = APT_ACTIONS[key]
            pk = cur["actions"].setdefault(act, [])
            for spec, inner in _APT_PKG.findall(val):
                name, arch = _pkg(spec)
                parts = [p.strip() for p in inner.split(",")]
                auto = "automatic" in parts
                vers = [p for p in parts if p != "automatic"]
                old, new = (vers[0], vers[1]) if act in ("upgrade", "downgrade") and len(vers) >= 2 else ("", vers[0] if vers else "")
                pk.append({"package": name, "arch": arch, "version": new[:200], "old_version": old[:200], "automatic": auto})
                if len(changes) < MAX_CHANGES:
                    changes.append({"line": n, "time": cur["start"], "action": act, "package": name, "arch": arch, "version": new[:200], "old_version": old[:200],
                                    "automatic": auto, "user": cur["user"], "uid": cur["uid"], "commandline": cur["commandline"]})
    close(cur)
    for t in tx:
        t["counts"] = {a: len(v) for a, v in t["actions"].items()}
    return {"flavor": "apt_history", "entries": [], "changes": changes, "transactions": tx, "unmatched_lines": unmatched, "truncated": len(lines) > MAX_LINES}


def parse(text: str) -> dict:
    head = text[:2048].encode("utf-8", "replace")
    det = detect(head)
    if det is None:
        raise ValueError("not a dpkg.log or apt history.log")
    return parse_apt(text) if det[1] == "apt_history_block" else parse_dpkg(text)
