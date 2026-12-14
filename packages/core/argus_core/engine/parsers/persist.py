"""Linux persistence text files: systemd unit files (.service/.timer, INI-style) and SSH authorized_keys. Read from text; nothing is run.

authorized_keys: each line is `[options] keytype base64 [comment]`. A line is accepted only if the base64 decodes to a blob whose
leading length-prefixed string equals the key type (a strong check). Key MATERIAL is never returned: only the type, RSA size, the
SHA256 fingerprint (as `ssh-keygen -lf` prints it), the options (command= values redacted) and a truncated comment.

systemd units: section headers and Key=Value lines; Exec* values are returned redacted, pattern classes are computed on the raw text.

What it shows: configuration a host WOULD apply if the file is in an active location; no times, no proof it was loaded or used."""
from __future__ import annotations

import base64
import hashlib
import re
import struct
from typing import Optional

from .linuxart import classify_cmd, ips_in, redact

MAX_LINES = 20000
KEYTYPES = ("ssh-rsa", "ssh-dss", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
            "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
_OPT = r"[A-Za-z0-9\-]+(?:=(?:\"(?:[^\"\\]|\\.)*\"|[^\s,\"]*))?"          # one option: name, or name=value / name="quoted value"
KEYLINE = re.compile(r"^(?P<opts>" + _OPT + r"(?:," + _OPT + r")*\s+)?(?P<type>" + "|".join(re.escape(k) for k in KEYTYPES)
                     + r")\s+(?P<b64>[A-Za-z0-9+/]+={0,2})(?:\s+(?P<comment>.*))?$")      # options are comma-separated: no ambiguity, no backtracking blow-up
MAX_LINE = 16384                                                                           # longer lines are not key lines (also a ReDoS bound)
SECTION = re.compile(r"^\[([A-Za-z][A-Za-z0-9\-]*)\]\s*$")
UNIT_SECTIONS = {"Unit", "Service", "Timer", "Install", "Socket", "Path", "Mount", "Automount", "Swap", "Slice", "Scope"}
EXEC_KEYS = ("ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecReload", "ExecCondition")


def _blob(b64: str, ktype: str) -> Optional[bytes]:
    try:
        b = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=True)
    except ValueError:
        return None
    if len(b) < 8:
        return None
    n = struct.unpack(">I", b[:4])[0]
    return b if n == len(ktype) and b[4:4 + n] == ktype.encode() else None


def _rsa_bits(b: bytes) -> Optional[int]:
    try:
        p = 4 + struct.unpack(">I", b[:4])[0]
        e = struct.unpack(">I", b[p:p + 4])[0]
        p += 4 + e
        n = struct.unpack(">I", b[p:p + 4])[0]
        mod = b[p + 4:p + 4 + n].lstrip(b"\x00")
        return len(mod) * 8 - (8 - mod[0].bit_length()) if mod else None
    except (struct.error, IndexError):
        return None


def detect_keys(head: bytes) -> bool:
    ls = [x.strip() for x in head.decode("utf-8", "replace").splitlines()[:40] if x.strip() and not x.lstrip().startswith("#")]
    ok = 0
    for ln in ls:
        m = KEYLINE.match(ln) if len(ln) <= MAX_LINE else None
        if m and _blob(m.group("b64"), m.group("type")):
            ok += 1
    return ok >= 1 and ok >= len(ls) - 1


def detect_unit(head: bytes) -> bool:
    ls = [x.strip() for x in head.decode("utf-8", "replace").splitlines()[:60] if x.strip() and not x.lstrip().startswith(("#", ";"))]
    secs = [m.group(1) for m in (SECTION.match(x) for x in ls) if m]
    return len(secs) >= 2 and all(s in UNIT_SECTIONS for s in secs) and ("Service" in secs or "Timer" in secs or "Socket" in secs or "Path" in secs) \
        and any("=" in x for x in ls)


def _opts(s: str) -> list:
    out, cur, q = [], "", False
    for ch in s.strip().rstrip():
        if ch == '"':
            q = not q
        if ch == "," and not q:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur:
        out.append(cur)
    return out


def parse_keys(text: str) -> dict:
    keys, bad = [], 0
    lines = text.splitlines()
    for n, raw in enumerate(lines[:MAX_LINES], 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        m = KEYLINE.match(ln) if len(ln) <= MAX_LINE else None
        blob = _blob(m.group("b64"), m.group("type")) if m else None
        if not m or blob is None:
            bad += 1
            continue
        opts = []
        forced = None
        for o in _opts(m.group("opts") or ""):
            name, _, val = o.partition("=")
            val = val.strip('"')
            if name.lower() == "command":
                forced = val
                opts.append({"name": "command", "value": redact(val, 300)})
            elif name.lower() == "environment":
                opts.append({"name": "environment", "value": val.split("=", 1)[0][:60]})        # the variable NAME only
            elif name.lower() in ("from", "principals", "permitopen", "permitlisten", "expiry-time"):
                opts.append({"name": name.lower(), "value": val[:200]})
            else:
                opts.append({"name": name.lower()})
        keys.append({"line": n, "type": m.group("type"), "bits": _rsa_bits(blob) if m.group("type") == "ssh-rsa" else None,
                     "fingerprint": "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="),
                     "comment": "".join(c if c.isprintable() else "?" for c in (m.group("comment") or ""))[:80] or None, "options": opts,
                     "forced_classes": classify_cmd(forced) if forced else [], "forced_ips": ips_in(forced) if forced else [], "forced_raw_writable": bool(
                         forced and re.search(r"(^|[\s;|&(])/(tmp|var/tmp|dev/shm|run/shm)/", forced))})
    if not keys:
        raise ValueError("no authorized_keys entries")
    return {"format": "authorized_keys", "entries": keys, "unmatched_lines": bad}


def parse_unit(text: str) -> dict:
    sec, secs, execs, kv = None, [], [], {}
    bad = 0
    pending = ""
    for n, raw in enumerate(text.splitlines()[:MAX_LINES], 1):
        ln = pending + raw.strip()
        pending = ""
        if ln.endswith("\\"):
            pending = ln[:-1].rstrip() + " "
            continue
        if not ln or ln.startswith(("#", ";")):
            continue
        m = SECTION.match(ln)
        if m:
            sec = m.group(1)
            secs.append(sec)
            continue
        k, eq, v = ln.partition("=")
        if not eq or sec is None:
            bad += 1
            continue
        k, v = k.strip(), v.strip()
        if k in EXEC_KEYS and sec == "Service":
            pre = v[:1] if v[:1] in "-@:+!" else ""
            cmd = v.lstrip("-@:+!")
            execs.append({"line": n, "key": k, "prefix": pre, "command": redact(cmd, 600), "classes": classify_cmd(cmd), "ips": ips_in(cmd),
                          "program": cmd.split()[0] if cmd.split() else None})
        elif k in ("User", "Group", "Restart", "Type", "WantedBy", "OnCalendar", "OnBootSec", "OnUnitActiveSec", "OnStartupSec", "Unit", "Description",
                   "WorkingDirectory", "ExecSearchPath", "RemainAfterExit", "ListenStream", "PathChanged", "PathExists", "Persistent"):
            kv.setdefault(f"{sec}.{k}", v[:200])
    if "Service" not in secs and "Timer" not in secs and "Socket" not in secs and "Path" not in secs:
        raise ValueError("not a systemd unit file")
    return {"format": "systemd_unit", "sections": secs[:20], "execs": execs[:60], "settings": kv, "unmatched_lines": bad,
            "kind": "service" if "Service" in secs else "timer" if "Timer" in secs else "socket" if "Socket" in secs else "path"}
