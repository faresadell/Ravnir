"""macOS launchd job definitions (LaunchAgents / LaunchDaemons property lists, XML or binary "bplist00"), read with the stdlib plistlib
from BYTES: nothing is loaded, executed or resolved. plistlib refuses XML entity declarations (no entity expansion).

Read: Label, Program, ProgramArguments, RunAtLoad, KeepAlive, StartInterval, StartCalendarInterval, WatchPaths, QueueDirectories,
UserName, Disabled, the NAMES of EnvironmentVariables (values are not returned), and whether Sockets or MachServices are declared.
Arguments are returned redacted (URL query strings, passwords, tokens); pattern classes are computed on the raw text inside the parser.

What it shows: what launchd would start, and when, IF this file is installed in a launchd search path and loaded. The file says nothing
about whether it was loaded, when it was installed or who wrote it (file-system times are outside the file)."""
from __future__ import annotations

import plistlib
from typing import Optional

from .linuxart import classify_cmd, ips_in, redact

MAX_ARGS = 64


def detect(head: bytes) -> bool:
    if head[:8] == b"bplist00":
        return True
    h = head[:1024].lstrip(b"\xef\xbb\xbf \t\r\n")
    return h.startswith(b"<?xml") and b"<plist" in head[:1024] and (b"<!DOCTYPE plist" in head[:1024] or b'<plist version="1.0">' in head[:1024])


def _s(v, n=400) -> Optional[str]:
    if not isinstance(v, str):
        return None
    return "".join(c if c.isprintable() else "?" for c in v)[:n]


def parse(data: bytes) -> dict:
    try:
        p = plistlib.loads(data)
    except (plistlib.InvalidFileException, ValueError, TypeError, KeyError, IndexError, OverflowError) as e:
        raise ValueError(f"not a readable property list: {e}"[:200])
    except Exception as e:  # noqa: BLE001  expat / struct errors from malformed input
        raise ValueError(f"not a readable property list: {type(e).__name__}"[:200])
    fmt = "binary" if data[:8] == b"bplist00" else "xml"
    if not isinstance(p, dict):
        return {"format": "plist", "encoding": fmt, "launchd": False, "top_keys": [], "root_type": type(p).__name__}
    args = p.get("ProgramArguments")
    argv = [(_s(a, 1000) or "") for a in args[:MAX_ARGS]] if isinstance(args, list) and all(isinstance(a, str) for a in args) else []
    program = _s(p.get("Program"), 1000) or (argv[0] if argv else None)
    is_job = isinstance(p.get("Label"), str) and bool(program)
    raw = " ".join(argv) if argv else (program or "")          # raw text is classified here and never returned
    ka = p.get("KeepAlive")
    env = p.get("EnvironmentVariables")
    return {"format": "plist", "encoding": fmt, "launchd": is_job, "top_keys": sorted(str(k) for k in p)[:60],
            "label": _s(p.get("Label"), 200), "program": redact(program, 600) if program else None, "arguments": [redact(x, 300) for x in argv],
            "command": redact(raw, 600), "command_classes": classify_cmd(raw), "ips": ips_in(raw),
            "run_at_load": p.get("RunAtLoad") is True, "keep_alive": bool(ka) if isinstance(ka, (bool, dict)) else False,
            "start_interval": p.get("StartInterval") if isinstance(p.get("StartInterval"), int) else None,
            "calendar": bool(p.get("StartCalendarInterval")), "watch_paths": [_s(x, 300) for x in p.get("WatchPaths", []) if isinstance(x, str)][:20]
            if isinstance(p.get("WatchPaths"), list) else [],
            "queue_directories": bool(p.get("QueueDirectories")), "user_name": _s(p.get("UserName"), 64), "disabled": p.get("Disabled") is True,
            "environment_keys": sorted(str(k) for k in env)[:30] if isinstance(env, dict) else [], "sockets": "Sockets" in p, "mach_services": "MachServices" in p}
