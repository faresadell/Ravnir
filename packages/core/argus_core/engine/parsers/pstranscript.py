"""PowerShell transcripts (Start-Transcript, or the "Turn on PowerShell Transcription" policy), read as data: nothing is executed or decoded.

A transcript is a header block between lines of asterisks (start time, user, run-as user, configuration name, machine, host application with its
command line, process id, versions), then the console text: prompts ``PS <path>> command`` with ``>> `` continuation lines and the command
output, optional per-command blocks giving the invocation time (``-IncludeInvocationHeader`` / the policy option), and an end block. The first
seven header keys are localised by Windows (``Startzeit``, ``Benutzername``, ...), so they are read by position; the version keys are not
localised. Times are ``yyyyMMddHHmmss`` in the machine's local clock with no zone.

Commands are classified with the PSReadLine history pattern classes and stored redacted; command output is counted, never stored."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

from .linuxart import ips_in
from .pshistory import _redact, classify

MAX_LINES = 500_000
MAX_COMMANDS = 20_000
MAX_SESSIONS = 1_000
MAX_FLAGGED = 400
_STARS = re.compile(r"^\*{10,}\s*$")
_TIMEKV = re.compile(r"^([^:]{2,60}):\s*(\d{14})\s*$")
_KV = re.compile(r"^([^:]{1,60}):\s?(.*)$")
_PROMPT = re.compile(r"^PS (?P<path>[^>\r\n]{1,1024})> ?(?P<cmd>.*)$")
POSITIONAL = ("start_time", "username", "runas_user", "configuration_name", "machine", "host_application", "process_id")
NAMED = {"PSVersion": "ps_version", "PSEdition": "ps_edition", "PSCompatibleVersions": "compatible_versions", "BuildVersion": "build_version",
         "CLRVersion": "clr_version", "WSManStackVersion": "wsman_stack_version", "PSRemotingProtocolVersion": "remoting_protocol_version",
         "SerializationVersion": "serialization_version", "GitCommitId": "git_commit_id", "OS": "os", "Platform": "platform"}


def _text(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def _t(s: str) -> Optional[str]:
    try:
        return datetime.strptime(s, "%Y%m%d%H%M%S").strftime("%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


def _lines(t: str) -> list:
    return t.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _is_start(ls: list, i: int) -> bool:
    return (i + 2 < len(ls) and bool(_STARS.match(ls[i])) and "PowerShell" in ls[i + 1] and len(ls[i + 1]) <= 120
            and bool(_TIMEKV.match(ls[i + 2].strip())) and not (i + 3 < len(ls) and _STARS.match(ls[i + 3])))   # an end block has one key line


def detect(head: bytes) -> bool:
    ls = _lines(_text(head)[:16384])[:60]
    return any(_is_start(ls, i) for i in range(min(5, len(ls)))) and any(x.startswith("PSVersion:") for x in ls)


def parse(data: bytes) -> dict:
    ls = _lines(_text(data))
    truncated = len(ls) > MAX_LINES
    ls = ls[:MAX_LINES]
    if not any(_is_start(ls, i) for i in range(min(5, len(ls)))):
        raise ValueError("not a PowerShell transcript (no '****' / 'PowerShell transcript start' header block)")
    sessions: list = []
    cur: Optional[dict] = None
    cmd: Optional[dict] = None
    pending_time: Optional[str] = None
    flagged, counts, n_cmds, stray, n_flag = [], {}, 0, 0, 0

    def close_cmd():
        nonlocal cmd, n_cmds, n_flag
        if cmd is None:
            return
        text = "\n".join(cmd.pop("_parts"))
        cl = classify(text)
        for k in cl:
            counts[k] = counts.get(k, 0) + 1
        cmd.update({"command": _redact(text, 300), "classes": cl, "ips": ips_in(text)[:20]})
        if n_cmds < MAX_COMMANDS:
            cur["commands"].append(cmd)
        else:
            cur["commands_dropped"] += 1
        n_flag += bool(cl)
        if cl and len(flagged) < MAX_FLAGGED:
            flagged.append({"session": len(sessions) - 1, **{k: cmd[k] for k in ("line", "command", "classes", "ips", "invoked")}})
        n_cmds += 1
        cmd = None

    i = 0
    while i < len(ls):
        x = ls[i]
        if _STARS.match(x):
            if _is_start(ls, i) and len(sessions) < MAX_SESSIONS:
                close_cmd()
                cur = {"line": i + 1, "title": ls[i + 1].strip()[:120], "header": {}, "end_time": None, "commands": [], "commands_dropped": 0,
                       "output_lines": 0, "invocation_headers": 0}
                sessions.append(cur)
                j, pos = i + 2, 0
                while j < len(ls) and not _STARS.match(ls[j]):
                    m = _KV.match(ls[j].strip())
                    if m:
                        key, val = m.group(1).strip(), m.group(2).strip()[:1024]
                        if key in NAMED:
                            cur["header"][NAMED[key]] = val or None
                        elif pos < len(POSITIONAL):
                            cur["header"][POSITIONAL[pos]] = val or None
                        pos += 1
                    j += 1
                cur["start"] = _t(cur["header"].get("start_time") or "")
                i = j + 1
                continue
            if cur is not None and i + 2 < len(ls) and _TIMEKV.match(ls[i + 1].strip()) and _STARS.match(ls[i + 2]):
                close_cmd()
                pending_time = _t(_TIMEKV.match(ls[i + 1].strip()).group(2))
                cur["invocation_headers"] += 1
                i += 3
                continue
            if cur is not None and i + 3 < len(ls) and _TIMEKV.match(ls[i + 2].strip()) and _STARS.match(ls[i + 3]) and not _TIMEKV.match(ls[i + 1].strip()):
                close_cmd()
                cur["end_time"] = _t(_TIMEKV.match(ls[i + 2].strip()).group(2))
                i += 4
                continue
        if cur is None:
            stray += 1
            i += 1
            continue
        m = _PROMPT.match(x)
        if m:
            close_cmd()
            cmd = {"line": i + 1, "prompt": m.group("path")[:300], "invoked": pending_time, "_parts": [m.group("cmd")]}
            pending_time = None
        elif cmd is not None and x.startswith(">> "):
            cmd["_parts"].append(x[3:])
        elif x.strip():
            cur["output_lines"] += 1
        i += 1
    close_cmd()
    for s in sessions:
        s["end"] = s.pop("end_time")
    return {"format": "powershell_transcript", "sessions": sessions, "commands": n_cmds, "class_counts": counts, "flagged": flagged,
            "flagged_total": n_flag, "lines_outside_sessions": stray,
            "truncated": truncated}
