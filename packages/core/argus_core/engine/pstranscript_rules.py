"""Rules for PowerShell transcripts (parsers/pstranscript.py). A transcript records what was typed and what the console printed, with the
session's user, run-as user, machine and host application. Commands are classified with the PSReadLine history pattern classes; transcript
times are the machine's local clock without a zone and are not placed on the UTC timeline."""
from __future__ import annotations

import re

from .parsers import pshistory as PS
from .parsers.pstranscript import classify
from .results import EvidenceRef, Result

CLASS_TEXT = {"credential_access": "credential theft (LSASS dumps, SAM/SECURITY hive export, Mimikatz-style commands, Kerberos ticket tools)",
              "anti_forensics": "removal of evidence (event log clearing, history deletion or disabling, shadow copy or journal deletion)",
              "defense_evasion": "weakening of defences (Defender settings or exclusions, AMSI tampering, firewall off, execution policy bypass)",
              "in_memory_execution": "in-memory execution (Invoke-Expression / IEX, reflective assembly load)",
              "download": "downloads (WebClient, Invoke-WebRequest, BITS, certutil -urlcache)",
              "encoded_command": "encoded commands (-EncodedCommand, FromBase64String)",
              "lateral_movement": "remote execution on other hosts (PowerShell remoting, PsExec, WMI process creation, WinRS)",
              "persistence": "persistence (scheduled tasks, services, Run keys)",
              "account_change": "account or group changes (local user creation, group membership)",
              "discovery": "domain and privilege discovery (net group /domain, nltest, AD cmdlets, BloodHound collectors)"}
CONF = {"high": 0.75, "medium": 0.6, "low": 0.45}
REMOTING_HOST = re.compile(r"(?:^|\\)wsmprovhost\.exe\b", re.I)
HIDDEN_HOST = re.compile(r"\s-(?:w|win|wi|window|windowstyle)\s+(?:hidden|1)\b|\s-nop(?:rofile)?\b[^\n]*\s-(?:w|windowstyle)\s+h", re.I)


def _who(h: dict) -> str:
    u, ra = h.get("username"), h.get("runas_user")
    return (u or "?") + (f" (run as {ra})" if ra and ra != u else "")


def run_pstranscript(ev: str, sha: str, x: dict, truncated: bool) -> Result:
    whole = EvidenceRef(ev, sha)
    ss = x["sessions"]

    def at(line):
        return [EvidenceRef(ev, sha, f"line {line}")]

    r = Result("partial" if truncated or x["truncated"] else "ok",
               f"PowerShell transcript: {len(ss)} session(s), {x['commands']} command(s), {x['flagged_total']} matching a pattern class",
               output={"counts": {"sessions": len(ss), "commands": x["commands"], "flagged": x["flagged_total"]}}, evidence_refs=[whole])
    for s in ss:
        h = s["header"]
        r.observation(f"PowerShell transcript session at {s['start'] or '?'} local time: {_who(h)} on {h.get('machine') or '?'}, "
                      f"{len(s['commands'])} command(s)" + (f", ended {s['end']}" if s["end"] else ", no end block (still open, killed or cut)"),
                      basis=at(s["line"]),
                      data={"artifact": "powershell_transcript", "start": s["start"], "end": s["end"], "username": h.get("username"), "runas_user": h.get("runas_user"),
                            "machine": h.get("machine"), "host_application": PS._redact(h.get("host_application") or "", 300) or None,
                            "process_id": h.get("process_id"), "ps_version": h.get("ps_version"), "configuration_name": h.get("configuration_name"),
                            "output_lines": s["output_lines"], "last_commands": [{"line": c["line"], "command": c["command"]} for c in s["commands"][-15:]]})
        host = h.get("host_application") or ""
        if REMOTING_HOST.search(host) or h.get("configuration_name"):
            r.finding(f"PowerShell remoting session into this machine by {_who(h)} at {s['start'] or '?'} local time", basis=at(s["line"]), severity="medium",
                      confidence=0.7,
                      detail=f"Host application {PS._redact(host, 200) or '?'}; configuration name {h.get('configuration_name') or 'none'}. Commands came "
                             "from another computer over WinRM (Enter-PSSession / Invoke-Command); administrators do this routinely, intruders use it to "
                             "move laterally with stolen credentials.",
                      data={"rule": "pstx_remote_session", "username": h.get("username"), "runas_user": h.get("runas_user"), "start": s["start"],
                            "configuration_name": h.get("configuration_name")})
        hc = classify(host)
        if hc or HIDDEN_HOST.search(host):
            r.finding(f"PowerShell started with a suspicious command line: {PS._redact(host, 200)}", basis=at(s["line"]),
                      severity="high" if set(hc) & {"encoded_command", "in_memory_execution", "download", "defense_evasion"} else "medium", confidence=0.65,
                      detail=f"The transcript header's host application shows how this PowerShell was launched by {_who(h)} at {s['start'] or '?'} local "
                             f"time; classes: {', '.join(hc) or 'hidden window'}. Encoded, hidden or download-and-run launches are typical of malware "
                             "stagers; some management tools launch PowerShell this way too.",
                      data={"rule": "pstx_suspicious_host_command", "classes": hc, "start": s["start"], "command": PS._redact(host, 300)})
    first: dict = {}
    for f in x["flagged"]:
        for k in f["classes"]:
            first.setdefault(k, f)
    both = next((f for f in x["flagged"] if "download" in f["classes"] and "in_memory_execution" in f["classes"]), None)
    for k, f in first.items():
        sev = PS.SEVERITY[k]
        if k in ("download", "in_memory_execution") and both is not None:
            sev, f = "high", both
        s = ss[f["session"]]
        when = f"invoked {f['invoked']} local time" if f["invoked"] else f"session started {s['start'] or '?'} local time"
        r.finding(f"PowerShell transcript shows {CLASS_TEXT[k].split(' (')[0]}: {x['class_counts'][k]} command(s), first at line {f['line']}", basis=at(f["line"]),
                  severity=sev, confidence=CONF[sev],
                  detail=f"Command (redacted): {f['command'][:300]}. Typed by {_who(s['header'])} on {s['header'].get('machine') or '?'} ({when}). "
                         f"Class: {CLASS_TEXT[k]}. The transcript also holds the command's output; read it to see whether it succeeded.",
                  data={"rule": f"pstx_{k}", "line": f["line"], "commands": x["class_counts"][k], "command": f["command"][:300], "ips": f["ips"],
                        "username": s["header"].get("username"), "invoked": f["invoked"], "session_start": s["start"]})
    if truncated or x["truncated"]:
        r.warnings.append("Not every line was read (size or line limit reached)")
    if x["flagged_total"] > len(x["flagged"]):
        r.warnings.append(f"{x['flagged_total']} commands matched a class; the first {len(x['flagged'])} are kept in the stored output")
    if x["lines_outside_sessions"]:
        r.warnings.append(f"{x['lines_outside_sessions']} line(s) before the first header block were not interpreted")
    r.warnings.append("Transcript times are the machine's local clock without a zone, so nothing is placed on the UTC timeline; per-command times exist "
                      "only when invocation headers were enabled; command output is counted, not stored; transcripts can be edited or deleted by their user")
    return r
