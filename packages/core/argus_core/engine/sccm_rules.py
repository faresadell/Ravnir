"""Rules over Configuration Manager (SCCM / MECM) client logs. Facts come from the recorded messages only: a command line in AppEnforce or execmgr shows
what the client was told to run, not that it succeeded. Times are client local time with a bias whose sign convention is not settled, so nothing goes on
the UTC timeline."""
from __future__ import annotations

import re

from .parsers.linuxart import redact
from .parsers.pshistory import SEVERITY as PS_SEV
from .parsers.pshistory import classify as ps_classify
from .parsers import sccm as SC
from .results import EvidenceRef, Result

MAX_FINDINGS = 50
MAX_TITLE = 300
_CMD = (
    re.compile(r"(?:Prepared|Executing) [Cc]ommand line:\s*(.{1,4096}?)(?:\s+with (?:user|system) context)?\s*$", re.M),
    re.compile(r'CommandLine = "((?:[^"\\]|\\.){1,4096})";'),
    re.compile(r'^Running "(.{1,4096}?)" with ', re.M),
)
_LOLBIN = re.compile(r"mshta(?:\.exe)?\s+[\"']?(?:https?:|javascript:|vbscript:)|regsvr32(?:\.exe)?[^\n]{0,200}/i:\s*[\"']?https?:|"
                     r"rundll32(?:\.exe)?[^\n]{0,200}javascript:|certutil(?:\.exe)?[^\n]{0,200}-decode", re.I)
_UNC_EXE = re.compile(r"^[\"']?\\\\[^\\\s\"']{1,255}\\[^\"'\n]{1,1024}?\.(?:exe|dll|ps1|bat|cmd|vbs|js|hta|msi)\b", re.I)
_APP = re.compile(r'Starting (Install|Uninstall) enforcement for App DT "([^"]{1,256})"')
_SEV_ORDER = {"high": 3, "medium": 2, "low": 1}



def _t(s: str) -> str:
    """Item titles are capped by the result validator; long evidence values (command lines, names) are cut, never allowed to fail the task."""
    return s if len(s) <= MAX_TITLE else s[:MAX_TITLE - 1] + "\u2026"

def commands(msg: str) -> list:
    out = []
    for rx in _CMD:
        for m in rx.finditer(msg):
            c = m.group(1).strip()
            if c and c not in out:
                out.append(c)
    return out[:5]


def digest(k: dict) -> dict:
    recs = k["records"]
    cmds, suspicious, unc, apps = [], [], [], []
    by_type: dict = {}
    by_comp: dict = {}
    seen: set = set()
    for r in recs:
        by_type[r["type"] or "-"] = by_type.get(r["type"] or "-", 0) + 1
        c0 = r["component"] or "-"
        by_comp[c0] = by_comp.get(c0, 0) + 1
        a = _APP.search(r["message"])
        if a and len(apps) < 100:
            apps.append({"line": r["line"], "time_local": r["time_local"], "action": a.group(1).lower(), "app": a.group(2)})
        for c in commands(r["message"]):
            key = (c, r["component"])
            if key in seen:
                continue
            seen.add(key)
            red = redact(c, 300)
            item = {"line": r["line"], "time_local": r["time_local"], "component": r["component"], "command": red}
            if len(cmds) < 300:
                cmds.append(item)
            cls = ps_classify(c) + (["proxy_execution"] if _LOLBIN.search(c) else [])
            if cls and len(suspicious) < MAX_FINDINGS:
                sev = max((PS_SEV.get(x, "high") for x in cls), key=lambda s: _SEV_ORDER[s])
                suspicious.append(item | {"classes": cls, "severity": sev})
            if _UNC_EXE.match(c) and len(unc) < MAX_FINDINGS:
                unc.append(item)
    times = [r["time_local"] for r in recs if r["time_local"]]
    biases = sorted({r["bias_minutes"] for r in recs if r["bias_minutes"] is not None})[:10]
    return {"by_type": by_type, "by_component": dict(sorted(by_comp.items(), key=lambda kv: -kv[1])[:30]), "commands": cmds, "suspicious": suspicious,
            "unc_commands": unc, "apps": apps, "biases": biases, "first": min(times) if times else "", "last": max(times) if times else ""}


def artifact(k: dict) -> dict:
    recs = k["records"]
    return {"format": "sccm", "unmatched_records": k["unmatched_records"], "truncated": k["truncated"], "entries_total": len(recs),
            "entries": [r | {"message": redact(r["message"], 400)} for r in recs[-300:]], "digest": digest(k)}


def run_sccm(r, a: dict, ev: str, sha: str) -> None:
    at = lambda line: [EvidenceRef(ev, sha, f"line {line}")]                 # noqa: E731
    d = a["digest"]
    span = f" between {d['first']} and {d['last']} (client local time, bias {d['biases']} as written)" if d["first"] else ""
    r.observation(_t(f"Configuration Manager log: {a['entries_total']} record(s) by type {d['by_type']}{span}; components {list(d['by_component'])[:8]}; "
                  f"{len(d['commands'])} distinct command line(s), {len(d['apps'])} application enforcement(s)"),
                  basis=[EvidenceRef(ev, sha)], data={"artifact": "sccm_log", "by_type": d["by_type"], "by_component": d["by_component"], "biases": d["biases"]})
    for x in d["suspicious"]:
        r.finding(_t(f"Configuration Manager ran a suspicious command line ({', '.join(x['classes'])}) via {x['component'] or 'an unnamed component'} at "
                  f"{x['time_local'] or 'an unrecorded time'}: {x['command']}"), basis=at(x["line"]), severity=x["severity"], confidence=0.6,
                  detail="Configuration Manager runs deployment commands as SYSTEM on every targeted client, which makes it a lateral-movement channel "
                         "(SharpSCCM-style application or script deployments). The log records the command the client was told to run, not its result; "
                         "administrators' scripts can match the same patterns.",
                  data={"rule": "sccm_suspicious_command", "classes": x["classes"], "component": x["component"], "time_local": x["time_local"]})
    for x in d["unc_commands"]:
        r.finding(_t(f"Configuration Manager ran a program straight from a network share at {x['time_local'] or 'an unrecorded time'}: {x['command']}"),
                  basis=at(x["line"]), severity="medium", confidence=0.5,
                  detail="Normal deployments run content from the client cache (ccmcache); a command line that points at a UNC path is how tools that abuse "
                         "Configuration Manager push a payload from an attacker-controlled share. Some legitimate packages run from a share.",
                  data={"rule": "sccm_command_from_share", "component": x["component"], "time_local": x["time_local"]})
    for x in d["apps"][:30]:
        r.observation(_t(f"Application {x['action']} enforcement for '{x['app']}' at {x['time_local'] or 'an unrecorded time'}"), basis=at(x["line"]),
                      data={"artifact": "sccm_app_enforcement", "app": x["app"], "action": x["action"], "time_local": x["time_local"]})
    if a.get("truncated"):
        r.warnings.append("the log has more records than the parser reads: later records were not analysed")
    r.warnings.append("Configuration Manager log times are client local time; the bias after the time is kept as written and no UTC time is derived, so "
                      "nothing is placed on the UTC timeline. Command lines are redacted and truncated.")


def parse_bytes(data: bytes) -> dict:
    """The tool's bounded output: parse, digest over every record, keep at most 300 entries."""
    k = SC.parse(SC.text_of(data))
    if not k["records"]:
        raise ValueError("no Configuration Manager (CMTrace) log records found")
    return artifact(k)


def run_sccm_result(ev: str, sha: str, a: dict, truncated: bool) -> Result:
    r = Result("partial" if truncated or a["truncated"] else "ok", f"Configuration Manager log: {a['entries_total']} record(s)",
               output={"counts": {"records": a["entries_total"], "unmatched": a["unmatched_records"]}}, evidence_refs=[EvidenceRef(ev, sha)])
    run_sccm(r, a, ev, sha)
    if a["unmatched_records"]:
        r.warnings.append(f"{a['unmatched_records']} record(s) had no readable attribute block and were not interpreted")
    if truncated:
        r.warnings.append("the evidence is larger than the tool reads: only its beginning was analysed")
    return r
