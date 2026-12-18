"""Rules over Kubernetes container logs (CRI format). Facts come from what the container printed: a request line shows a client sent it, miner or
command output shows the container produced it, neither shows how it got there. The runtime writes UTC times, so matches go on the UTC timeline."""
from __future__ import annotations

import re

from ..errors import ValidationError
from .parsers.linuxart import redact
from .parsers.webaccess import HEADER_CLASSES, PATTERNS, classes_of
from .results import EvidenceRef
from .timeline import TimestampError

MAX_FINDINGS = 50
MAX_TITLE = 300
SEV = {"command_injection": "high", "jndi_lookup": "high", "shellshock": "high", "sql_injection": "medium", "path_traversal": "medium",
       "xss": "low", "sensitive_file_probe": "low"}
_REQ = re.compile(r'"([A-Z]{3,10}) (\S{1,8192}) HTTP/\d(?:\.\d)?"')
_MINER = re.compile(r"stratum\+(?:tcp|ssl|tls)://|\bxmrig\b|\bnew job from \S{1,255}:\d{1,5}\b|\buse pool \S{1,255}:\d{1,5}|\bminer\s{1,4}speed\b|\bcryptonight\b|"
                    r"\brandomx\b[^\n]{0,80}\b(?:init|dataset)\b|\baccepted \(\d{1,9}/\d{1,9}\) diff\b", re.I)
_CMD_OUT = re.compile(r"\buid=\d{1,10}\([^)]{0,32}\) gid=\d{1,10}\(|\b(?:sh|bash|dash|ash): (?:\d{1,6}: )?(?:wget|curl|nc|ncat|python\d?|perl|base64|chmod|whoami|id|uname)"
                      r"(?:: not found|: command not found|: Permission denied)|Connecting to \S{1,255}\|[\d.:a-f]{3,64}\|:\d{1,5}|\bHTTP request sent, awaiting response\b|"
                      r"\b(?:Linux|Darwin) \S{1,64} \d+\.\d+\.\d+\S{0,64} #\d", re.I)



def _t(s: str) -> str:
    """Item titles are capped by the result validator; long evidence values (command lines, names) are cut, never allowed to fail the task."""
    return s if len(s) <= MAX_TITLE else s[:MAX_TITLE - 1] + "\u2026"

def _requests(msg: str) -> list:
    out = []
    for m in _REQ.finditer(msg):
        target = m.group(2)
        rest = msg[:m.start()] + " " + msg[m.end():]
        cls = classes_of(target)
        h = rest.lower()
        cls += [k for k in HEADER_CLASSES if k not in cls and PATTERNS[k].search(h)]
        out.append((m.group(1), target, cls))
    return out[:5]


def digest(k: dict) -> dict:
    by_stream: dict = {}
    attacks: dict = {}
    miners, cmd_out = [], []
    requests = 0
    for m in k["messages"]:
        by_stream[m["stream"]] = by_stream.get(m["stream"], 0) + 1
        msg = m["message"]
        for method, target, cls in _requests(msg):
            requests += 1
            for c in cls:
                a = attacks.setdefault(c, {"class": c, "count": 0, "first_line": m["line"], "first_time": m["time"], "sample": redact(f"{method} {target}", 200)})
                a["count"] += 1
        if _MINER.search(msg) and len(miners) < MAX_FINDINGS:
            miners.append({"line": m["line"], "time": m["time"], "stream": m["stream"], "text": redact(msg, 200)})
        if _CMD_OUT.search(msg) and len(cmd_out) < MAX_FINDINGS:
            cmd_out.append({"line": m["line"], "time": m["time"], "stream": m["stream"], "text": redact(msg, 200)})
    times = [r["time"] for r in k["records"]]
    return {"by_stream": by_stream, "messages": len(k["messages"]), "partial_records": sum(1 for r in k["records"] if r["flag"] == "P"),
            "unfinished": sum(1 for m in k["messages"] if m.get("unfinished")), "requests": requests, "attacks": sorted(attacks.values(), key=lambda a: a["first_line"]),
            "miners": miners, "command_output": cmd_out, "first": min(times) if times else "", "last": max(times) if times else ""}


def artifact(k: dict) -> dict:
    return {"format": "cri", "entries_total": len(k["records"]), "unmatched_lines": k["unmatched_lines"], "truncated": k["truncated"],
            "entries": [r | {"message": redact(r["message"], 400)} for r in k["records"][-300:]], "digest": digest(k)}


def _tl(r, kind: str, text: str, time: str, at, data: dict) -> None:
    try:
        r.timeline_event(kind, text[:200], time, ts_kind="iso", basis=at, source_field="CRI log time (written by the container runtime, UTC)", data=data)
    except (ValidationError, TimestampError):
        pass


def run_cri(r, a: dict, ev: str, sha: str) -> None:
    at = lambda line: [EvidenceRef(ev, sha, f"line {line}")]                 # noqa: E731
    d = a["digest"]
    span = f" from {d['first']} to {d['last']} (UTC, written by the container runtime)" if d["first"] else ""
    r.observation(_t(f"Container log (CRI): {a['entries_total']} record(s), {d['messages']} message(s) by stream {d['by_stream']}{span}; {d['requests']} HTTP request line(s) "
                  f"in the output"), basis=[EvidenceRef(ev, sha)],
                  data={"artifact": "container_cri_log", "by_stream": d["by_stream"], "partial_records": d["partial_records"], "requests": d["requests"]})
    for x in d["attacks"]:
        r.finding(_t(f"{x['count']} HTTP request line(s) in the container output match {x['class'].replace('_', ' ')} (first at {x['first_time']}): {x['sample']}"),
                  basis=at(x["first_line"]), severity=SEV.get(x["class"], "medium"), confidence=0.6,
                  detail="The container printed request lines (an access log written to stdout, as web servers and ingress controllers in Kubernetes do). The "
                         "request target matches the same attack-pattern class the web access-log rules use; the line shows the request arrived, not that it worked.",
                  data={"rule": f"cri_web_{x['class']}", "class": x["class"], "count": x["count"]})
        _tl(r, "container.web_attack", f"{x['class']} request in container output", x["first_time"], at(x["first_line"]), {"class": x["class"]})
    for x in d["miners"]:
        r.finding(_t(f"The container printed cryptocurrency-miner output at {x['time']} ({x['stream']}): {x['text']}"), basis=at(x["line"]), severity="high", confidence=0.7,
                  detail="Mining-pool URLs (stratum), xmrig banners, pool job and share messages are what a miner prints; a miner in a cluster workload is a "
                         "common result of an exposed API or a poisoned image. A workload that mines on purpose prints the same.",
                  data={"rule": "cri_cryptominer_output", "stream": x["stream"]})
        _tl(r, "container.miner_output", "cryptocurrency-miner output in container log", x["time"], at(x["line"]), {"stream": x["stream"]})
    for x in d["command_output"]:
        r.finding(_t(f"The container printed the output of reconnaissance or download commands at {x['time']} ({x['stream']}): {x['text']}"), basis=at(x["line"]),
                  severity="medium", confidence=0.5,
                  detail="Output such as 'uid=0(root) gid=...', a shell reporting that wget or curl is missing, or wget's connection progress is what commands an "
                         "intruder runs through an injection or an exec session print. Entrypoint and health-check scripts can print the same.",
                  data={"rule": "cri_command_output", "stream": x["stream"]})
        _tl(r, "container.command_output", "command output in container log", x["time"], at(x["line"]), {"stream": x["stream"]})
    if d["unfinished"]:
        r.warnings.append(f"{d['unfinished']} message(s) end with a partial (P) record and no final (F) record: the file ends mid-message or was rotated")
    if a["truncated"]:
        r.warnings.append("the log has more lines than the parser reads: later lines were not analysed")
    r.warnings.append("A container log holds only what the container printed to stdout and stderr; the pod, namespace and container names come from the file "
                      "path, which is not part of the evidence content. Message text is redacted and truncated.")
