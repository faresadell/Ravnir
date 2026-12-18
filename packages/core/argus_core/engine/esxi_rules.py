"""Rules over VMware ESXi host logs. Facts come from the recorded lines only; nothing is run. ISO lines end in 'Z' (UTC) and go on the timeline;
old '[date 'Component' ...]' lines have no zone and stay off it."""
from __future__ import annotations

from ..errors import ValidationError
from .parsers.netlogs import is_public
from .results import EvidenceRef
from .timeline import TimestampError

MAX_FINDINGS = 50
MASS_STOP = 3                 # VM stop/kill commands ...
MASS_WINDOW_S = 600           # ... within ten minutes
SEV = {"vm_stop": "high", "defense_evasion": "high", "log_tampering": "high", "persistence": "medium", "payload_on_datastore": "high", "recon": "low"}
WHY = {"vm_stop": "Powering off or killing virtual machines releases the locks on their disk files; hypervisor ransomware does this right before encrypting.",
       "defense_evasion": "Turning off execInstalledOnly, the firewall or VIB signature checks, or enabling SSH/the ESXi Shell, opens the host to "
                          "unsigned code and remote access; intrusions on ESXi do this first.",
       "log_tampering": "Deleting or redirecting ESXi logs (or changing the syslog/coredump target) hides activity.",
       "persistence": "local.sh, new accounts or permissions, cron entries and SSH keys survive reboots on ESXi.",
       "payload_on_datastore": "Running or downloading a binary from /tmp, /scratch or a datastore, or encrypting VM files, is how ESXi lockers are run.",
       "recon": "Listing VMs, processes and datastores is the first step before stopping and encrypting them; administrators run the same commands."}
HIGH_SHELL = ("reverse_shell", "encoded_payload", "download_and_execute", "anti_forensics")


def _epoch(t: str):
    from datetime import datetime
    try:
        return datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def digest(k: dict) -> dict:
    es = k["entries"]
    cmds = [e for e in es if e["kind"] in ("shell_command", "esxcli_command")]
    by_class: dict = {}
    for e in cmds:
        for c in e["esxi_classes"]:
            by_class.setdefault(c, []).append(e)
    stops = sorted((e for e in by_class.get("vm_stop", []) if e["time_zone"] == "UTC" and _epoch(e["time"]) is not None), key=lambda e: _epoch(e["time"]))
    burst = None
    for i in range(len(stops)):
        j = i
        while j + 1 < len(stops) and _epoch(stops[j + 1]["time"]) - _epoch(stops[i]["time"]) <= MASS_WINDOW_S:
            j += 1
        if j - i + 1 >= MASS_STOP and (burst is None or j - i + 1 > burst["count"]):
            burst = {"count": j - i + 1, "first": stops[i], "last": stops[j]}
    logins = [e for e in es if e["kind"] == "login"]
    fails = [e for e in es if e["kind"] == "login_failure"]
    fail_src: dict = {}
    for e in fails:
        f = fail_src.setdefault(e["ip"] or "unknown", {"ip": e["ip"], "count": 0, "users": set(), "first": e})
        f["count"] += 1
        f["users"].add(e["user"])
    times = [e["time"] for e in es if e["time_zone"] == "UTC"]
    return {"by_component": k["by_component"], "commands": len(cmds), "first": min(times) if times else "", "last": max(times) if times else "",
            "classes": {c: {"count": len(v), "examples": v[:5]} for c, v in by_class.items()}, "mass_stop": burst,
            "shell_classes": [e for e in cmds if e["classes"] and not e["esxi_classes"]][:MAX_FINDINGS], "ssh_enabled": [e for e in es if e["kind"] == "ssh_enabled"][:MAX_FINDINGS],
            "external_logins": [e for e in logins if e["ip"] and is_public(e["ip"])][:MAX_FINDINGS],
            "fail_bursts": [f | {"users": sorted(u for u in f["users"] if u)[:20]} for f in fail_src.values() if f["count"] >= 5][:MAX_FINDINGS],
            "logins": logins[-200:], "timeline_cmds": cmds[-500:], "local_time_entries": sum(1 for e in es if e["time_zone"] == "none")}


def artifact(k: dict) -> dict:
    es = k["entries"]
    keep = [e for e in es if e["kind"] != "message"]
    return {"format": "esxi", "unmatched_lines": k["unmatched_lines"], "truncated": k["truncated"], "entries_total": len(es),
            "entries": (keep[-400:] or es[-200:]), "digest": digest(k)}


def run_esxi(r, a: dict, ev: str, sha: str) -> None:
    at = lambda line: [EvidenceRef(ev, sha, f"line {line}")]                 # noqa: E731
    d = a["digest"]
    span = f" from {d['first']} to {d['last']}" if d["first"] else ""
    r.observation(f"ESXi log: {a['entries_total']} entr(y/ies) by component {d['by_component']}{span}; {d['commands']} shell/esxcli command(s)",
                  basis=[EvidenceRef(ev, sha)], data={"artifact": "esxi_log", "by_component": d["by_component"], "commands": d["commands"]})
    for c, v in sorted(d["classes"].items()):
        e = v["examples"][0]
        r.finding(f"ESXi {c.replace('_', ' ')} command(s): {v['count']}, first by {e['user'] or 'an unrecorded user'} at {e['time']}", basis=at(e["line"]),
                  severity=SEV[c], confidence=0.65 if c != "recon" else 0.5,
                  detail=WHY[c] + " Commands (redacted): " + "; ".join(x["command"] for x in v["examples"]),
                  data={"rule": f"esxi_command_{c}", "class": c, "count": v["count"], "user": e["user"], "time": e["time"],
                        "commands": [x["command"] for x in v["examples"]], "lines": [x["line"] for x in v["examples"]]})
    if d["mass_stop"]:
        b = d["mass_stop"]
        r.finding(f"{b['count']} VM stop/kill commands within {MASS_WINDOW_S // 60} minutes ({b['first']['time']} to {b['last']['time']})", basis=at(b["first"]["line"]),
                  severity="high", confidence=0.6,
                  detail="Stopping many virtual machines in a short time is the step hypervisor ransomware takes just before encrypting their disks; "
                         "planned maintenance looks the same. Shown together with the commands it is built on (inferred link).",
                  data={"rule": "esxi_mass_vm_stop", "count": b["count"], "first": b["first"]["time"], "last": b["last"]["time"], "link": "inferred"})
    for e in d["shell_classes"]:
        hi = [c for c in e["classes"] if c in HIGH_SHELL]
        r.finding(f"ESXi command by {e['user'] or 'an unrecorded user'} matches {', '.join(e['classes'])} at {e['time']}", basis=at(e["line"]),
                  severity="high" if hi else "medium", confidence=0.7,
                  detail="Pattern match on the recorded command, shared with the shell-history rules; it was not run here. Command (redacted): " + (e["command"] or ""),
                  data={"rule": "esxi_shell_suspicious_command", "classes": e["classes"], "ips": e["ips"], "user": e["user"], "time": e["time"]})
    for e in d["ssh_enabled"]:
        r.finding(f"SSH or the ESXi Shell was enabled at {e['time']} ({e['component']})", basis=at(e["line"]), severity="medium", confidence=0.6,
                  detail="ESXi ships with SSH and the shell off; turning them on is needed for most hands-on intrusions, and also for support work. "
                         f"Message: {e['message'][:200]}",
                  data={"rule": "esxi_ssh_enabled", "component": e["component"], "time": e["time"]})
    for e in d["external_logins"]:
        r.finding(f"{e['user'] or 'A user'} logged in to the ESXi host from public address {e['ip']} at {e['time']}", basis=at(e["line"]), severity="medium",
                  confidence=0.6, detail="Management interfaces of hypervisors are rarely meant to be reachable from the internet. Message: " + e["message"][:200],
                  data={"rule": "esxi_login_external", "ip": e["ip"], "user": e["user"], "time": e["time"], "component": e["component"]})
    for f in d["fail_bursts"]:
        r.finding(f"{f['count']} failed ESXi logins from {f['ip'] or 'an unrecorded source'}", basis=at(f["first"]["line"]), severity="medium", confidence=0.6,
                  detail=f"Accounts tried: {', '.join(f['users']) or 'not recorded'}. Password guessing against the host client or SSH looks like this.",
                  data={"rule": "esxi_login_failures", "ip": f["ip"], "count": f["count"], "users": f["users"]})
    for e in d["logins"]:
        r.observation(f"{e['component']}: {e['user'] or '-'} logged in{' from ' + e['ip'] if e['ip'] else ''} at {e['time']}", basis=at(e["line"]),
                      data={"artifact": "esxi_login", "user": e["user"], "ip": e["ip"], "component": e["component"], "time": e["time"]})
    tl = [(e, "esxi.command", f"{e['user'] or '-'}: {e['command']}") for e in d["timeline_cmds"]]
    tl += [(e, "esxi.login", f"{e['user'] or '-'} logged in via {e['component']}{' from ' + e['ip'] if e['ip'] else ''}") for e in d["logins"]]
    tl += [(e, "esxi.ssh_enabled", "SSH or ESXi Shell enabled") for e in d["ssh_enabled"]]
    for e, kind, desc in tl:
        if e["time_zone"] != "UTC":
            continue
        try:
            r.timeline_event(kind, desc[:200], e["time"], ts_kind="iso", basis=at(e["line"]), source_field="esxi log time",
                             data={"user": e["user"], "component": e["component"]})
        except (ValidationError, TimestampError):
            pass
    if d["local_time_entries"]:
        r.warnings.append(f"{d['local_time_entries']} old-format entr(y/ies) ('[date 'Component' pid level]') carry host local time with no zone: they are not placed on the UTC timeline")
    if a.get("truncated"):
        r.warnings.append("the log has more lines than the parser reads: later lines were not analysed")
    r.warnings.append("ESXi keeps its logs in a RAM disk unless a persistent scratch location or remote syslog is set, so a reboot can erase them; "
                      "shell.log records only commands typed in the ESXi Shell or over SSH. Root can edit or delete the logs.")
