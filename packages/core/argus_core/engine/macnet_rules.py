"""Rules over macOS network logs (wifi.log, appfirewall.log). Facts come from the recorded lines only. Times are host local time with no year and no zone,
so nothing goes on the UTC timeline; times are quoted as written."""
from __future__ import annotations

import re

from .parsers.netlogs import is_public
from .results import EvidenceRef

MAX_FINDINGS = 50
MAX_TITLE = 300
STEALTH_MIN = 20            # stealth-mode drops from one source before it reads as a probe
STEALTH_PORTS_MIN = 10      # ... or this many distinct destination ports
# Applications whose name says they are a shell, an interpreter or a network relay: macOS asks the firewall about the process that opens the socket, so one
# of these listening or accepting inbound connections is how a bind shell or an ad-hoc relay looks in this log.
_SHELLISH = re.compile(r"^(?:.*/)?(?:bash|sh|zsh|dash|ksh|tcsh|csh|fish|python[\d.]*|perl[\d.]*|ruby[\d.]*|php[\d.]*|node|nc|ncat|netcat|socat|osascript|"
                       r"telnetd?|tclsh|lua[\d.]*|pwsh|java)$", re.I)
_WEAK = re.compile(r"^(?:None|Open|WEP\b.*)$", re.I)



def _t(s: str) -> str:
    """Item titles are capped by the result validator; long evidence values (command lines, names) are cut, never allowed to fail the task."""
    return s if len(s) <= MAX_TITLE else s[:MAX_TITLE - 1] + "\u2026"

def _wifi_digest(k: dict) -> dict:
    by_ssid: dict = {}
    for a in k["associations"]:
        s = by_ssid.setdefault(a["ssid"], {"ssid": a["ssid"], "first": a["time_local"], "first_line": a["line"], "last": a["time_local"], "count": 0})
        s["last"] = a["time_local"]
        s["count"] += 1
    sec: dict = {}
    for n in k["networks"]:
        sec.setdefault(n["ssid"], set()).add(n["security"])
    weak = [s | {"security": sorted(sec[s["ssid"]])} for s in by_ssid.values() if s["ssid"] in sec and any(_WEAK.match(x) for x in sec[s["ssid"]])]
    starts = [e["line"] for e in k["events"] if e["message"].startswith("***Starting Up***")]
    procs: dict = {}
    for e in k["events"]:
        p = e["process"] or "-"
        procs[p] = procs.get(p, 0) + 1
    return {"associated": list(by_ssid.values())[:500], "networks": k["networks"][:500], "weak_joins": weak[:MAX_FINDINGS], "startups": len(starts),
            "by_process": dict(sorted(procs.items(), key=lambda kv: -kv[1])[:20]),
            "first": k["events"][0]["time_local"] if k["events"] else "", "last": k["events"][-1]["time_local"] if k["events"] else ""}


def _fw_digest(k: dict) -> dict:
    apps: dict = {}
    shellish, stealth_by_src = [], {}
    deny = 0
    for e in k["events"]:
        n = 1 + e.get("repeated", 0)
        if e["kind"] == "app":
            a = apps.setdefault(e["app"], {"app": e["app"], "allow": 0, "deny": 0, "ops": {}, "inbound_accepted": 0, "first": e["time_local"], "first_line": e["line"]})
            a["deny" if e["action"] in ("deny", "block") else "allow"] += n
            a["ops"][f"{e['proto']} {e['op']}"] = a["ops"].get(f"{e['proto']} {e['op']}", 0) + n
            if e["action"] == "allow" and e["op"] in ("CONNECT", "ACCEPT") and e["conn_in"] > 0:
                a["inbound_accepted"] += n
            if e["action"] == "allow" and (e["op"] in ("LISTEN", "ACCEPT") or (e["op"] == "CONNECT" and e["conn_in"] > 0)) and _SHELLISH.match(e["app"]) \
                    and len(shellish) < MAX_FINDINGS and not any(x["app"] == e["app"] and x["op"] == e["op"] for x in shellish):
                shellish.append({"line": e["line"], "time_local": e["time_local"], "app": e["app"], "proto": e["proto"], "op": e["op"]})
        elif e["kind"] == "stealth":
            s = stealth_by_src.setdefault(e["src"], {"src": e["src"], "count": 0, "ports": set(), "first": e["time_local"], "first_line": e["line"], "last": e["time_local"]})
            s["count"] += n
            if e["dst_port"] is not None and len(s["ports"]) < 70000:
                s["ports"].add(e["dst_port"])
            s["last"] = e["time_local"]
        elif e["kind"] == "deny":
            deny += n
    probes = sorted(({**s, "ports": len(s["ports"]), "sample_ports": sorted(s["ports"])[:20], "public": is_public(s["src"])}
                     for s in stealth_by_src.values() if s["count"] >= STEALTH_MIN or len(s["ports"]) >= STEALTH_PORTS_MIN),
                    key=lambda s: -s["count"])[:MAX_FINDINGS]
    return {"apps": sorted(apps.values(), key=lambda a: -(a["allow"] + a["deny"]))[:200], "shellish": shellish, "probes": probes,
            "stealth_total": sum(s["count"] for s in stealth_by_src.values()), "stealth_sources": len(stealth_by_src), "deny_total": deny,
            "first": k["events"][0]["time_local"] if k["events"] else "", "last": k["events"][-1]["time_local"] if k["events"] else ""}


def artifact(k: dict) -> dict:
    d = _wifi_digest(k) if k["format"] == "wifi" else _fw_digest(k)
    return {"format": k["format"], "entries_total": len(k["events"]), "unmatched_lines": k["unmatched_lines"], "truncated": k["truncated"],
            "entries": [{x: e[x] for x in e if x != "message"} | {"message": e["message"][:400]} for e in k["events"][-300:]], "digest": d}


def run_macnet(r, a: dict, ev: str, sha: str) -> None:
    at = lambda line: [EvidenceRef(ev, sha, f"line {line}")]                 # noqa: E731
    whole = [EvidenceRef(ev, sha)]
    d = a["digest"]
    span = f" from {d['first']} to {d['last']} (host local time, no year or zone)" if d["first"] else ""
    if a["format"] == "wifi":
        r.observation(_t(f"macOS Wi-Fi log: {a['entries_total']} entr(y/ies){span}; {len(d['associated'])} network(s) the Mac reported being associated with, "
                      f"{len(d['networks'])} network description(s), {d['startups']} Wi-Fi start-up(s)"), basis=whole,
                      data={"artifact": "macos_wifi_log", "by_process": d["by_process"], "startups": d["startups"]})
        for s in d["associated"][:50]:
            r.observation(_t(f"Wi-Fi association with '{s['ssid']}' ({s['count']} entr(y/ies), {s['first']} to {s['last']})"), basis=at(s["first_line"]),
                          data={"artifact": "macos_wifi_association", "ssid": s["ssid"], "count": s["count"], "first": s["first"], "last": s["last"]})
        for n in d["networks"][:50]:
            r.observation(_t(f"Wi-Fi network described: '{n['ssid']}' bssid {n['bssid'] or 'not recorded'}, security {n['security'] or 'not recorded'}"),
                          basis=at(n["first_line"]), data={"artifact": "macos_wifi_network", "ssid": n["ssid"], "bssid": n["bssid"], "security": n["security"]})
        for s in d["weak_joins"]:
            r.finding(_t(f"The Mac was associated with Wi-Fi network '{s['ssid']}', which the log describes with weak or no security ({', '.join(s['security'])})"),
                      basis=at(s["first_line"]), severity="low", confidence=0.6,
                      detail="Traffic on an open or WEP network can be read or redirected by anyone nearby (evil-twin and captive-portal attacks); association "
                             "is a fact recorded by airportd, the security level comes from the network description the same log records.",
                      data={"rule": "macwifi_weak_network_join", "ssid": s["ssid"], "security": s["security"]})
        r.warnings.append("macOS Wi-Fi log times are host local time with no year or zone: nothing is placed on the UTC timeline. Only the association "
                          "and network-description messages are interpreted; their wording changes between macOS releases.")
    else:
        r.observation(_t(f"macOS application firewall log: {a['entries_total']} entr(y/ies){span}; {len(d['apps'])} application(s) with firewall decisions, "
                      f"{d['stealth_total']} stealth-mode drop(s) from {d['stealth_sources']} source(s), {d['deny_total']} deny entr(y/ies)"), basis=whole,
                      data={"artifact": "macos_appfirewall_log", "apps": [{k: v for k, v in x.items()} for x in d["apps"][:30]]})
        for x in d["shellish"]:
            r.finding(_t(f"The macOS application firewall let '{x['app']}' accept network connections ({x['proto']} {x['op']}) at {x['time_local']}"),
                      basis=at(x["line"]), severity="medium", confidence=0.5,
                      detail="The firewall names the process that opens the socket. A shell, script interpreter or relay tool listening or accepting inbound "
                             "connections is how a bind shell or an ad-hoc tunnel appears; developers' local servers (python, node) look the same.",
                      data={"rule": "macfw_interpreter_listening", "app": x["app"], "op": x["op"], "time_local": x["time_local"]})
        for p in d["probes"]:
            r.finding(_t(f"{p['count']} stealth-mode drop(s) from {p['src']} against {p['ports']} distinct port(s), {p['first']} to {p['last']}"),
                      basis=at(p["first_line"]), severity="medium" if p["ports"] >= STEALTH_PORTS_MIN else "low", confidence=0.6,
                      detail="Stealth mode silently drops unsolicited probes; many drops from one address, or drops across many ports, read as a port scan "
                             f"or a connection attempt the firewall refused ({'external' if p['public'] else 'internal'} address).",
                      data={"rule": "macfw_stealth_probes", "src": p["src"], "count": p["count"], "ports": p["ports"], "sample_ports": p["sample_ports"]})
        r.warnings.append("macOS application firewall log times are host local time with no year or zone: nothing is placed on the UTC timeline. "
                          "Stealth-mode and deny lines are read from their usual wording, which varies between macOS releases.")
    if a["truncated"]:
        r.warnings.append("the log has more lines than the parser reads: later lines were not analysed")
