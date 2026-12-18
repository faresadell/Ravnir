"""Rules over Debian/Ubuntu package-manager logs (dpkg.log, apt history.log). Facts come from the recorded lines only; nothing is installed or run.
Times are host local time with no zone, so nothing here is placed on the UTC timeline."""
from __future__ import annotations

from .results import EvidenceRef

MAX_FINDINGS = 50

# Package names (exact, after dropping ":arch") of tools whose main purpose is attacking, cracking, scanning or tunnelling.
# netcat-openbsd is left out: Debian and Ubuntu install it by default. File-password crackers (fcrackzip, pdfcrack, ...) are left out:
# they recover encrypted archives and ship in Debian's forensics-all, so on an examiner's machine they are expected. netcat-traditional is in because its -e runs a program on the socket.
OFFENSIVE = {
    "credential_attack": ("hydra", "hydra-gtk", "john", "hashcat", "medusa", "ncrack", "patator", "crackmapexec", "netexec", "responder", "evil-winrm",
                          "mimikatz", "aircrack-ng"),
    "scanner": ("nmap", "masscan", "zmap", "nikto", "sqlmap", "wpscan", "gobuster", "dirb", "dirbuster", "ffuf", "wfuzz", "feroxbuster", "nuclei",
                "hping3", "unicornscan", "enum4linux", "smbmap"),
    "exploitation": ("metasploit-framework", "exploitdb", "beef-xss", "set", "impacket-scripts", "python3-impacket", "weevely", "powersploit",
                     "commix", "routersploit"),
    "tunnel_or_relay": ("socat", "netcat-traditional", "ncat", "proxychains", "proxychains4", "proxychains-ng", "chisel", "ligolo-ng", "iodine",
                        "dnscat2", "ptunnel", "ptunnel-ng", "tor", "torsocks"),
}
_OFF = {p: c for c, ps in OFFENSIVE.items() for p in ps}

# Packages that audit, log, harden or detect: removing one lowers what the host records or blocks. Names are the vendors' published package names.
SECURITY = {
    "audit_or_logging": ("auditd", "audispd-plugins", "rsyslog", "syslog-ng", "syslog-ng-core", "acct", "auditbeat", "filebeat",
                         "osquery", "sysdig", "falco"),
    "hardening": ("apparmor", "apparmor-utils", "apparmor-profiles", "selinux-basics", "selinux-policy-default", "policycoreutils", "ufw",
                  "firewalld", "fail2ban", "libpam-pwquality"),
    "integrity_or_malware_detection": ("aide", "aide-common", "tripwire", "rkhunter", "chkrootkit", "clamav", "clamav-daemon", "clamav-freshclam",
                                       "lynis", "debsums"),
    "edr_agent": ("falcon-sensor", "mdatp", "sentinelagent", "wazuh-agent", "ossec-hids-agent", "elastic-agent"),
}
_SEC = {p: c for c, ps in SECURITY.items() for p in ps}


def offensive_class(name: str):
    return _OFF.get(name.lower())


def security_class(name: str):
    return _SEC.get(name.lower())


def digest(k: dict) -> dict:
    """Computed in the tool on every parsed change, so the stored output stays bounded and the rules never depend on the cut."""
    ch = k["changes"]
    by: dict = {}
    for c in ch:
        by[c["action"]] = by.get(c["action"], 0) + 1
    times = [c["time"] for c in ch] + [e["time"] for e in k["entries"]] + [t["start"] for t in k["transactions"]]
    off, sec, so, ss = [], [], set(), set()
    for c in ch:
        if c["action"] in ("install", "reinstall", "upgrade", "downgrade") and offensive_class(c["package"]) and c["package"] not in so and len(off) < MAX_FINDINGS:
            so.add(c["package"])
            off.append(c | {"class": offensive_class(c["package"])})
        if c["action"] in ("remove", "purge") and security_class(c["package"]) and (c["package"], c["action"]) not in ss and len(sec) < MAX_FINDINGS:
            ss.add((c["package"], c["action"]))
            sec.append(c | {"class": security_class(c["package"])})
    slim = lambda t: {x: t[x] for x in ("line", "start", "end", "commandline", "user", "uid", "error", "counts")}   # noqa: E731
    return {"by_action": by, "users": sorted({c["user"] for c in ch if c["user"]})[:50], "first": min(times) if times else "", "last": max(times) if times else "",
            "offensive": off, "security_removed": sec, "errors": [slim(t) for t in k["transactions"] if t["error"]][:50],
            "requested": [slim(t) for t in k["transactions"] if t["user"]][-200:]}


def artifact(k: dict) -> dict:
    """The bounded stored form of a parse: the last 300 lines or changes and the digest the rules read."""
    return {"format": "package_log", "flavor": k["flavor"], "unmatched_lines": k["unmatched_lines"], "truncated": k["truncated"],
            "entries_total": len(k["entries"]) or len(k["changes"]), "entries": (k["entries"] or k["changes"])[-300:],
            "changes_total": len(k["changes"]), "transactions_total": len(k["transactions"]), "digest": digest(k)}


def run_packages(r, a: dict, ev: str, sha: str) -> None:
    at = lambda line: [EvidenceRef(ev, sha, f"line {line}")]                 # noqa: E731
    d = a["digest"]
    span = f" between {d['first']} and {d['last']} (host local time)" if d["first"] else ""
    r.observation(f"{a['flavor']}: {a['changes_total']} package change(s) by action {d['by_action']}{span}; apt requested by: {', '.join(d['users']) or 'not recorded'}",
                  basis=[EvidenceRef(ev, sha)],
                  data={"artifact": "package_log", "flavor": a["flavor"], "by_action": d["by_action"], "users": d["users"], "transactions": a["transactions_total"]})
    for c in d["offensive"]:
        who = f" requested by {c['user']} (uid {c['uid']})" if c["user"] else ""
        auto = " as a dependency of another package" if c["automatic"] else ""
        r.finding(f"Offensive or dual-use tool package '{c['package']}' ({c['class'].replace('_', ' ')}) was installed{auto}{who} at {c['time']}",
                  basis=at(c["line"]), severity="medium", confidence=0.6,
                  detail="Attackers install scanners, password crackers and tunnelling tools after they get in; security staff and penetration "
                         "testers install the same packages on purpose." + (f" Command line (redacted): {c['commandline']}" if c["commandline"] else ""),
                  data={"rule": "pkg_offensive_tool_installed", "package": c["package"], "class": c["class"], "version": c["version"], "automatic": c["automatic"],
                        "user": c["user"], "uid": c["uid"], "time": c["time"], "time_zone": "none"})
    for c in d["security_removed"]:
        who = f" requested by {c['user']} (uid {c['uid']})" if c["user"] else ""
        r.finding(f"Security package '{c['package']}' ({c['class'].replace('_', ' ')}) was {'purged' if c['action'] == 'purge' else 'removed'}{who} at {c['time']}",
                  basis=at(c["line"]), severity="medium", confidence=0.55,
                  detail="Removing audit, logging, hardening or detection software reduces what the host records; it is a known defence-evasion step. "
                         "Administrators also replace or retire these packages." + (f" Command line (redacted): {c['commandline']}" if c["commandline"] else ""),
                  data={"rule": "pkg_security_tool_removed", "package": c["package"], "class": c["class"], "action": c["action"], "user": c["user"], "uid": c["uid"],
                        "time": c["time"], "time_zone": "none"})
    for t in d["errors"]:
        r.observation(f"apt transaction started {t['start']} ended with an error: {t['error']}", basis=at(t["line"]),
                      data={"artifact": "apt_error", "start": t["start"], "commandline": t["commandline"], "error": t["error"]})
    for t in d["requested"]:
        r.observation(f"apt '{t['commandline'][:120]}' requested by {t['user']} (uid {t['uid']}) at {t['start']}: {t['counts']}", basis=at(t["line"]),
                      data={"artifact": "apt_transaction", "user": t["user"], "uid": t["uid"], "start": t["start"], "counts": t["counts"], "commandline": t["commandline"]})
    if a.get("truncated"):
        r.warnings.append("the log has more lines than the parser reads: later lines were not analysed")
    r.warnings.append("Times in dpkg.log and apt history.log are host local time with no zone recorded: they are reported as written and are not "
                      "placed on the UTC timeline. A package log records what the package manager did; files installed by other means "
                      "(pip, curl, make install) do not appear, and root can edit or delete the log.")
