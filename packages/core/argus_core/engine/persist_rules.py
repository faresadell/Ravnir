"""Rules for Linux persistence text files: systemd units and SSH authorized_keys. Deterministic and hedged: configuration a host would apply if the
file is in an active location, not proof it was loaded or used."""
from __future__ import annotations

import re

from .results import EvidenceRef, Result

HIGH = ("reverse_shell", "encoded_payload", "download_and_execute", "anti_forensics")
MED = ("privilege_or_account_change", "defense_evasion")
WRITABLE = re.compile(r"^(/tmp/|/var/tmp/|/dev/shm/|/run/shm/|/home/[^/]+/\.[^/]+/|/root/\.[^/]+/|/var/www/)")
INTERP = re.compile(r"(^|/)(sh|bash|dash|zsh|python[0-9.]*|perl|ruby|php|node)$")
NORMAL_HOME = ("/usr/", "/bin/", "/sbin/", "/lib/", "/opt/", "/snap/", "/etc/", "/usr/local/")
WEAK_RSA = 2048


def run_unit(r: Result, a: dict, ev: str, sha: str) -> None:
    whole = [EvidenceRef(ev, sha)]
    st = a["settings"]
    when = ", ".join(f"{k.split('.')[1]}={v}" for k, v in st.items() if k.startswith("Timer.On"))
    r.observation(f"systemd {a['kind']} unit with {len(a['execs'])} Exec line(s)" + (f"; schedule: {when}" if when else "")
                  + (f"; WantedBy={st['Install.WantedBy']}" if "Install.WantedBy" in st else ""), basis=whole,
                  data={"artifact": "systemd_unit", "kind": a["kind"], "settings": st, "commands": [e["command"][:200] for e in a["execs"][:10]]})
    seen = set()
    for e in a["execs"]:
        loc = [EvidenceRef(ev, sha, f"line {e['line']}")]
        prog = e["program"] or ""
        if prog and WRITABLE.match(prog) and ("w", prog) not in seen:
            seen.add(("w", prog))
            r.finding(f"systemd unit runs a program from a writable or hidden location: {prog}", basis=loc, severity="medium", confidence=0.6,
                      detail=f"{e['key']} at line {e['line']} (run as {st.get('Service.User', 'root (default)')}). Packaged services run from /usr, /opt or /lib; "
                             "malware and ad-hoc scripts often run from /tmp, /dev/shm or hidden folders.",
                      data={"rule": "unit_writable_program", "program": prog, "key": e["key"], "user": st.get("Service.User")})
        if INTERP.search(prog) and re.search(r"\s-(c|e)\s", " " + e["command"] + " ") and ("i", e["line"]) not in seen:
            seen.add(("i", e["line"]))
            r.finding(f"systemd unit runs inline interpreter code ({prog.rsplit('/', 1)[-1]} -c/-e)", basis=loc, severity="medium", confidence=0.55,
                      detail=f"{e['key']} (redacted): {e['command'][:300]}. Inline code avoids a script file; configuration tools also do this.",
                      data={"rule": "unit_inline_interpreter", "program": prog})
        for c in e["classes"]:
            if ("c", c) in seen:
                continue
            seen.add(("c", c))
            r.finding(f"systemd unit command matches '{c}'", basis=loc, severity="high" if c in HIGH else "medium" if c in MED else "low", confidence=0.7,
                      detail=f"{e['key']} (redacted): {e['command'][:300]}. Pattern match on the unit's command; it does not show the unit was enabled or ran.",
                      data={"rule": "unit_command_pattern", "class": c, "ips": e["ips"]})
    if a["kind"] == "service" and st.get("Service.Restart") in ("always", "on-failure") and any(
            ("w", (e["program"] or "")) in seen for e in a["execs"]):
        r.warnings.append("The unit restarts itself (Restart=" + st["Service.Restart"] + ") and runs from a writable location")
    r.warnings.append("A unit file shows what systemd would start if it sits in a unit directory (/etc/systemd/system, ~/.config/systemd/user, ...) and is enabled; "
                      "it holds no times of creation or installation")


def run_keys(r: Result, a: dict, ev: str, sha: str) -> None:
    ks = a["entries"]
    r.observation(f"authorized_keys: {len(ks)} key(s): " + "; ".join(f"{k['type']} {k['fingerprint']}" + (f" ({k['comment']})" if k["comment"] else "") for k in ks[:8]),
                  basis=[EvidenceRef(ev, sha)], data={"artifact": "authorized_keys", "keys": [{k2: k[k2] for k2 in ("line", "type", "bits", "fingerprint", "comment")}
                                                                                              for k in ks[:100]]})
    for k in ks:
        loc = [EvidenceRef(ev, sha, f"line {k['line']}")]
        cmd = next((o["value"] for o in k["options"] if o["name"] == "command"), None)
        for c in k["forced_classes"]:
            r.finding(f"authorized_keys forced command matches '{c}' ({k['fingerprint']})", basis=loc, severity="high" if c in HIGH else "medium", confidence=0.7,
                      detail=f"command= option (redacted): {cmd}. A forced command runs instead of the login shell for that key; backup and deployment keys use it legitimately.",
                      data={"rule": "authkeys_forced_command_pattern", "class": c, "fingerprint": k["fingerprint"], "ips": k["forced_ips"]})
        if k["forced_raw_writable"]:
            r.finding(f"authorized_keys forced command runs from a writable location ({k['fingerprint']})", basis=loc, severity="medium", confidence=0.6,
                      detail=f"command= option (redacted): {cmd}. Programs under /tmp, /var/tmp or /dev/shm are not where administrators keep deployment tools.",
                      data={"rule": "authkeys_forced_command_writable", "fingerprint": k["fingerprint"]})
        env = [o["value"] for o in k["options"] if o["name"] == "environment"]
        if env:
            r.finding(f"authorized_keys key sets environment variable(s) {', '.join(env)} ({k['fingerprint']})", basis=loc, severity="medium", confidence=0.5,
                      detail="The environment= option is ignored by default (PermitUserEnvironment no); it is used to inject LD_PRELOAD-style variables when that is enabled.",
                      data={"rule": "authkeys_environment_option", "variables": env, "fingerprint": k["fingerprint"]})
        if k["type"] == "ssh-dss" or (k["bits"] and k["bits"] < WEAK_RSA):
            r.finding(f"authorized_keys holds a weak key: {k['type']}{' ' + str(k['bits']) + ' bits' if k['bits'] else ''} ({k['fingerprint']})", basis=loc,
                      severity="low", confidence=0.8, detail="DSA keys and RSA keys under 2048 bits are deprecated or refused by current OpenSSH; a key like this is old or deliberately left behind.",
                      data={"rule": "authkeys_weak_key", "type": k["type"], "bits": k["bits"], "fingerprint": k["fingerprint"]})
    dup = {}
    for k in ks:
        dup.setdefault(k["fingerprint"], []).append(k["line"])
    for fp, lines in dup.items():
        if len(lines) > 1:
            r.finding(f"authorized_keys lists the same key {len(lines)} times ({fp})", basis=[EvidenceRef(ev, sha, f"lines {lines[0]}-{lines[-1]}")], severity="low",
                      confidence=0.9, detail="Duplicate entries are harmless but suggest the file was appended to by a script.", data={"rule": "authkeys_duplicate_key", "fingerprint": fp, "lines": lines[:20]})
    r.warnings.append("authorized_keys shows who could log in with these keys if the file is in an account's ~/.ssh; it does not show that a key was used, when it was added, or "
                      "who owns it; key material is never returned (fingerprints only)")
