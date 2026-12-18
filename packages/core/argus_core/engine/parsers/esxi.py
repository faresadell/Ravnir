"""VMware ESXi host logs (shell.log, hostd.log, vmkernel.log, auth.log, vobd.log, vpxa.log, syslog.log, or a syslog stream of them), read as text.

Layouts (as plaso's ESXi parser documents them):
  2024-12-12T01:44:43.728Z shell[71435]: [root]: ls -la
  2024-03-12T07:48:40.079Z In(182) vmkernel: cpu21:2099003)message
  2021-01-04T16:02:17.168Z info hostd[526501] [Originator@6876 sub=Libs user=root] message
  <166>2019-05-21T19:27:32.479Z esxi.example Hostd: info hostd[111111] message
  [2008-05-07 09:50:04.857 'SOAP' 2260 trivia] message           (old hostd/vpxa; host local time, no zone)
A line that matches none of them continues the previous entry. Only lines naming a known ESXi component count as ESXi."""
from __future__ import annotations

import re
from typing import Optional

from .linuxart import classify_cmd, ips_in, redact

MAX_LINES = 400_000
MAX_MSG = 4096
COMPONENTS = ("shell", "vmkernel", "vmkwarning", "hostd", "hostd-probe", "vpxa", "vobd", "auth", "esxcli", "rhttpproxy", "sshd", "dcui", "fdm", "vmauthd",
              "sfcb", "sfcb-vmware_base", "crond", "syslog", "vmkdevmgr", "jumpstart", "esxupdate", "lacp", "hostprofiletrace", "localcli", "vmsyslogd",
              "settingsd", "envoy", "vpxa-worker", "sdrsinjector", "storagerm", "usbarbitrator", "configstorecli", "osfsd", "watchdog")
GENERIC = ("sshd", "crond", "syslog", "auth", "watchdog")
_COMP = "|".join(re.escape(c) for c in sorted(COMPONENTS, key=len, reverse=True))
_TS = r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z)"
_PRI = r"(?:<(\d{1,3})>)?"
_A = re.compile(rf"^{_PRI}{_TS} (?:(\S{{1,255}}) (?:[A-Za-z][\w.-]{{0,40}}): )?(?:([A-Z][a-z]\(\d{{1,3}}\)|verbose|info|warning|error|trivia|debug|critical|notice|alert|In|Wa|Er|Db) )?({_COMP})(?:\[(\d{{1,10}})\])?:? ?(.{{0,65536}})$", re.I)
_OLD = re.compile(rf"^\[(\d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d{{1,6}})?) '([^']{{1,64}})' (\d{{1,10}}) ([a-z]{{2,12}})\] ?(.{{0,65536}})$")
_SHELL = re.compile(r"^\[([^\]]{1,64})\]: (.*)$")
_USER = re.compile(r"\buser=([^\s\]]{1,64})")
_LOGIN = re.compile(r"(?:Accepted (?:password|keyboard-interactive/pam|publickey) for (?:user )?(\S{1,64}) from (\S{1,64})|"
                    r"Session opened for (?:user )?'?(\S{1,64}?)'?(?: on \S+)?(?: from (\S{1,64}))?$|"
                    r"User '?(\S{1,64}?)'?@(\S{1,64}) logged in)", re.I)
_LOGIN_FAIL = re.compile(r"(?:Failed (?:password|keyboard-interactive/pam) for (?:invalid user |user )?(\S{1,64}) from (\S{1,64})|"
                         r"Rejected password for user (\S{1,64}) from (\S{1,64})|Cannot login (\S{1,64})@(\S{1,64}))", re.I)
_SSH_ON = re.compile(r"(?:SSH access (?:has been )?enabled|ESXi Shell (?:access )?(?:has been )?enabled|TSM-SSH.*(?:started|running)|"
                     r"Service TSM-SSH (?:is )?(?:started|running)|SSH login enabled)", re.I)


def _lines(head: bytes) -> list:
    ls = head.decode("utf-8", "replace").split("\n")
    if len(head) >= 2048 and len(ls) > 1:
        ls = ls[:-1]
    return [x.rstrip("\r") for x in ls if x.strip()]


def _match(line: str):
    m = _A.match(line)
    if m:
        pri, ts, host, sev, comp, pid, msg = m.groups()
        return {"time": ts, "time_zone": "UTC", "priority": int(pri) if pri else None, "host": host, "severity": sev, "component": comp.lower(),
                "pid": int(pid) if pid else None, "message": msg}
    m = _OLD.match(line)
    if m:
        ts, comp, pid, sev, msg = m.groups()
        return {"time": ts.replace(" ", "T"), "time_zone": "none", "priority": None, "host": None, "severity": sev, "component": comp,
                "pid": int(pid), "message": msg}
    return None


def detect(head: bytes) -> Optional[tuple]:
    if not head or b"\x00" in head[:512]:
        return None
    ls = _lines(head)[:10]
    hits = [m for m in (_match(x) for x in ls) if m]
    good = len(hits)
    if not any(m["component"] not in GENERIC for m in hits):           # sshd/crond/syslog lines alone are not evidence of ESXi
        return None
    if good >= 2 or (good == 1 and len(ls) <= 2):
        return ("esxi_log", "esxi_log_lines", "VMware ESXi log: ISO-8601 UTC lines naming an ESXi component (shell, hostd, vmkernel, vpxa, vobd, auth, ...), "
                                               "or old '[date 'Component' pid level]' hostd lines")
    return None


def parse(text: str) -> dict:
    entries, unmatched, by = [], 0, {}
    lines = text.split("\n")
    for n, raw in enumerate(lines[:MAX_LINES], 1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        e = _match(line)
        if e is None:
            if entries and len(entries[-1]["message"]) < MAX_MSG:
                entries[-1]["message"] = (entries[-1]["message"] + "\n" + line)[:MAX_MSG]
                entries[-1]["lines"] += 1
            else:
                unmatched += 1
            continue
        e["line"], e["lines"] = n, 1
        e["message"] = e["message"][:MAX_MSG]
        entries.append(e)
    for e in entries:
        c, msg = e["component"], e["message"]
        by[c] = by.get(c, 0) + 1
        e["kind"], e["user"], e["ip"], e["command"], e["classes"], e["ips"] = "message", None, None, None, [], []
        u = _USER.search(msg)
        if u:
            e["user"] = u.group(1)
        if c == "shell":
            s = _SHELL.match(msg)
            if s:
                e["kind"], e["user"] = "shell_command", s.group(1)
                raw_cmd = s.group(2)
                e["classes"], e["ips"] = classify_cmd(raw_cmd[:8192]), ips_in(raw_cmd[:8192])
                e["esxi_classes"] = esxi_classes(raw_cmd)
                e["command"] = redact(raw_cmd, 300)
        elif c in ("esxcli", "localcli") and msg.strip():
            raw_cmd = msg if msg.lstrip().startswith(("esxcli", "localcli")) else f"{c} {msg}"
            e["kind"], e["esxi_classes"] = "esxcli_command", esxi_classes(raw_cmd)
            e["classes"], e["ips"], e["command"] = classify_cmd(raw_cmd[:8192]), ips_in(raw_cmd[:8192]), redact(raw_cmd, 300)
        if e["kind"] == "message":
            lf = _LOGIN_FAIL.search(msg)
            lo = None if lf else _LOGIN.search(msg)
            if lf:
                g = [x for x in lf.groups() if x is not None]
                e["kind"], e["user"], e["ip"] = "login_failure", g[0], g[1] if len(g) > 1 else None
            elif lo:
                g = lo.groups()
                user = g[0] or g[2] or g[4]
                ip = g[1] or g[3] or g[5]
                e["kind"], e["user"], e["ip"] = "login", user, ip
            elif _SSH_ON.search(msg):
                e["kind"] = "ssh_enabled"
        e.setdefault("esxi_classes", [])
        e["message"] = "\n".join(redact(x, 600) for x in e["message"].split("\n")[:20])[:2000]
    return {"entries": entries, "by_component": by, "unmatched_lines": unmatched, "truncated": len(lines) > MAX_LINES}


# ESXi tradecraft seen in hypervisor ransomware and intrusion reports (ESXiArgs, Akira, Black Basta, Royal, UNC3886): command text patterns.
ESXI_PATTERNS = (
    ("vm_stop", re.compile(r"vim-cmd\s+vmsvc/power\.(?:off|shutdown|suspend)|esxcli\s+(?:--\S+\s+)*vm\s+process\s+kill|vmdumper\s+-k|kill\s+-9\s+\$?\(?.*vmx", re.I)),
    ("defense_evasion", re.compile(r"execInstalledOnly|esxcli\s+(?:--\S+\s+)*network\s+firewall\s+(?:set\s+.*--enabled\s+(?:false|0)|unload)|"
                                   r"software\s+acceptance\s+set\s+.*(?:CommunitySupported|PartnerSupported)|vib\s+install\b.*(?:--no-sig-check|-f\b|--force)|"
                                   r"/etc/init\.d/(?:SSH|ESXShell|hostd)\s|vim-cmd\s+hostsvc/(?:enable_ssh|enable_esx_shell|start_ssh|start_esx_shell)", re.I)),
    ("log_tampering", re.compile(r"(?:rm|shred|truncate)\s+(?:-\S+\s+)*\S*(?:/var/log|/scratch/log|/var/run/log)\b|>\s*/var/(?:run/)?log/|"
                                 r"esxcli\s+(?:--\S+\s+)*system\s+syslog\s+config\s+set|esxcli\s+(?:--\S+\s+)*system\s+coredump", re.I)),
    ("persistence", re.compile(r"/etc/rc\.local\.d/local\.sh|esxcli\s+(?:--\S+\s+)*system\s+account\s+(?:add|set)|esxcli\s+(?:--\S+\s+)*system\s+permission\s+set|"
                               r"/var/spool/cron/crontabs|/etc/ssh/keys-\S+/authorized_keys|/bin/hostd-probe|/usr/lib/vmware/.*\.sh", re.I)),
    ("payload_on_datastore", re.compile(r"^\s*(?:nohup\s+|(?:/bin/)?(?:ba)?sh\s+)?(?:/tmp/|/scratch/|/vmfs/volumes/)\S+|(?:chmod\s+\+?x|\./)\S*(?:/tmp/|/vmfs/volumes/|/scratch/)|"
                                        r"(?:wget|curl)\s+.*(?:/tmp/|/vmfs/volumes/|/scratch/)|openssl\s+.*\.vmdk|\.(?:vmdk|vmx|vmsn|nvram)\s*(?:\.\w{2,8})?\s*$.*encrypt", re.I)),
    ("recon", re.compile(r"vim-cmd\s+vmsvc/getallvms|esxcli\s+(?:--\S+\s+)*(?:vm\s+process\s+list|storage\s+filesystem\s+list|system\s+version\s+get|"
                         r"network\s+ip\s+interface\s+ipv4\s+get)|esxcfg-(?:info|nics|scsidevs)", re.I)),
)


def esxi_classes(cmd: str) -> list:
    c = cmd[:8192]
    return [name for name, rx in ESXI_PATTERNS if rx.search(c)]
