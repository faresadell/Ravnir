"""macOS network logs, read as text: the Wi-Fi log (/var/log/wifi.log, written by airportd and the Wi-Fi driver) and the application firewall log
(/var/log/appfirewall.log, written by socketfilterfw).

  wifi.log:         Thu Nov 14 21:52:09.883 <airportd[88]> _processSystemPSKAssoc: No password for network <CWNetwork: 0x...> [ssid=AndroidAP, bssid=..., security=WPA2 Personal, ...]
  appfirewall.log:  Nov  2 04:07:35 host socketfilterfw[112] <Info>: Dropbox: Allow TCP LISTEN  (in:0 out:1)

Both carry host local time with no year and no zone (wifi.log also a weekday), so times are kept as written ("Mmm dd hh:mm:ss") and nothing goes on the
UTC timeline. Only the message shapes below are interpreted; other lines are counted and kept as text."""
from __future__ import annotations

import re
from typing import Optional

MAX_LINES = 400_000
MAX_MSG = 4096
_WIFI = re.compile(r"^(?:(Mon|Tue|Wed|Thu|Fri|Sat|Sun) )?(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ([ \d]\d) (\d\d:\d\d:\d\d(?:\.\d{1,6})?) "
                   r"(?:<([^>\[]{1,64})(?:\[(\d{1,10})\])?> ?|(?=\*\*\*))(.{0,16384})$")
_SYSLOG = re.compile(r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ([ \d]\d) (\d\d:\d\d:\d\d) (\S{1,255}) ([\w.\-]{1,64})(?:\[(\d{1,10})\])?(?: <(\w{1,16})>)?: ?(.{0,16384})$")
_REPEAT = re.compile(r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ([ \d]\d) (\d\d:\d\d:\d\d) --- last message repeated (\d{1,9}) times? ---$")
# socketfilterfw verdicts. The first shape is the one plaso's sample and Apple's logs use for per-application decisions; stealth-mode and deny wording
# is matched loosely (see the rules module) because it varies across macOS releases.
_FW_APP = re.compile(r"^(.{1,256}?): (Allow|Deny|Block) (TCP|UDP|ICMP|\w{1,10}) (LISTEN|CONNECT|ACCEPT|\w{1,16})\s+\(in:(\d{1,9}) out:(\d{1,9})\)\s*$")
_FW_STEALTH = re.compile(r"^Stealth Mode connection attempt to (TCP|UDP|ICMP) ([0-9A-Fa-f:.]{2,64}?)(?::(\d{1,5}))? from ([0-9A-Fa-f:.]{2,64}?)(?::(\d{1,5}))?\s*$")
_FW_DENY = re.compile(r"^Deny (.{1,256}?) (?:data in|connecting) from ([0-9A-Fa-f:.]{2,64}?)(?::(\d{1,5}))? to port (\d{1,5}) proto=(\d{1,3})\s*$")
_CWNET = re.compile(r"\[ssid=(.{0,64}?), bssid=([0-9A-Fa-f:]{0,17}|\(null\)), security=([^,\]]{0,40}),")
_ASSOC = re.compile(r"(?:Already associated to|Associated to|Joined|Successfully joined|Auto-joined|Attempting to join) [\u201c\"'](.{1,64}?)[\u201d\"']")


def _wifi_ok(line: str):
    m = _WIFI.match(line)
    if not m:
        return None
    if m.group(5) is None and not m.group(7).startswith("***"):
        return None
    return m


def detect(head: bytes) -> Optional[tuple]:
    if not head or b"\x00" in head[:512]:
        return None
    ls = [x.rstrip("\r") for x in head.decode("utf-8", "replace").split("\n")[:12] if x.strip()]
    if len(head) >= 2048 and len(ls) > 1:
        ls = ls[:-1]
    fw = sum(1 for x in ls if (m := _SYSLOG.match(x)) and m.group(5) == "socketfilterfw")
    if fw and fw >= max(1, len(ls) // 2):
        return ("macos_appfirewall_log", "socketfilterfw_lines", "macOS application firewall log: syslog lines written by socketfilterfw")
    wifi = [x for x in ls if _wifi_ok(x)]
    if len(wifi) >= 2 and len(wifi) >= len(ls) // 2 and any(w for w in wifi if re.search(r"<(?:airportd|kernel|airport\w*|wifid|WiFi\w*)[\[>]|\*\*\*Starting Up\*\*\*", w)):
        return ("macos_wifi_log", "wifi_log_lines", "macOS Wi-Fi log: 'Www Mmm dd hh:mm:ss.mmm <process[pid]> message' lines from airportd or the Wi-Fi driver")
    return None


def _lines(text: str):
    lines = text.split("\n")
    return lines[:MAX_LINES], len(lines) > MAX_LINES


def parse_wifi(text: str) -> dict:
    events, unmatched, networks, assoc = [], 0, {}, []
    lines, trunc = _lines(text)
    for n, raw in enumerate(lines, 1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        m = _wifi_ok(line)
        if not m:
            unmatched += 1
            continue
        _wd, mon, day, tm, proc, pid, msg = m.groups()
        t = f"{mon} {int(day):02d} {tm}"
        msg = msg[:MAX_MSG]
        events.append({"line": n, "time_local": t, "process": proc, "pid": int(pid) if pid else None, "message": msg})
        for c in _CWNET.finditer(msg):
            ssid, bssid, sec = c.group(1), c.group(2), c.group(3).strip()
            k = (ssid, bssid)
            if k not in networks and len(networks) < 1000:
                networks[k] = {"ssid": ssid, "bssid": None if bssid in ("", "(null)") else bssid.lower(), "security": sec, "first_line": n, "first": t, "last": t, "seen": 0}
            if k in networks:
                networks[k]["last"] = t
                networks[k]["seen"] += 1
        a = _ASSOC.search(msg)
        if a and len(assoc) < 20000:
            assoc.append({"line": n, "time_local": t, "ssid": a.group(1)})
    return {"format": "wifi", "events": events, "networks": list(networks.values()), "associations": assoc, "unmatched_lines": unmatched, "truncated": trunc}


def parse_appfirewall(text: str) -> dict:
    events, unmatched = [], 0
    lines, trunc = _lines(text)
    for n, raw in enumerate(lines, 1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        rp = _REPEAT.match(line)
        if rp:
            if events:
                events[-1]["repeated"] = events[-1].get("repeated", 0) + int(rp.group(4))
            continue
        m = _SYSLOG.match(line)
        if not m:
            unmatched += 1
            continue
        mon, day, tm, host, proc, pid, level, msg = m.groups()
        e = {"line": n, "time_local": f"{mon} {int(day):02d} {tm}", "host": host, "process": proc, "pid": int(pid) if pid else None,
             "level": level, "message": msg[:MAX_MSG], "kind": "other"}
        if (a := _FW_APP.match(msg)):
            e.update(kind="app", app=a.group(1).strip(), action=a.group(2).lower(), proto=a.group(3), op=a.group(4), conn_in=int(a.group(5)), conn_out=int(a.group(6)))
        elif (s := _FW_STEALTH.match(msg)):
            e.update(kind="stealth", proto=s.group(1), dst=s.group(2), dst_port=int(s.group(3)) if s.group(3) else None, src=s.group(4),
                     src_port=int(s.group(5)) if s.group(5) else None)
        elif (d := _FW_DENY.match(msg)):
            e.update(kind="deny", app=d.group(1).strip(), src=d.group(2), src_port=int(d.group(3)) if d.group(3) else None, dst_port=int(d.group(4)),
                     proto={"6": "TCP", "17": "UDP", "1": "ICMP"}.get(d.group(5), d.group(5)))
        events.append(e)
    return {"format": "appfirewall", "events": events, "unmatched_lines": unmatched, "truncated": trunc}
