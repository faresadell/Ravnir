"""Web server access logs: Apache/Nginx Common and Combined Log Format, and Microsoft IIS W3C extended logs. PURE: text in, dicts out.

Recognised per line from the documented layouts (never from a file name):
  clf       host ident user [dd/Mon/yyyy:HH:MM:SS +zzzz] "METHOD target PROTO" status bytes ["referer" "user-agent"]
            The bracketed time carries its own UTC offset, so it is converted to UTC.
  iis_w3c   '#Fields:' directive naming the columns, then space-separated values ('-' empty, '+' for spaces in the user agent).
            IIS writes date and time in UTC in W3C logs; a log written with local time cannot be told apart and would be shifted.

What is returned per request: client address, authenticated user name, time, method, PATH WITHOUT its query string, whether a query was present,
status, bytes, the referer's host only, and the user agent (cut to 200 characters). Query strings are never returned (they carry tokens and session
ids); attack-pattern classes are computed on the decoded request target inside the parser and only the class NAMES leave it.
Lines that match no supported layout are COUNTED, never interpreted. Nothing is resolved, looked up or contacted."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import unquote

MAX_LINE = 16384
MAX_LINES = 2_000_000
_MON = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
_Q = r'"((?:[^"\\]|\\.){0,8192})"'                       # one quoted field; the two alternatives cannot both match a character (linear)
CLF = re.compile(r'^(\S{1,255}(?:, \S{1,255}){0,20}) (\S{1,255}) (\S{1,255}) \[(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})\] '
                 + _Q + r' (\d{3}|-) (\d{1,20}|-)(?: ' + _Q + ' ' + _Q + ')?')
SCRIPT = re.compile(r"\.(php\d?|phtml|phar|jsp|jspx|asp|aspx|ashx|asmx|cfm|cgi|pl)$", re.I)

# Attack-pattern classes, matched on the lower-cased, twice-URL-decoded target (and on user agent / referer where noted). Bounded, no nested quantifiers.
PATTERNS = {
    "sql_injection": re.compile(r"union[\s/*+]{1,20}(?:all[\s/*+]{1,20})?select\b|information_schema|\bsleep\(\s{0,5}\d|benchmark\(|waitfor\s{1,5}delay|"
                                r"'\s{0,5}(?:or|and)\s{1,5}[\w@']{1,20}\s{0,5}(?:=|like\b)|\bor\s{1,5}1\s{0,3}=\s{0,3}1\b|extractvalue\(|updatexml\(|@@version|xp_cmdshell"),
    "path_traversal": re.compile(r"\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|/proc/self/environ"),
    "command_injection": re.compile(r"[;|`]\s{0,5}(?:(?:id|whoami|uname|bash)\b|cat\s|wget\s|curl\s|nc\s|sh\s)|\$\((?:id|whoami|uname|curl|wget)|cmd\.exe|/bin/(?:ba)?sh\b|powershell(?:\.exe\b|\s{1,5}-[a-z])"
                                    r"|[?&](?:cmd|exec|command|execute)=(?:id|whoami|uname|ls|dir|cat|ipconfig|ifconfig|net\s|wget|curl)\b"),
    "xss": re.compile(r"<script|javascript:|onerror\s{0,5}=|onload\s{0,5}=|<svg[^>]{0,40}onload"),
    "jndi_lookup": re.compile(r"\$\{\s{0,5}(?:jndi|\$\{|lower:|upper:|env:|::-j)"),
    "shellshock": re.compile(r"\(\)\s{0,5}\{\s{0,5}:\s{0,5};\s{0,5}\}"),
    "sensitive_file_probe": re.compile(r"/\.env(?:$|\.)|/\.git/|wp-config\.php|/\.aws/|/\.ssh/|id_rsa|/server-status|phpinfo\.php|/\.htpasswd|web\.config$"),
}
HEADER_CLASSES = ("jndi_lookup", "shellshock")                # these are also looked for in the user agent and referer
SCANNERS = re.compile(r"\b(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|dirb|wpscan|nuclei|acunetix|nessus|openvas|wfuzz|ffuf|feroxbuster|"
                      r"hydra|whatweb|arachni|w3af|netsparker|joomscan|commix|xsstrike)\b", re.I)


def _decode(s: str) -> str:
    return unquote(unquote(s.replace("+", " "))).lower()


def classes_of(target: str, ua: str = "", ref: str = "") -> list:
    t = _decode(target)
    out = [k for k, rx in PATTERNS.items() if rx.search(t)]
    if ua or ref:
        h = (ua + " " + ref).lower()
        out += [k for k in HEADER_CLASSES if k not in out and PATTERNS[k].search(h)]
    return out


def _ref_host(ref: str) -> Optional[str]:
    if not ref or ref == "-":
        return None
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]{0,20}://([^/?#\s]{1,255})", ref)
    return m.group(1).lower() if m else None


def _ev(fmt, line, client, user, time, method, target, proto, status, size, ref, ua) -> dict:
    path, q, _ = target.partition("?")
    chain = [x for x in client.split(", ") if x]
    fwd = len(chain) > 1
    client = chain[0] if chain else client
    ua = ua if ua and ua != "-" else ""
    tool = SCANNERS.search(ua)
    return {"line": line, "format": fmt, "client": client, "forwarded_chain": chain[1:6] if fwd else None, "user": None if user in ("-", "") else user[:64], "time": time,
            "method": method, "path": path[:200], "query_present": bool(q), "protocol": proto, "status": status, "bytes": size,
            "referer_host": _ref_host(ref), "user_agent": ua[:200], "scanner": tool.group(1).lower() if tool else None,
            "classes": classes_of(target, ua, ref if ref != "-" else ""), "script": bool(SCRIPT.search(path)), "malformed": method is None}


def _int(v: str) -> Optional[int]:
    return int(v) if v and v.isdigit() else None


def _clf_time(d, mon, y, h, mi, s, sign, oh, om) -> Optional[str]:
    try:
        t = datetime(int(y), _MON[mon], int(d), int(h), int(mi), int(s), tzinfo=timezone.utc)
    except (KeyError, ValueError):
        return None
    off = timedelta(hours=int(oh), minutes=int(om))
    t = t - off if sign == "+" else t + off
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _split_req(req: str) -> tuple:
    p = req.split(" ")
    if len(p) == 3 and re.fullmatch(r"[A-Z]{2,15}", p[0]) and p[2].startswith("HTTP/"):
        return p[0], p[1], p[2]
    if len(p) == 2 and re.fullmatch(r"[A-Z]{2,15}", p[0]):     # HTTP/0.9 style
        return p[0], p[1], None
    return None, req, None                                        # junk on the port (TLS hello, binary probes): kept as malformed


def _unescape(s: Optional[str]) -> str:
    return (s or "").replace('\\"', '"').replace("\\\\", "\\")


def detect_line(s: str) -> Optional[str]:
    if len(s) <= MAX_LINE and CLF.match(s):
        return "clf"
    return None


def detect(head: bytes) -> bool:
    """At least two CLF lines among the first lines, or an IIS/W3C '#Fields:' directive naming the request columns."""
    try:
        txt = head.decode("utf-8")
    except UnicodeDecodeError:
        txt = head.decode("latin-1")
    lines = [ln for ln in txt.splitlines()[:20] if ln.strip()]
    if any(ln.startswith("#Fields:") and "cs-uri-stem" in ln and ("c-ip" in ln or "cs-method" in ln) for ln in lines[:8]):
        return True
    if not txt.endswith("\n"):
        lines = lines[:-1]                                        # the last line of the head may be cut
    n = sum(1 for ln in lines if detect_line(ln))
    return n >= 2


def parse(text: str) -> dict:
    out: list = []
    unmatched = 0
    fmt = None
    fields: Optional[list] = None
    header_date: Optional[str] = None
    truncated = False
    for i, ln in enumerate(text.splitlines(), 1):
        if i > MAX_LINES:
            truncated = True
            break
        s = ln.rstrip("\r")
        if not s.strip():
            continue
        if s.startswith("#"):
            if s.startswith("#Fields:"):
                fields = s[8:].split()
                fmt = fmt or "iis_w3c"
            elif s.startswith("#Date:"):
                m = re.match(r"#Date:\s*(\d{4}-\d{2}-\d{2})\s", s + " ")
                header_date = m.group(1) if m else None
            continue
        if len(s) > MAX_LINE:
            unmatched += 1
            continue
        if fields is not None:
            v = s.split()                                         # IIS separates with one space; some writers leave two around an empty field
            if len(v) != len(fields):
                unmatched += 1
                continue
            row = {k: ("" if x == "-" else x) for k, x in zip(fields, v)}
            time = None
            day = row.get("date") or ("date" not in fields and header_date) or ""   # no date column: the '#Date:' directive's day (plaso does the same)
            if day and row.get("time") and re.fullmatch(r"\d{4}-\d{2}-\d{2}", day) and re.fullmatch(r"\d{2}:\d{2}:\d{2}(?:\.\d+)?", row["time"]):
                time = f"{day}T{row['time'][:8]}Z"
            target = row.get("cs-uri-stem", "") + (("?" + row["cs-uri-query"]) if row.get("cs-uri-query") else "")
            method = row.get("cs-method") or None
            if not target or (method and not re.fullmatch(r"[A-Z][A-Z_-]{1,30}", method)):
                unmatched += 1
                continue
            out.append(_ev("iis_w3c", i, row.get("c-ip") or "", row.get("cs-username", ""), time, method, target, row.get("cs-version") or None,
                           _int(row.get("sc-status", "")), _int(row.get("sc-bytes", "")), row.get("cs(Referer)", ""),
                           row.get("cs(User-Agent)", "").replace("+", " ")))
            continue
        m = CLF.match(s)
        if not m:
            unmatched += 1
            continue
        fmt = fmt or "clf"
        g = m.groups()
        method, target, proto = _split_req(_unescape(g[12]))
        out.append(_ev("clf", i, g[0], g[2], _clf_time(*g[3:12]), method, target, proto, _int(g[13]), _int(g[14]),
                       _unescape(g[15]), _unescape(g[16])))
    if fmt is None and not out:
        raise ValueError("no web server access-log lines (Common/Combined Log Format or IIS W3C) found")
    return {"format": "web_access", "log_format": fmt, "requests": out, "unmatched_lines": unmatched, "truncated": truncated}
