"""Web server access logs: Apache/Nginx Common and Combined Log Format, and Microsoft IIS W3C extended logs. PURE: text in, dicts out.

Recognised per line from the documented layouts (never from a file name):
  clf       host ident user [dd/Mon/yyyy:HH:MM:SS +zzzz] "METHOD target PROTO" status bytes ["referer" "user-agent"]
            The bracketed time carries its own UTC offset, so it is converted to UTC.
  iis_w3c   '#Fields:' directive naming the columns, then space-separated values ('-' empty, '+' for spaces in the user agent).
            IIS writes date and time in UTC in W3C logs; a log written with local time cannot be told apart and would be shifted.
  aws_elb   AWS Elastic Load Balancing access logs: Application Load Balancer ('type time elb client:port target:port ... "request" "user-agent" ...'),
            Classic Load Balancer (the same without the type), and Network Load Balancer TLS lines ('tls 2.0 time elb listener client:port ...').
            Times are UTC ('Z'). The request target is an absolute URL; its scheme and host are dropped like a query string. TCP entries ('- - -')
            and NLB TLS lines carry no HTTP request: they are counted as connections, not requests.
  httperr   Windows HTTP.sys error log (httperr*.log: '#Software: Microsoft HTTP API 2.0' and a '#Fields:' header with s-reason). Times are UTC by format.
            Rows with a URI are requests HTTP.sys rejected (its own status and reason); rows without one (idle timeouts, connection drops, bad verbs)
            are counted per reason and client as rejected connections, not requests. A '%zone' on an IPv6 address is kept as written.
  atlassian_access  Confluence and Jira access logs ('[dd/Mon/yyyy:HH:MM:SS +zzzz] [forwarded-for] user thread client METHOD target PROTO status Nms bytes
            referer user-agent'); the bracketed time carries its UTC offset. With a forwarded-for address it is used as the client, like an X-Forwarded-For list.
  bitbucket_access  Bitbucket access logs ('client | protocol | request id | user | yyyy-mm-dd HH:MM:SS,mmm | "action" | "referer" "agent" | status | read |
            written | labels | ms | session |'). Times have no zone: kept as written ('time_local'), never put on the UTC timeline. 'i@' records (request
            start, written again as 'o@' when the answer goes out) and gRPC mesh records are counted, not treated as requests.
Atlassian exploitation indicators ('atl': OGNL expressions, setup and restore endpoints, WEB-INF reads, the Bitbucket archive argument injection, plugin
uploads, user creation) are computed on the full decoded target for every format, because Confluence, Jira and Bitbucket often sit behind another web server.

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
                                r"'\s{0,5}(?:x?or|and)\s{1,5}[\w@'*()+-]{1,20}\s{0,5}(?:=|!=|like\b)|'\s{0,3}xor\s{0,3}\(|\(\s{0,3}select\s{1,5}[\w*@]|\bor\s{1,5}1\s{0,3}=\s{0,3}1\b"
                                r"|extractvalue\(|updatexml\(|@@version|xp_cmdshell"),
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


_ELB = re.compile(r'^(?:(https?|h2|grpcs?|wss?) )?(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d{1,9})?Z (\S{1,255}) (\S{1,128}) (\S{1,128}) '
                  r'(-?[\d.]{1,20}) (-?[\d.]{1,20}) (-?[\d.]{1,20}) (\d{3}|-) (\d{3}|-) (-?\d{1,20}|-) (-?\d{1,20}|-) ' + _Q + ' ' + _Q + r' (\S{1,128}) (\S{1,64})(?: (.{0,8192}))?$')
_NLB = re.compile(r'^tls (\d\.\d) (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}) (\S{1,255}) (\S{1,64}) (\S{1,128}) (\S{1,128}) (\d{1,20}|-) (\d{1,20}|-) (\d{1,20}|-) (\d{1,20}|-) ')
_ABS = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]{0,20}://[^/?#\s]{1,255}")


_ATL = re.compile(r'^\[(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})\] (?:(\S{1,255}) )?(\S{1,255}) (\S{1,255}) (\S{1,255}) '
                  r'([A-Z][A-Z_-]{1,30}) (\S{1,8192}) (HTTP/\d(?:\.\d)?) (\d{3}|-) (\d{1,10})ms (\d{1,20}|-)(?: (\S{1,2048}))?(?: (.{1,2048}))?$')
_BB = re.compile(r"^(\S{1,600}) \| (https?|ssh|grpcs?) \| (\S{1,64}) \| (.{1,8192})$")
_BB_TIME = re.compile(r"^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}),(\d{3})$")
_BB_RU = re.compile(r'^"((?:[^"\\]|\\.){0,2048})" "((?:[^"\\]|\\.){0,2048})"$')
_BB_SSH = re.compile(r"^SSH - (git-[a-z-]{3,20}) '([^']{1,1024})'")
# Atlassian exploitation indicators, on the lower-cased, twice-decoded target (method where noted). Bounded, no nested quantifiers.
ATL = {
    "ognl_injection": re.compile(r"\$\{[^}]{0,300}(?:@java\.lang|runtime|processbuilder|\.exec\(|#_memberaccess|@org\.apache|ognl)|#\{[^}]{0,300}\[\s{0,3}[\"']class"
                                 r"|\\u0027\s{0,3}\+\s{0,3}#?\{|%\{\s{0,5}\(?#"),
    "setup_reentry": re.compile(r"/setup/(?:setupadministrator|finishsetup|setupdbchoice|setuplicense|setupcluster)[a-z-]{0,20}\.action|bootstrapstatusprovider\.applicationconfig\.setupcomplete"),
    "setup_restore": re.compile(r"/json/setup-restore(?:-local|-progress)?\.action"),
    "webinf_access": re.compile(r"(?:^|/|;)(?:web-inf|meta-inf)/"),
    "bitbucket_archive_injection": re.compile(r"/rest/api/(?:latest|1\.0)/projects/[^/]{1,100}/repos/[^/]{1,100}/archive\b[^\n]{0,4096}(?:\x00|--exec|--remote|--upload-pack)"),
}
_ATL_POST = {
    "plugin_upload": re.compile(r"/rest/plugins/1\.0/?(?:\?|$)"),
    "user_created": re.compile(r"/rest/api/2/user/?(?:\?|$)|/admin/users/docreateuser\.action|/rest/api/1\.0/admin/users/?(?:\?|$)|/secure/admin/user/adduser\.jspa"),
}
_GIT_REPO = re.compile(r"/(?:scm|git)/([^/?]{1,100}/[^/?]{1,100}?)(?:\.git)?/(?:git-upload-pack|info/refs)")


def atl_of(method: Optional[str], target: str) -> list:
    t = _decode(target)
    out = [k for k, rx in ATL.items() if rx.search(t)]
    if method == "POST":
        out += [k for k, rx in _ATL_POST.items() if rx.search(t)]
    return out


def _hostport(v: str) -> tuple:
    if v in ("-", ""):
        return None, None
    m = re.match(r"^\[?([0-9A-Fa-f:.]{2,64}?)\]?:(\d{1,5})$", v)
    return (m.group(1), int(m.group(2))) if m else (v, None)


def _elb_extra(rest: str) -> dict:
    """The ALB fields after ssl_protocol: target group, "trace", "domain", "cert", priority, request time, "actions", "redirect", "error_reason", ..."""
    q = re.findall(r'"((?:[^"\\]|\\.){0,2048})"', rest or "")
    return {"domain": (q[1] if len(q) > 1 and q[1] != "-" else None), "actions": (q[3] if len(q) > 3 and q[3] != "-" else None),
            "error_reason": (q[5] if len(q) > 5 and q[5] != "-" else None)}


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
            "classes": classes_of(target, ua, ref if ref != "-" else ""), "script": bool(SCRIPT.search(path)), "malformed": method is None,
            "atl": atl_of(method, target)}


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
    if len(s) > MAX_LINE:
        return None
    if CLF.match(s):
        return "clf"
    if _ELB.match(s) or _NLB.match(s):
        return "aws_elb"
    if _ATL.match(s):
        return "atlassian_access"
    if _BB.match(s) and _bb(s, 0) is not None:
        return "bitbucket_access"
    return None


def _bb(s: str, line: int):
    """One Bitbucket access-log line: an event dict, the string 'connection' / 'inbound' for counted non-request records, or None if it is not one."""
    f = s.rstrip().rstrip("|").rstrip().split(" | ")
    if len(f) < 8 or f[1] not in ("http", "https", "ssh", "grpc", "grpcs"):
        return None
    ti = next((i for i in (4, 5) if i < len(f) and _BB_TIME.match(f[i])), None)
    if ti is None:
        return None
    if f[1].startswith("grpc"):
        return "connection"
    if f[2].startswith("i@"):
        return "inbound"
    if len(f) < ti + 5:
        return None
    m = _BB_TIME.match(f[ti])
    action = f[ti + 1].strip('"')
    ru = _BB_RU.match(f[ti + 2])
    ref, ua = (_unescape(ru.group(1)), _unescape(ru.group(2))) if ru else ("", "")
    ssh = _BB_SSH.match(action)
    if ssh:
        method, target, proto = "SSH", ssh.group(2), None
    else:
        method, target, proto = _split_req(action)
    client = ", ".join(x for x in f[0].split(",") if x)
    ev = _ev("bitbucket_access", line, client, f[ti - 1], None, method, target, proto, _int(f[ti + 3]), _int(f[ti + 5]) if len(f) > ti + 5 else None, ref, ua)
    repo = _GIT_REPO.search(target) if not ssh else None
    ev |= {"time_local": f"{m.group(1)}T{m.group(2)}.{m.group(3)}", "request_id": f[2][:64], "transport": f[1],
           "labels": (f[ti + 6][:200] if len(f) > ti + 6 and f[ti + 6] != "-" else None),
           "git_op": ssh.group(1) if ssh else ("git-upload-pack" if repo else None),
           "repo": (ssh.group(2).strip("/").removesuffix(".git")[:200] if ssh else (repo.group(1)[:200] if repo else None))}
    return ev


def detect(head: bytes) -> bool:
    """At least two CLF, AWS ELB, Confluence/Jira or Bitbucket lines among the first lines, or an IIS/W3C '#Fields:' directive naming the request columns."""
    try:
        txt = head.decode("utf-8")
    except UnicodeDecodeError:
        txt = head.decode("latin-1")
    lines = [ln for ln in txt.splitlines()[:20] if ln.strip()]
    if any(ln.startswith("#Fields:") and ("cs-uri-stem" in ln or ("s-reason" in ln and "cs-uri" in ln.split())) and ("c-ip" in ln or "cs-method" in ln)
           for ln in lines[:8]):
        return True
    if not txt.endswith("\n"):
        lines = lines[:-1]                                        # the last line of the head may be cut
    kinds = [detect_line(ln) for ln in lines]
    n = sum(1 for k in kinds if k)
    if n == 1 and len(lines) == 1 and kinds[0] in ("aws_elb", "atlassian_access", "bitbucket_access"):
        return True                                               # a whole one-line file in one of the distinctive layouts
    return n >= 2


def parse(text: str) -> dict:
    out: list = []
    unmatched = 0
    fmt = None
    fields: Optional[list] = None
    header_date: Optional[str] = None
    truncated = False
    conns = 0
    inbound = 0
    rejected: dict = {}
    rejected_first: dict = {}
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
                fmt = fmt or ("httperr" if "s-reason" in fields else "iis_w3c")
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
            if "s-reason" in fields:                              # HTTP.sys error log
                reason = (row.get("s-reason") or "")[:64] or None
                method = row.get("cs-method") or None
                if not row.get("cs-uri") or (method and not re.fullmatch(r"[A-Z][A-Z_-]{1,30}", method)):
                    rk = (reason or "-", row.get("c-ip") or "")
                    rejected[rk] = rejected.get(rk, 0) + 1
                    rejected_first.setdefault(rk, i)
                    continue
                ev = _ev("httperr", i, row.get("c-ip") or "", "", time, method, row["cs-uri"], row.get("cs-version") or None, _int(row.get("sc-status", "")),
                         None, "", "")
                ev |= {"reason": reason, "server": row.get("s-ip") or None, "server_port": _int(row.get("s-port", "")), "app_pool": row.get("s-queuename") or None,
                       "transport": row.get("transport") or None}
                out.append(ev)
                continue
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
            e = _ELB.match(s)
            if e:
                fmt = fmt or "aws_elb"
                g = e.groups()
                req = _unescape(g[12])
                if req.strip() in ("- - -", ""):                   # TCP/SSL listener entry: a connection, not an HTTP request
                    conns += 1
                    continue
                method, target, proto = _split_req(req)
                target = _ABS.sub("", target) or "/"
                client, _ = _hostport(g[3])
                backend, _ = _hostport(g[4])
                sent = _int(g[11])
                ev = _ev("aws_elb", i, client or "", "-", f"{g[1]}Z", method, target, proto, _int(g[8]), sent, "", _unescape(g[13]))
                ev |= {"lb_name": g[2][:255], "backend": backend, "backend_status": _int(g[9]), "request_type": g[0]} | _elb_extra(g[16] or "")
                out.append(ev)
                continue
            if _NLB.match(s):
                fmt = fmt or "aws_elb"
                conns += 1
                continue
            a = _ATL.match(s)
            if a:
                fmt = fmt or "atlassian_access"
                g = a.groups()
                client = g[12] if not g[9] or g[9] == "-" else f"{g[9]}, {g[12]}"
                ev = _ev("atlassian_access", i, client, g[10], _clf_time(*g[0:9]), g[13], g[14], g[15], _int(g[16]), _int(g[18]), g[19] or "", g[20] or "")
                ev |= {"thread": g[11][:64], "duration_ms": int(g[17])}
                out.append(ev)
                continue
            if _BB.match(s):
                b = _bb(s, i)
                if b is not None:
                    fmt = fmt or "bitbucket_access"
                    if b == "connection":
                        conns += 1
                    elif b == "inbound":
                        inbound += 1
                    else:
                        out.append(b)
                    continue
            unmatched += 1
            continue
        fmt = fmt or "clf"
        g = m.groups()
        method, target, proto = _split_req(_unescape(g[12]))
        out.append(_ev("clf", i, g[0], g[2], _clf_time(*g[3:12]), method, target, proto, _int(g[13]), _int(g[14]),
                       _unescape(g[15]), _unescape(g[16])))
    if fmt is None and not out:
        raise ValueError("no web server access-log lines (Common/Combined Log Format, IIS W3C, HTTP.sys error log, AWS ELB, Confluence/Jira or Bitbucket) found")
    return {"format": "web_access", "log_format": fmt, "requests": out, "unmatched_lines": unmatched, "truncated": truncated, "connections": conns,
            "inbound_records": inbound, "rejected_connections": [{"reason": k[0], "client": k[1], "count": n, "first": rejected_first[k]}
                                                                 for k, n in sorted(rejected.items(), key=lambda kv: -kv[1])[:200]],
            "rejected_total": sum(rejected.values())}
