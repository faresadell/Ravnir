"""PostgreSQL server logs in the default stderr layout (log_line_prefix '%m [%p] %q%u@%d '), read as text.

  2022-04-12 00:24:24.741 UTC [9158] postgres@postgres FATAL:  password authentication failed for user "postgres"
  2022-07-15 23:04:27 AEST [203851-1] user@databasename LOG:  could not receive data from client: Connection reset by peer
Indented lines continue the previous entry. Only UTC/GMT stamps are treated as UTC: zone abbreviations (AEST, CST, ...) are ambiguous and are
kept as written. Passwords in statements (PASSWORD '...', ENCRYPTED PASSWORD, md5/SCRAM verifiers) are redacted before anything is returned."""
from __future__ import annotations

import re
from typing import Optional

from .linuxart import redact

MAX_LINES = 400_000
MAX_MSG = 8192
SEVERITIES = ("DEBUG1", "DEBUG2", "DEBUG3", "DEBUG4", "DEBUG5", "DEBUG", "INFO", "NOTICE", "WARNING", "ERROR", "LOG", "FATAL", "PANIC", "DETAIL", "HINT",
              "STATEMENT", "CONTEXT", "QUERY", "LOCATION")
_SEV = "|".join(SEVERITIES)
_LINE = re.compile(rf"^(\d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d{{1,6}})?) ([A-Za-z][A-Za-z0-9+:-]{{0,9}}) \[(\d{{1,10}}(?:-\d{{1,10}})?)\] "
                   rf"(?:([^\s@]{{0,64}})@(\S{{0,64}}) )?({_SEV}):  ?(.{{0,65536}})$")
_PW = re.compile(r"((?:ENCRYPTED\s+|UNENCRYPTED\s+)?PASSWORD\s+)(?:E?'(?:[^'\\]|\\.|'')*'|\$(\w{0,16})\$.*?\$\2\$)", re.I | re.S)   # SQL passwords are literals
_VERIFIER = re.compile(r"\b(?:md5[0-9a-f]{32}|SCRAM-SHA-256\$[^\s']+)", re.I)
_CONN_RCV = re.compile(r"^connection received: host=(\S{1,128})(?: port=\d+)?")
_CONN_AUTH = re.compile(r"^connection authorized: user=(\S{1,64})(?: database=(\S{1,64}))?")
_AUTH_FAIL = re.compile(r"^(?:password|md5|scram|Ident|peer|LDAP|RADIUS|certificate|PAM|GSSAPI|SSPI) authentication failed for user \"([^\"]{0,64})\"", re.I)
_NO_HBA = re.compile(r"^no pg_hba\.conf entry for host \"([^\"]{1,128})\", user \"([^\"]{0,64})\"")
_STATEMENT = re.compile(r"^(?:statement: |duration: [\d.]+ ms\s+(?:statement|execute [^:]{0,64}): |execute [^:]{0,64}: )(.*)$", re.S)


def scrub(text: str) -> str:
    return _VERIFIER.sub("[REDACTED]", _PW.sub(lambda m: m.group(1) + "'[REDACTED]'", text))


def detect(head: bytes) -> Optional[tuple]:
    if not head or b"\x00" in head[:512]:
        return None
    ls = [x.rstrip("\r") for x in head.decode("utf-8", "replace").split("\n") if x.strip()]
    if len(head) >= 2048 and len(ls) > 1:
        ls = ls[:-1]
    ls = [x for x in ls[:12] if not x[:1].isspace()]
    good = sum(1 for x in ls if _LINE.match(x))
    if (good >= 2 or (good == 1 and len(ls) == 1)) and good * 5 >= len(ls) * 4:
        return ("postgresql_log", "postgresql_log_lines", "PostgreSQL server log: 'YYYY-MM-DD HH:MM:SS[.mmm] TZ [pid] [user@db] SEVERITY:  message' lines")
    return None


def parse(text: str) -> dict:
    entries, unmatched, host_by_pid = [], 0, {}
    lines = text.split("\n")
    for n, raw in enumerate(lines[:MAX_LINES], 1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        m = _LINE.match(line)
        if not m:
            if line[:1].isspace() and entries and len(entries[-1]["raw"]) < MAX_MSG:
                entries[-1]["raw"] = (entries[-1]["raw"] + "\n" + line)[:MAX_MSG]
            else:
                unmatched += 1
            continue
        ts, tz, pid, user, db, sev, msg = m.groups()
        utc = tz.upper() in ("UTC", "GMT", "Z", "UCT", "+00", "+0000", "+00:00")
        entries.append({"line": n, "time": ts.replace(" ", "T") + ("Z" if utc else ""), "time_zone": "UTC" if utc else tz, "pid": pid,
                        "user": user if user else None, "database": db if db else None, "severity": sev, "raw": msg[:MAX_MSG]})
    for e in entries:
        msg = e.pop("raw")
        e["kind"], e["client"], e["auth_user"], e["statement"] = "message", None, None, None
        first = msg.split("\n", 1)[0]
        c = _CONN_RCV.match(first)
        if c:
            e["kind"], e["client"] = "connection", c.group(1)
            host_by_pid[e["pid"]] = c.group(1)
        a = _CONN_AUTH.match(first)
        if a:
            e["kind"], e["auth_user"] = "authorized", a.group(1)
        f = _AUTH_FAIL.match(first)
        if f and e["severity"] == "FATAL":
            e["kind"], e["auth_user"] = "auth_failure", f.group(1)
        h = _NO_HBA.match(first)
        if h and e["severity"] == "FATAL":
            e["kind"], e["client"], e["auth_user"] = "auth_rejected", h.group(1), h.group(2)
        s = _STATEMENT.match(msg)
        if e["severity"] == "STATEMENT" or e["severity"] == "QUERY":
            e["statement"] = scrub(msg)[:MAX_MSG]
        elif s and e["severity"] == "LOG":
            e["kind"], e["statement"] = "statement", scrub(s.group(1))[:MAX_MSG]
        if e["client"] is None:
            e["client"] = host_by_pid.get(e["pid"])
        e["message"] = "\n".join(redact(x, 600) for x in scrub(msg).split("\n")[:20])[:2000]
    return {"entries": entries, "unmatched_lines": unmatched, "truncated": len(lines) > MAX_LINES}
