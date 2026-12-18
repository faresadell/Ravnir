"""Rules over PostgreSQL server logs. Facts come from the recorded lines only; no SQL is run. Statements appear only where the server was set
to log them (log_statement, log_min_duration_statement, or the STATEMENT line after an error). Only UTC/GMT entries go on the timeline."""
from __future__ import annotations

import re

from ..errors import ValidationError
from .results import EvidenceRef
from .timeline import TimestampError

MAX_FINDINGS = 50
FAIL_BURST = 5
SQL_ERR_BURST = 20
PATTERNS = (
    ("program_execution", re.compile(r"\bCOPY\b.{0,4000}?\b(?:FROM|TO)\s+PROGRAM\b|\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\b.{0,4000}?(?:\bLANGUAGE\s+'?c'?\b|\bAS\s+'(?:/|\$libdir))|"
                                     r"\bCREATE\s+(?:EXTENSION|(?:TRUSTED\s+)?(?:PROCEDURAL\s+)?LANGUAGE)\s+(?:IF\s+NOT\s+EXISTS\s+)?\"?(?:plpython\w*u|plperlu|pltclu|plsh)\b", re.I | re.S)),
    ("server_file_access", re.compile(r"\blo_(?:import|export)\s*\(|\bpg_read_(?:binary_)?file\s*\(|\bpg_ls_dir\s*\(|\bpg_stat_file\s*\(|"
                                      r"\bCOPY\b.{0,4000}?\b(?:FROM|TO)\s+'/", re.I | re.S)),
    ("privilege_change", re.compile(r"\b(?:CREATE|ALTER)\s+(?:ROLE|USER)\b.{0,2000}?(?<!NO)SUPERUSER\b|\bGRANT\s+pg_(?:execute_server_program|read_server_files|write_server_files)\b",
                                    re.I | re.S)),
    ("config_tamper", re.compile(r"\bALTER\s+SYSTEM\s+(?:SET|RESET)\b|\bpg_reload_conf\s*\(|\bSET\s+(?:SESSION\s+)?log_(?:statement|min_messages|min_duration_statement|connections|disconnections)\b",
                                 re.I)),
    ("credential_access", re.compile(r"\bFROM\s+(?:pg_catalog\.)?pg_(?:shadow|authid)\b", re.I)),
)
SEV = {"program_execution": "high", "server_file_access": "high", "privilege_change": "high", "config_tamper": "medium", "credential_access": "medium"}
WHY = {"program_execution": "COPY ... PROGRAM, C-language functions loaded from a file and untrusted procedural languages run operating-system commands as the "
                            "postgres user; this is the usual way from database access to a shell.",
       "server_file_access": "Large-object import/export, pg_read_file, pg_ls_dir and server-side COPY read or write files on the database host.",
       "privilege_change": "Granting SUPERUSER or the server-program/file roles gives a role control over the host's files and programs.",
       "config_tamper": "ALTER SYSTEM, configuration reloads and session log settings can switch logging off or weaken authentication.",
       "credential_access": "pg_shadow and pg_authid hold the password verifiers of every role."}
_SQLERR = re.compile(r"^(?:syntax error at or near|unterminated quoted string|unterminated dollar-quoted string|invalid input syntax for|"
                     r"column \"[^\"]*\" does not exist|operator does not exist)", re.I)


def classes(text: str) -> list:
    t = (text or "")[:16384]
    return [n for n, rx in PATTERNS if rx.search(t)]


def digest(k: dict) -> dict:
    es = k["entries"]
    by_class: dict = {}
    for e in es:
        if e["statement"]:
            for c in classes(e["statement"]):
                by_class.setdefault(c, []).append(e)
    fails: dict = {}
    after = []
    for e in es:
        if e["kind"] in ("auth_failure", "auth_rejected"):
            key = e["client"] or e["auth_user"] or "unknown"
            f = fails.setdefault(key, {"source": key, "client": e["client"], "count": 0, "users": set(), "first": e, "done": False})
            f["count"] += 1
            f["users"].add(e["auth_user"] or "")
        elif e["kind"] == "authorized":
            for f in fails.values():
                if not f["done"] and f["count"] >= FAIL_BURST and ((e["client"] and e["client"] == f["client"]) or (not f["client"] and e["auth_user"] in f["users"])):
                    f["done"] = True
                    after.append({"fail": f, "ok": e})
    sqlerr: dict = {}
    for e in es:
        if e["severity"] == "ERROR" and _SQLERR.match(e["message"]):
            key = f"{e['user'] or '-'}@{e['database'] or '-'}"
            b = sqlerr.setdefault(key, {"who": key, "count": 0, "first": e})
            b["count"] += 1
    starts = [e for e in es if e["message"].startswith("starting PostgreSQL")]
    start_ids = {id(e) for e in starts}
    listen = [e for e in es if e["message"].startswith("listening on IPv") and ('"0.0.0.0"' in e["message"] or '"::"' in e["message"])]
    times = [e["time"] for e in es if e["time_zone"] == "UTC"]
    return {"by_severity": {s: sum(1 for e in es if e["severity"] == s) for s in sorted({e["severity"] for e in es})},
            "classes": {c: {"count": len(v), "examples": v[:5]} for c, v in by_class.items()},
            "fail_bursts": [f | {"users": sorted(u for u in f["users"] if u)[:20]} for f in fails.values() if f["count"] >= FAIL_BURST][:MAX_FINDINGS],
            "login_after_failures": [{"ok": x["ok"], "count": x["fail"]["count"], "source": x["fail"]["source"]} for x in after][:MAX_FINDINGS],
            "sql_error_bursts": [b for b in sqlerr.values() if b["count"] >= SQL_ERR_BURST][:MAX_FINDINGS], "starts": starts[-20:], "listen_all": listen[-10:],
            "timeline": [e for e in es if e["time_zone"] == "UTC" and (e["kind"] in ("auth_failure", "auth_rejected", "authorized") or
                                                                       (e["statement"] and classes(e["statement"])) or id(e) in start_ids)][-500:],
            "local_zones": sorted({e["time_zone"] for e in es if e["time_zone"] != "UTC"})[:10], "first": min(times) if times else "", "last": max(times) if times else ""}


def artifact(k: dict) -> dict:
    es = k["entries"]
    keep = [e for e in es if e["kind"] != "message" or e["severity"] in ("ERROR", "FATAL", "PANIC", "STATEMENT")]
    return {"format": "postgresql", "unmatched_lines": k["unmatched_lines"], "truncated": k["truncated"], "entries_total": len(es),
            "entries": (keep[-400:] or es[-200:]), "digest": digest(k)}


def run_pglog(r, a: dict, ev: str, sha: str) -> None:
    at = lambda line: [EvidenceRef(ev, sha, f"line {line}")]                 # noqa: E731
    d = a["digest"]
    span = f" from {d['first']} to {d['last']}" if d["first"] else ""
    r.observation(f"PostgreSQL log: {a['entries_total']} entr(y/ies) by severity {d['by_severity']}{span}", basis=[EvidenceRef(ev, sha)],
                  data={"artifact": "postgresql_log", "by_severity": d["by_severity"]})
    for e in d["starts"]:
        r.observation(f"PostgreSQL server start at {e['time']}: {e['message'][:160]}", basis=at(e["line"]), data={"artifact": "pg_start", "time": e["time"]})
    for e in d["listen_all"]:
        r.observation(f"PostgreSQL listens on all addresses ({e['message'][:120]})", basis=at(e["line"]), data={"artifact": "pg_listen_all"})
    for c, v in sorted(d["classes"].items()):
        e = v["examples"][0]
        r.finding(f"PostgreSQL statement(s) with {c.replace('_', ' ')}: {v['count']}, first by {e['user'] or 'an unrecorded role'} at {e['time']}",
                  basis=at(e["line"]), severity=SEV[c], confidence=0.65,
                  detail=WHY[c] + " Statements (passwords redacted): " + "; ".join(x["statement"][:300] for x in v["examples"]),
                  data={"rule": f"pg_statement_{c}", "class": c, "count": v["count"], "user": e["user"], "database": e["database"], "time": e["time"],
                        "lines": [x["line"] for x in v["examples"]]})
    for f in d["fail_bursts"]:
        r.finding(f"{f['count']} failed PostgreSQL authentications from {f['source']}", basis=at(f["first"]["line"]), severity="medium", confidence=0.6,
                  detail=f"Roles tried: {', '.join(f['users']) or 'not recorded'}. Password guessing against the database looks like this; a misconfigured "
                         "application retrying with a stale password looks the same.",
                  data={"rule": "pg_auth_failures", "source": f["source"], "ip": f["client"], "count": f["count"], "users": f["users"]})
    for x in d["login_after_failures"]:
        e = x["ok"]
        r.finding(f"PostgreSQL connection authorized for {e['auth_user']} at {e['time']} after {x['count']} failures from {x['source']}", basis=at(e["line"]),
                  severity="high", confidence=0.55, detail="A success after repeated failures from the same source suggests a guessed password. Linked by source "
                                                           "address, or by role when no address was logged (inferred).",
                  data={"rule": "pg_login_after_failures", "user": e["auth_user"], "source": x["source"], "failures": x["count"], "time": e["time"], "link": "inferred"})
    for b in d["sql_error_bursts"]:
        r.finding(f"{b['count']} SQL syntax/type errors for {b['who']}", basis=at(b["first"]["line"]), severity="medium", confidence=0.45,
                  detail="Many syntax errors, unterminated strings and type errors are what SQL injection probing produces through an application; a broken "
                         "deployment produces them too.",
                  data={"rule": "pg_sql_error_burst", "who": b["who"], "count": b["count"]})
    for e in d["timeline"]:
        kind = {"auth_failure": "pg.auth_failure", "auth_rejected": "pg.auth_failure", "authorized": "pg.login"}.get(e["kind"], "pg.statement" if e["statement"] else "pg.start")
        try:
            r.timeline_event(kind, f"{e['severity']}: {(e['statement'] or e['message'])[:180]}", e["time"], ts_kind="iso", basis=at(e["line"]),
                             source_field="postgresql log time", data={"user": e["user"], "database": e["database"]})
        except (ValidationError, TimestampError):
            pass
    if d["local_zones"]:
        r.warnings.append(f"entries stamped with zone abbreviation(s) {', '.join(d['local_zones'])} are reported as written and not placed on the UTC timeline "
                          "(abbreviations are ambiguous)")
    if a.get("truncated"):
        r.warnings.append("the log has more lines than the parser reads: later lines were not analysed")
    r.warnings.append("Only the default stderr layout ('%m [%p] %q%u@%d ') is read; csvlog/jsonlog and custom prefixes are not. Statements appear only if "
                      "the server logged them, and connection details only with log_connections on.")
