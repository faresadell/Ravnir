"""Rules over the Bitbucket Server / Data Center audit log. Facts come from the recorded events: Bitbucket wrote them when the change was made, under
the named user, from the recorded address. Event names are matched by their parts (Permission + Granted, SshKey + Created, ...) because the set grows
between Bitbucket versions. Times are epoch milliseconds (UTC), so interpreted events go on the UTC timeline."""
from __future__ import annotations

import re

from ..errors import ValidationError
from .parsers.linuxart import redact
from .parsers.netlogs import is_public
from .results import EvidenceRef
from .timeline import TimestampError

MAX_FINDINGS = 50
AUTH_FAIL_MIN = 10
# (rule suffix, event-name pattern, base severity, what it means)
CLASSES = (
    ("permission_granted", re.compile(r"Permission\w*(?:Granted|Added|Modified|Changed|Updated)|(?:Granted|Added)\w*Permission"), "medium",
     "a permission was granted or raised"),
    ("user_created", re.compile(r"^User(?:Created|Added)Event$|^UserCreated"), "medium", "a user account was created"),
    ("credential_added", re.compile(r"(?:SshKey|AccessKey|AccessToken|HttpAccessToken|PersonalAccessToken|Token)\w*(?:Created|Added)|"
                                    r"(?:Created|Added)\w*(?:SshKey|AccessKey|AccessToken)"), "medium", "an SSH key or access token was added"),
    ("branch_protection_removed", re.compile(r"(?:RestrictedRef|BranchPermission|RefRestriction)\w*(?:Removed|Deleted)"), "low",
     "a branch restriction was removed"),
    ("deletion", re.compile(r"^(?:Repository|Project)(?:Deleted|DeletionRequested)Event$"), "medium", "a repository or project was deleted"),
)
_AUTH_FAIL = re.compile(r"Authentication\w*Fail|Login\w*Fail|FailedLogin")
_ADMIN = re.compile(r"\b(?:SYS_ADMIN|ADMIN|PROJECT_ADMIN|REPO_ADMIN|LICENSED_USER|PROJECT_CREATE)\b")
_SEV_UP = {"low": "medium", "medium": "high", "high": "high"}
_JSON_SECRET = re.compile(r'("[\w.-]{0,40}(?:key|token|secret|password|passphrase|credential|cert)[\w.-]{0,40}"\s{0,3}:\s{0,3})"(?:[^"\\]|\\.){0,65536}"', re.I)


def _red(det: str, n: int) -> str:
    """Details are JSON written by Bitbucket: blank the values of key, token, secret and password fields, then apply the usual redaction."""
    return redact(_JSON_SECRET.sub(lambda m: m.group(1) + '"[REDACTED]"', det[:65536]), n)


def _class(name: str):
    for suffix, rx, sev, what in CLASSES:
        if rx.search(name):
            return suffix, sev, what
    return None


def digest(k: dict) -> dict:
    by_event: dict = {}
    hits, fails = [], {}
    users: set = set()
    for e in k["events"]:
        by_event[e["event"]] = by_event.get(e["event"], 0) + 1
        if e["user"]:
            users.add(e["user"])
        if _AUTH_FAIL.search(e["event"]):
            f = fails.setdefault(e["client"] or "-", {"client": e["client"], "count": 0, "users": set(), "first_line": e["line"], "first": e["time"], "last": e["time"]})
            f["count"] += 1
            f["last"] = e["time"]
            if e["user"] and len(f["users"]) < 50:
                f["users"].add(e["user"])
            continue
        c = _class(e["event"])
        if not c or len(hits) >= 300:
            continue
        suffix, sev, what = c
        det = e["details"] or ""
        admin = bool(_ADMIN.search(det)) if suffix == "permission_granted" else False
        hits.append({"line": e["line"], "time": e["time"], "rule": suffix, "event": e["event"], "user": e["user"], "client": e["client"],
                     "entity": e["entity"], "severity": _SEV_UP[sev] if admin else sev, "admin": admin, "what": what,
                     "details": _red(det, 300) if det else None})
    bursts = sorted(({**f, "users": sorted(f["users"])[:20], "public": bool(f["client"]) and is_public(f["client"])} for f in fails.values() if f["count"] >= AUTH_FAIL_MIN),
                    key=lambda f: -f["count"])[:MAX_FINDINGS]
    times = [e["time"] for e in k["events"]]
    return {"by_event": dict(sorted(by_event.items(), key=lambda kv: -kv[1])[:50]), "users": len(users), "hits": hits, "auth_bursts": bursts,
            "auth_failures": sum(f["count"] for f in fails.values()), "first": min(times) if times else "", "last": max(times) if times else ""}


def artifact(k: dict) -> dict:
    keep = ("line", "time", "addresses", "client", "event", "user", "entity", "request_id", "session_id")
    return {"format": "bitbucket_audit", "entries_total": len(k["events"]), "unmatched_lines": k["unmatched_lines"], "truncated": k["truncated"],
            "entries": [{x: e[x] for x in keep} | {"details": _red(e["details"], 300) if e["details"] else None} for e in k["events"][-300:]], "digest": digest(k)}


def run_bbaudit(r, a: dict, ev: str, sha: str) -> None:
    at = lambda line: [EvidenceRef(ev, sha, f"line {line}")]                 # noqa: E731
    d = a["digest"]
    span = f" from {d['first']} to {d['last']} (UTC)" if d["first"] else ""
    r.observation(f"Bitbucket audit log: {a['entries_total']} event(s){span} by {d['users']} named user(s); most frequent events {list(d['by_event'])[:5]}"[:300],
                  basis=[EvidenceRef(ev, sha)], data={"artifact": "bitbucket_audit_log", "by_event": d["by_event"], "auth_failures": d["auth_failures"]})
    per_rule: dict = {}
    for h in d["hits"]:
        n = per_rule.get(h["rule"], 0)
        per_rule[h["rule"]] = n + 1
        who = h["user"] or "an unnamed user"
        where = f" from {h['client']}" if h["client"] else ""
        what = f" on {h['entity']}" if h["entity"] else ""
        if n < MAX_FINDINGS:
            r.finding(f"Bitbucket audit: {h['what']}{' (administrative level)' if h['admin'] else ''} by {who}{where}{what} at {h['time']} ({h['event']})"[:300],
                      basis=at(h["line"]), severity=h["severity"], confidence=0.8,
                      detail="Recorded by Bitbucket when the change was made. Granting permissions, creating accounts and adding SSH keys or access tokens are "
                             "how an intruder with a foothold keeps access to source code; removing branch restrictions and deleting repositories are how it is "
                             "changed or destroyed. Administrators do all of these routinely: check the user, the address and the change window.",
                      data={"rule": f"bbaudit_{h['rule']}", "event": h["event"], "user": h["user"], "client": h["client"], "entity": h["entity"], "admin": h["admin"]})
        try:
            r.timeline_event(f"bitbucket.{h['rule']}", f"{h['event']} by {who}{where}{what}"[:200], h["time"], ts_kind="iso", basis=at(h["line"]),
                             source_field="Bitbucket audit time (epoch ms, UTC)", data={"event": h["event"], "user": h["user"], "client": h["client"]})
        except (ValidationError, TimestampError):
            pass
    for f in d["auth_bursts"]:
        r.finding(f"{f['count']} Bitbucket authentication failure(s) from {f['client'] or 'an unrecorded address'} between {f['first']} and {f['last']}"
                  f"{' against ' + ', '.join(f['users'][:5]) if f['users'] else ''}"[:300], basis=at(f["first_line"]), severity="medium", confidence=0.6,
                  detail=f"Repeated failed logins from one address read as password guessing ({'external' if f['public'] else 'internal or unrecorded'} address). "
                         "A misconfigured build agent with an expired credential looks the same.",
                  data={"rule": "bbaudit_auth_failures", "client": f["client"], "count": f["count"], "users": f["users"]})
    if a["truncated"]:
        r.warnings.append("the log has more lines than the parser reads: later lines were not analysed")
    r.warnings.append("Bitbucket audit event names are matched by their parts; events outside the interpreted groups are counted, not judged. Details are "
                      "redacted and truncated. The first address is the client as Bitbucket recorded it; later ones are proxies.")
