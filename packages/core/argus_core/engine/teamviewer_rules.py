"""Rules for TeamViewer logs (parsers/teamviewer.py). TeamViewer is remote-access software used by IT support and by intruders (and by
tech-support scammers). The connection logs record who connected, from which TeamViewer ID, to which local account and when; the
application log adds authentication attempts, file transfers and the session set-up. Deterministic and hedged: a connection shows remote
access happened, not whether it was authorised."""
from __future__ import annotations

from ..errors import ValidationError
from .results import EvidenceRef, Result
from .timeline import TimestampError

MAX_CONN_FINDINGS = 50
MAX_FILE_FINDINGS = 30
MAX_TIMELINE = 2000
AUTH_ATTEMPTS = 5          # attempt number reached for one partner ID before the log shows a reset
NAMES = {"teamviewer_incoming": "Connections_incoming.txt", "teamviewer_outgoing": "Connections.txt", "teamviewer_app": "TeamViewer application log"}


def run_teamviewer(ev: str, sha: str, x: dict, truncated: bool) -> Result:
    whole = EvidenceRef(ev, sha)
    kind = x["kind"]

    def at(*lines):
        ls = sorted(set(lines))
        return [EvidenceRef(ev, sha, f"line {ls[0]}" if len(ls) == 1 else f"lines {', '.join(map(str, ls[:10]))}{' …' if len(ls) > 10 else ''}")]

    tl = [0]

    def place(k, desc, t, line, src):
        if tl[0] >= MAX_TIMELINE or not t:
            return
        try:
            r.timeline_event(k, desc[:400], t, ts_kind="iso", basis=at(line), source_field=src, data={"line": line})
            tl[0] += 1
        except (ValidationError, TimestampError):
            pass

    if kind != "teamviewer_app":
        cs = x["connections"]
        r = Result("partial" if truncated or x["truncated"] else "ok", f"TeamViewer {NAMES[kind]}: {len(cs)} connection(s)",
                   output={"counts": {"connections": len(cs)}}, evidence_refs=[whole])
        partners = sorted({c["partner_id"] for c in cs})
        r.observation(f"TeamViewer {NAMES[kind]}: {len(cs)} {cs[0]['direction'] if cs else ''} connection(s) with {len(partners)} partner ID(s)", basis=[whole],
                      data={"artifact": "teamviewer", "kind": kind, "partners": partners[:50], "accounts": sorted({c["local_account"] or "?" for c in cs})[:20],
                            "types": sorted({c["type"] or "?" for c in cs})})
        for c in cs[:MAX_CONN_FINDINGS]:
            who = f"partner ID {c['partner_id']}" + (f" ({c['partner_name']})" if c["partner_name"] else "")
            if c["direction"] == "incoming":
                r.finding(f"Incoming TeamViewer {c['type'] or 'connection'} from {who} to local account {c['local_account'] or '?'}, {c['start'] or '?'} to {c['end'] or '?'}",
                          basis=at(c["line"]), severity="medium", confidence=0.85,
                          detail="Someone controlled or accessed this computer remotely through TeamViewer. IT support does this routinely; intruders and "
                                 "tech-support scammers do too. Check whether the partner ID belongs to your support staff and whether the session was expected.",
                          data={"rule": "tv_incoming_connection", "partner_id": c["partner_id"], "partner_name": c["partner_name"], "start": c["start"],
                                "end": c["end"], "local_account": c["local_account"], "type": c["type"], "guid": c["guid"]})
                place("win.teamviewer_incoming", f"TeamViewer {c['type'] or ''} from {who} to {c['local_account'] or '?'} (until {c['end'] or '?'})", c["start"],
                      c["line"], "Connections_incoming.txt start time (UTC)")
            else:
                r.finding(f"Outgoing TeamViewer {c['type'] or 'connection'} to {who} by local account {c['local_account'] or '?'}, {c['start'] or '?'} to {c['end'] or '?'}",
                          basis=at(c["line"]), severity="low", confidence=0.85,
                          detail="This computer connected out to another TeamViewer ID. Normal for support staff; on a server or an ordinary user's machine "
                                 "it can be an intruder pivoting or a user reaching an outside machine.",
                          data={"rule": "tv_outgoing_connection", "partner_id": c["partner_id"], "start": c["start"], "end": c["end"],
                                "local_account": c["local_account"], "type": c["type"], "guid": c["guid"]})
                place("win.teamviewer_outgoing", f"TeamViewer {c['type'] or ''} to {who} by {c['local_account'] or '?'} (until {c['end'] or '?'})", c["start"],
                      c["line"], "Connections.txt start time (UTC)")
        if len(cs) > MAX_CONN_FINDINGS:
            r.warnings.append(f"{len(cs)} connections; the first {MAX_CONN_FINDINGS} are reported as findings")
        if x["unmatched_lines"]:
            r.warnings.append(f"{x['unmatched_lines']} line(s) did not match the {NAMES[kind]} layout and were not interpreted")
        r.warnings.append("Connection times are read as UTC, as plaso and DFIR practice do; the file states no zone")
        return r

    a = x["app"]
    es = a["events"]
    r = Result("partial" if truncated or x["truncated"] else "ok", f"TeamViewer application log: {a['entries']} entr(y/ies), {len(es)} interpreted",
               output={"counts": {"entries": a["entries"], "interpreted": len(es), **a["event_counts"]}}, evidence_refs=[whole])
    eps = sorted({f"{e['ip']}:{e['port']}" for e in es if e["kind"] == "endpoint"})
    r.observation(f"TeamViewer application log: {a['entries']} entries from {a['processes']} process(es); " + ", ".join(f"{k} {n}" for k, n in sorted(a["event_counts"].items())),
                  basis=[whole], data={"artifact": "teamviewer_app_log", "event_counts": a["event_counts"], "utc_offsets": a["utc_offsets"],
                                       "teamviewer_endpoints": eps[:30]})
    inc = [e for e in es if e["kind"] in ("incoming_session", "partner", "auth_success")]
    if inc:
        partners = sorted({e["partner_id"] for e in inc if e["partner_id"]})
        names = sorted({e["partner_name"] for e in inc if e["partner_name"]})
        methods = sorted({e["method"] for e in inc if e["method"]})
        r.finding(f"Incoming TeamViewer session(s) in the application log: partner ID(s) {', '.join(partners) or '?'}"
                  + (f", authenticated with {', '.join(methods)}" if methods else ""), basis=at(*(e["line"] for e in inc)), severity="medium", confidence=0.75,
                  detail=f"First at {inc[0]['local_time']} local time" + (f" ({inc[0]['utc']})" if inc[0]["utc"] else "") + ". Partner display name(s): "
                         f"{', '.join(names) or 'not logged'}. Cross-check with Connections_incoming.txt, which keeps one line per connection.",
                  data={"rule": "tv_app_incoming_session", "partners": partners[:20], "partner_names": names[:20], "auth_methods": methods,
                        "first_local": inc[0]["local_time"], "first_utc": inc[0]["utc"]})
    best: dict = {}
    for e in es:
        if e["kind"] == "auth_attempt" and e["partner_id"] and (e["attempt"] or 0) > best.get(e["partner_id"], (0, None))[0]:
            best[e["partner_id"]] = (e["attempt"], e)
    for pid, (n, e) in sorted(best.items()):
        if n >= AUTH_ATTEMPTS:
            att = [y for y in es if y["kind"] == "auth_attempt" and y["partner_id"] == pid]
            r.finding(f"TeamViewer partner ID {pid} made {n} authentication attempts in a row", basis=at(*(y["line"] for y in att)), severity="high", confidence=0.65,
                      detail=f"The attempt counter reached {n} at {e['local_time']} local time; it resets after a successful login. Repeated attempts are how "
                             "TeamViewer passwords are guessed; a user mistyping a few times looks similar.",
                      data={"rule": "tv_app_auth_attempts", "partner_id": pid, "attempts": n, "threshold": AUTH_ATTEMPTS, "at_local": e["local_time"], "at_utc": e["utc"]})
    fails = [e for e in es if e["kind"] in ("auth_failure", "lockout")]
    if fails:
        r.finding(f"TeamViewer authentication failures or lock-outs: {len(fails)}", basis=at(*(e["line"] for e in fails)), severity="medium", confidence=0.6,
                  detail="Messages: " + "; ".join(sorted({(e["message"] or "")[:120] for e in fails})[:5]) + ". Failed TeamViewer logins can be password guessing.",
                  data={"rule": "tv_app_auth_failure", "count": len(fails), "partners": sorted({e["partner_id"] for e in fails if e["partner_id"]})[:20]})
    files = [e for e in es if e["kind"] == "file_transfer"]
    for e in files[:MAX_FILE_FINDINGS]:
        r.finding(f"File transferred through TeamViewer: {e['path'][:200]}", basis=at(e["line"]), severity="medium", confidence=0.6,
                  detail=f"At {e['local_time']} local time" + (f" ({e['utc']})" if e["utc"] else "") + f". Message: {e['message'] or '?'}. Intruders use "
                         "TeamViewer file transfer to bring tools in and take data out; support staff use it to deliver fixes.",
                  data={"rule": "tv_app_file_transfer", "path": e["path"], "local_time": e["local_time"], "utc": e["utc"]})
    for e in es:
        if e["kind"] in ("incoming_session", "auth_success", "file_transfer", "auth_failure") and e["utc"]:
            place(f"win.teamviewer_{e['kind']}", f"TeamViewer {e['kind'].replace('_', ' ')}" + (f": {e['path']}" if e["path"] else "")
                  + (f" ({e['method']})" if e["method"] else ""), e["utc"], e["line"],
                  "TeamViewer application log local time converted with the UTC offset its own start block records")
    if len(files) > MAX_FILE_FINDINGS:
        r.warnings.append(f"{len(files)} file transfers; the first {MAX_FILE_FINDINGS} are reported")
    if not a["utc_offsets"]:
        r.warnings.append("No start block with a UTC offset was found, so application-log times stay local and are not placed on the timeline")
    elif len(a["utc_offsets"]) > 1:
        r.warnings.append(f"The log records several UTC offsets ({', '.join(a['utc_offsets'])}): each entry uses the offset of the start block before it")
    r.warnings.append("Only a few well-known TeamViewer messages are interpreted (sessions, partners, authentication, file transfers, endpoints); message "
                      "wording changes between TeamViewer versions, so absence of an event type is not proof it did not happen")
    return r
