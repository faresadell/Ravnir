"""Web server access-log rules (Apache/Nginx CLF, IIS W3C, HTTP.sys error log, AWS ELB, Confluence/Jira, Bitbucket). `digest` runs in the tool over every parsed request and keeps a bounded summary;
`run_web` turns it into findings and timeline events. Deterministic and hedged: an access log records requests and the server's status code,
not what the application did with them; a 200 to an attack string does not show the attack worked."""
from __future__ import annotations

from typing import Optional

from ..errors import ValidationError
from .results import EvidenceRef, Result
from .timeline import TimestampError

SEVERE = ("sql_injection", "command_injection", "path_traversal", "jndi_lookup", "shellshock")
ERR_MIN, ERR_PATHS = 50, 30                         # one client: >= 50 requests answered 404 over >= 30 distinct paths
RARE_CLIENTS = 2                                    # a script path requested by at most this many client addresses
BASELINE_CLIENTS = 3                                # ... in a log with at least this many client addresses overall
MAX_TL = 500
ATL_SEV = {"ognl_injection": "high", "setup_reentry": "high", "setup_restore": "high", "webinf_access": "medium", "bitbucket_archive_injection": "high",
           "plugin_upload": "medium", "user_created": "medium"}
ATL_WHAT = {"ognl_injection": "an OGNL expression in the request (Confluence CVE-2022-26134 / CVE-2021-26084 style)",
            "setup_reentry": "a Confluence setup page or the setupComplete switch after installation (CVE-2023-22515 style)",
            "setup_restore": "the Confluence setup-restore endpoint (CVE-2023-22518 style)",
            "webinf_access": "a WEB-INF or META-INF path (Jira CVE-2021-26086 style file read)",
            "bitbucket_archive_injection": "a Bitbucket archive request carrying git arguments or a NUL byte (CVE-2022-36804 style)",
            "plugin_upload": "a plugin uploaded through the Universal Plugin Manager",
            "user_created": "a user account created through the REST API or admin pages"}
HTTPERR_CLIENT = 50                                 # one client rejected by HTTP.sys at least this many times
SLOW_MIN = 100                                      # one client: slow-request timeouts (header, body, minimum rate)
SLOW_REASONS = ("Timer_HeaderWait", "Timer_EntityBody", "Timer_MinBytesPerSecond")
BULK_REPOS = 20                                     # one user cloning at least this many distinct repositories


def _ok(st) -> bool:
    return st is not None and 200 <= st < 300


def digest(p: dict) -> dict:
    rs = p["requests"]
    clients: dict = {}
    statuses: dict = {}
    methods: dict = {}
    cls: dict = {}
    tools: dict = {}
    nf: dict = {}
    paths: dict = {}
    first_bad: dict = {}                            # client -> line of its first attack-pattern or scanner request
    times = [r["time"] for r in rs if r["time"]]
    for r in rs:
        c = r["client"]
        clients[c] = clients.get(c, 0) + 1
        k = str(r["status"]) if r["status"] is not None else "-"
        statuses[k] = statuses.get(k, 0) + 1
        mk = r["method"] or "(malformed)"
        methods[mk] = methods.get(mk, 0) + 1
        for x in r["classes"]:
            e = cls.setdefault(x, {"class": x, "count": 0, "accepted": 0, "clients": {}, "first": r["line"], "first_time": r["time"],
                                   "example_path": r["path"], "statuses": {}})
            e["count"] += 1
            e["accepted"] += _ok(r["status"])
            e["clients"][c] = e["clients"].get(c, 0) + 1
            e["statuses"][k] = e["statuses"].get(k, 0) + 1
        if r["scanner"]:
            t = tools.setdefault(r["scanner"], {"tool": r["scanner"], "count": 0, "clients": {}, "first": r["line"], "first_time": r["time"]})
            t["count"] += 1
            t["clients"][c] = t["clients"].get(c, 0) + 1
        if (r["classes"] or r["scanner"]) and c not in first_bad:
            first_bad[c] = {"line": r["line"], "time": r["time"], "why": (r["classes"] or ["scanner:" + r["scanner"]])[0]}
        if r["status"] == 404:
            n = nf.setdefault(c, {"client": c, "count": 0, "paths": set(), "first": r["line"], "first_time": r["time"], "last_time": r["time"]})
            n["count"] += 1
            if len(n["paths"]) < 1000:
                n["paths"].add(r["path"])
            n["last_time"] = r["time"] or n["last_time"]
        if r["script"]:
            s = paths.setdefault(r["path"], {"path": r["path"], "clients": set(), "requests": 0, "posts_ok": 0, "first_post": None, "posters": {}})
            s["requests"] += 1
            if len(s["clients"]) <= RARE_CLIENTS:
                s["clients"].add(c)
            if r["method"] == "POST" and _ok(r["status"]):
                s["posts_ok"] += 1
                s["posters"].setdefault(c, {"line": r["line"], "time": r["time"]})
                if s["first_post"] is None:
                    s["first_post"] = {"line": r["line"], "time": r["time"], "client": c}
    baseline = len(clients) >= BASELINE_CLIENTS
    rare = []
    if baseline:
        for s in paths.values():
            if s["posts_ok"] and len(s["clients"]) <= RARE_CLIENTS:
                after = [{"client": c, "line": v["line"], "time": v["time"], "earlier": first_bad[c]} for c, v in s["posters"].items()
                         if c in first_bad and first_bad[c]["line"] < v["line"]]
                rare.append({"path": s["path"], "requests": s["requests"], "posts_ok": s["posts_ok"], "clients": sorted(s["clients"]),
                             "first_post": s["first_post"], "after_attack": after[:5]})
        rare.sort(key=lambda x: (-x["posts_ok"], x["path"]))
    bursts = [{**n, "paths": len(n["paths"])} for n in nf.values() if n["count"] >= ERR_MIN and len(n["paths"]) >= ERR_PATHS]
    bursts.sort(key=lambda x: -x["count"])
    top = lambda d, n=10: [k for k, _ in sorted(d.items(), key=lambda kv: -kv[1])[:n]]  # noqa: E731
    atl, atl_tl = _atlassian(rs)
    tl = []
    for x in sorted(cls.values(), key=lambda x: x["first"]):
        tl.append({"kind": "web.attack_request", "time": x["first_time"], "line": x["first"],
                   "description": f"first request matching '{x['class']}' ({x['count']} in total) to {x['example_path']}"})
    for x in rare[:50]:
        fp = x["first_post"]
        tl.append({"kind": "web.script_post", "time": fp["time"], "line": fp["line"], "description": f"first successful POST to {x['path']} from {fp['client']}"})
    return {"requests": len(rs), "clients": len(clients), "top_clients": [{"client": k, "requests": clients[k]} for k in top(clients)],
            "statuses": statuses, "methods": methods, "first_time": min(times) if times else None, "last_time": max(times) if times else None,
            "untimed": len(rs) - len(times), "forwarded": sum(1 for r in rs if r.get("forwarded_chain")), "malformed": methods.get("(malformed)", 0), "baseline": baseline,
            "classes": [{**x, "clients": top(x["clients"]), "client_count": len(x["clients"])} for x in cls.values()],
            "scanners": [{**t, "clients": top(t["clients"]), "client_count": len(t["clients"])} for t in tools.values()],
            "error_bursts": bursts[:20], "rare_script_posts": rare[:20], "timeline": [t for t in tl + atl_tl if t["time"]][:MAX_TL], "elb": _elb(p),
            "atlassian": atl, "bulk_clones": _bulk_clones(rs), "httperr": _httperr(p)}


def _httperr(p: dict) -> Optional[dict]:
    """HTTP.sys rejections: reasons over requests and connection-level rows, per-client totals, slow-request timeouts per client."""
    if p.get("log_format") != "httperr":
        return None
    reasons: dict = {}
    per: dict = {}
    for r in p["requests"]:
        if r.get("format") != "httperr":
            continue
        k = r.get("reason") or "-"
        reasons[k] = reasons.get(k, 0) + 1
        c = per.setdefault(r["client"], {"client": r["client"], "count": 0, "slow": 0, "first": r["line"], "reasons": {}})
        c["count"] += 1
        c["reasons"][k] = c["reasons"].get(k, 0) + 1
    for x in p.get("rejected_connections") or ():
        reasons[x["reason"]] = reasons.get(x["reason"], 0) + x["count"]
        if x["reason"] == "Timer_ConnectionIdle":                      # idle keep-alive connections closing: normal, not counted per client
            continue
        c = per.setdefault(x["client"], {"client": x["client"], "count": 0, "slow": 0, "first": x["first"], "reasons": {}})
        c["count"] += x["count"]
        c["first"] = min(c["first"], x["first"])
        c["reasons"][x["reason"]] = c["reasons"].get(x["reason"], 0) + x["count"]
        if x["reason"] in SLOW_REASONS:
            c["slow"] += x["count"]
    top = lambda d: dict(sorted(d.items(), key=lambda kv: -kv[1])[:10])  # noqa: E731
    return {"reasons": top(reasons), "rejected_connections": p.get("rejected_total", 0),
            "client_bursts": [c | {"reasons": top(c["reasons"])} for c in sorted(per.values(), key=lambda c: -c["count"]) if c["count"] >= HTTPERR_CLIENT][:20],
            "slow_floods": [c | {"reasons": top(c["reasons"])} for c in sorted(per.values(), key=lambda c: -c["slow"]) if c["slow"] >= SLOW_MIN][:20]}


def _atlassian(rs: list) -> tuple:
    """Atlassian exploitation indicators: one entry per indicator with counts, statuses, clients and the first request. Plugin uploads and user creation
    count only when not answered 4xx/5xx (an attempt the server refused shows nothing was installed or created)."""
    agg: dict = {}
    for r in rs:
        for k in r.get("atl") or ():
            if k in ("plugin_upload", "user_created") and r["status"] is not None and r["status"] >= 400:
                continue
            e = agg.setdefault(k, {"indicator": k, "count": 0, "accepted": 0, "statuses": {}, "clients": [], "users": [], "first": r["line"],
                                   "first_time": r["time"] or r.get("time_local"), "first_utc": r["time"], "example_path": r["path"]})
            e["count"] += 1
            e["accepted"] += _ok(r["status"])
            st = str(r["status"]) if r["status"] is not None else "-"
            e["statuses"][st] = e["statuses"].get(st, 0) + 1
            if r["client"] not in e["clients"] and len(e["clients"]) < 20:
                e["clients"].append(r["client"])
            if r["user"] and r["user"] not in e["users"] and len(e["users"]) < 20:
                e["users"].append(r["user"])
    tl = [{"kind": "web.atlassian_exploit", "time": e["first_utc"], "line": e["first"], "description": f"first request matching {k} ({e['count']} in total) to {e['example_path']}"}
          for k, e in agg.items() if ATL_SEV[k] == "high"]
    return sorted(agg.values(), key=lambda e: e["first"]), tl


def _bulk_clones(rs: list) -> list:
    by: dict = {}
    for r in rs:
        if r.get("repo") and r.get("git_op") == "git-upload-pack" and (r["status"] is None or r["status"] < 400):
            u = by.setdefault((r["user"] or "-", r["client"]), {"user": r["user"], "client": r["client"], "repos": set(), "first": r["line"], "tokens": 0})
            u["repos"].add(r["repo"])
            u["tokens"] += bool(r.get("labels") and "access-token" in r["labels"])
    out = [u | {"repo_count": len(u["repos"]), "repos": sorted(u["repos"])[:20]} for u in by.values() if len(u["repos"]) >= BULK_REPOS]
    return sorted(out, key=lambda u: -u["repo_count"])[:20]


def _elb(p: dict) -> Optional[dict]:
    """AWS ELB facts the other formats lack: WAF actions, ELB error reasons, answers the load balancer gave itself (no target), and TCP/TLS connections."""
    if p.get("log_format") != "aws_elb":
        return None
    rs = [r for r in p["requests"] if r.get("format") == "aws_elb"]
    reasons: dict = {}
    for r in rs:
        if r.get("error_reason"):
            reasons[r["error_reason"][:64]] = reasons.get(r["error_reason"][:64], 0) + 1
    waf = [r for r in rs if r.get("actions") and "waf" in r["actions"].split(",")]
    blocked = [r for r in waf if r["status"] == 403 and r.get("backend") is None]
    lb_only = [r for r in rs if r.get("backend") is None and r["status"] is not None and r["status"] >= 500]
    return {"load_balancers": sorted({r["lb_name"] for r in rs if r.get("lb_name")})[:20], "waf_evaluated": len(waf), "waf_blocked": len(blocked),
            "waf_blocked_first": blocked[0]["line"] if blocked else None, "error_reasons": dict(sorted(reasons.items(), key=lambda kv: -kv[1])[:20]),
            "lb_5xx_without_target": len(lb_only), "connections": p.get("connections", 0),
            "domains": sorted({r["domain"] for r in rs if r.get("domain")})[:20]}


def run_web(r: Result, a: dict, ev: str, sha: str) -> None:
    d = a["digest"]
    whole = EvidenceRef(ev, sha)

    def at(line):
        return [EvidenceRef(ev, sha, f"line {line}")]

    r.observation(f"web access log ({a['log_format']}): {d['requests']} request(s) from {d['clients']} client address(es), {d['first_time'] or '?'} to {d['last_time'] or '?'}; "
                  f"status codes: " + ", ".join(f"{k} ({n})" for k, n in sorted(d["statuses"].items(), key=lambda kv: -kv[1])[:8]), basis=[whole],
                  data={"artifact": "web_access", "log_format": a["log_format"], "statuses": d["statuses"], "methods": d["methods"], "top_clients": d["top_clients"]})
    for x in sorted(d["classes"], key=lambda x: x["class"]):
        severe = x["class"] in SEVERE
        sev = ("high" if x["accepted"] else "medium") if severe else "low"
        r.finding(f"{x['count']} request(s) matching '{x['class']}' from {x['client_count']} client address(es) ({', '.join(x['clients'][:5])})", basis=at(x["first"]),
                  severity=sev, confidence=0.7,
                  detail=f"First at {x['first_time'] or 'an unrecorded time'} to {x['example_path']}; status codes {x['statuses']}; {x['accepted']} answered 2xx. "
                         "Matched on the decoded request target (query strings are not reproduced). A 2xx answer does not show the attack worked: many "
                         "applications answer errors with 200; an error status does not show it failed.",
                  data={"rule": "web_attack_pattern", "class": x["class"], "count": x["count"], "accepted": x["accepted"], "clients": x["clients"]})
    for x in sorted(d["scanners"], key=lambda x: x["tool"]):
        r.finding(f"User agent names the scanning tool '{x['tool']}': {x['count']} request(s) from {', '.join(x['clients'][:5])}", basis=at(x["first"]), severity="low",
                  confidence=0.8, detail=f"First at {x['first_time'] or 'an unrecorded time'}. The user agent is chosen by the client; scanners can hide it and "
                                         "anyone can send it. Authorised vulnerability scans produce the same lines.",
                  data={"rule": "web_scanner_tool", "tool": x["tool"], "count": x["count"], "clients": x["clients"]})
    for x in d["error_bursts"]:
        r.finding(f"{x['client']} received {x['count']} 'not found' answers across {x['paths']} distinct paths", basis=at(x["first"]), severity="low", confidence=0.7,
                  detail=f"{x['first_time'] or '?'} to {x['last_time'] or '?'}; the threshold is {ERR_MIN} answers over {ERR_PATHS} paths in the whole file. "
                         "Content discovery (forced browsing) looks like this; so do broken links, crawlers and monitoring.",
                  data={"rule": "web_error_burst", "client": x["client"], "count": x["count"], "paths": x["paths"]})
    for x in d["rare_script_posts"]:
        fp = x["first_post"]
        r.finding(f"Successful POSTs to {x['path']} from only {len(x['clients'])} client address(es) ({', '.join(x['clients'])})", basis=at(fp["line"]),
                  severity="medium", confidence=0.4,
                  detail=f"{x['posts_ok']} POST(s) answered 2xx, {x['requests']} request(s) to the path in total, first POST at {fp['time'] or 'an unrecorded time'}. "
                         "A server-side script that only one or two addresses ever talk to by POST is how a web shell looks in an access log; admin pages, "
                         "APIs and webhooks look the same. Check the file on the server.",
                  data={"rule": "web_rare_script_post", "path": x["path"], "posts_ok": x["posts_ok"], "clients": x["clients"]})
        for y in x["after_attack"]:
            e = y["earlier"]
            r.finding(f"{y['client']} POSTed successfully to {x['path']} after its own attack-pattern or scanner requests", basis=at(y["line"]), severity="high",
                      confidence=0.5,
                      detail=f"Earlier request at line {e['line']} ({e['why']}, {e['time'] or 'untimed'}); POST at line {y['line']} ({y['time'] or 'untimed'}). "
                             "The same address does not prove the same actor (NAT, proxies), and the log does not show what the POST did.",
                      data={"rule": "web_attack_then_script_post", "client": y["client"], "path": x["path"], "earlier_line": e["line"], "post_line": y["line"]})
    for x in d["timeline"]:
        try:
            r.timeline_event(x["kind"], x["description"][:400], x["time"], ts_kind="iso", basis=at(x["line"]),
                             source_field="access-log request time (CLF and Confluence/Jira: written with its UTC offset; IIS W3C, HTTP.sys and AWS ELB: UTC by format)", data={"line": x["line"]})
        except (ValidationError, TimestampError):
            pass
    if not d["baseline"]:
        r.warnings.append(f"Fewer than {BASELINE_CLIENTS} client addresses in the log: the rare-script-POST rule needs a baseline and was not evaluated")
    if d.get("forwarded"):
        r.warnings.append(f"{d['forwarded']} request(s) were logged with an address list (X-Forwarded-For style): the first address was used as the client, "
                          "and a client can forge it")
    if d["untimed"]:
        r.warnings.append(f"{d['untimed']} request(s) had no usable time and are not on the timeline")
    for x in d.get("atlassian") or ():
        k = x["indicator"]
        sev = ATL_SEV[k]
        if k == "webinf_access" and x["accepted"]:
            sev = "high"
        r.finding(f"{x['count']} request(s) to {ATL_WHAT[k]} from {', '.join(x['clients'][:5])}", basis=at(x["first"]), severity=sev, confidence=0.6,
                  detail=f"First at {x['first_time'] or 'an unrecorded time'} to {x['example_path']}; status codes {x['statuses']}; {x['accepted']} answered 2xx"
                         + (f"; users {', '.join(x['users'][:5])}" if x["users"] else "") + ". Matched on the decoded request target, which is not reproduced. "
                         "Exploit attempts are often answered with errors; a success status does not prove compromise, and administrators perform plugin "
                         "installs and user creation legitimately. Check the application's audit log and installed plugins.",
                  data={"rule": f"atlassian_{k}", "count": x["count"], "accepted": x["accepted"], "clients": x["clients"], "users": x["users"]})
    for u in d.get("bulk_clones") or ():
        r.finding(f"{u['user'] or 'An anonymous user'} from {u['client']} cloned or fetched {u['repo_count']} distinct repositories", basis=at(u["first"]),
                  severity="medium", confidence=0.5,
                  detail=f"At least {BULK_REPOS} repositories fetched by one user from one address is the shape of source-code theft; CI systems and mirrors "
                         f"look the same. {u['tokens']} request(s) used an access token. Examples: {', '.join(u['repos'][:10])}",
                  data={"rule": "bitbucket_bulk_clone", "user": u["user"], "client": u["client"], "repo_count": u["repo_count"], "repos": u["repos"]})
    h = d.get("httperr")
    if h:
        r.observation(f"HTTP.sys error log: {d['requests']} rejected request(s) and {h['rejected_connections']} connection-level rejection(s); reasons: {h['reasons']}",
                      basis=[whole], data={"artifact": "httperr", **{k: h[k] for k in ("reasons", "rejected_connections")}})
        for c in h["client_bursts"]:
            r.finding(f"HTTP.sys rejected {c['count']} request(s) or connection(s) from {c['client']}", basis=at(c["first"]), severity="low", confidence=0.5,
                      detail=f"Reasons: {c['reasons']}. Many malformed or refused requests from one address is the shape of scanning or fuzzing; a broken "
                             "client or a proxy in front of many users looks the same.",
                      data={"rule": "httperr_client_rejections", "client": c["client"], "count": c["count"], "reasons": c["reasons"]})
        for c in h["slow_floods"]:
            r.finding(f"{c['slow']} slow-request timeouts from {c['client']} in the HTTP.sys error log", basis=at(c["first"]), severity="medium", confidence=0.5,
                      detail=f"Header, body or minimum-rate timeouts ({', '.join(SLOW_REASONS)}) in bulk from one address are how slow denial-of-service tools "
                             "(Slowloris style) show up; very slow or mobile clients behind one address can look the same.",
                      data={"rule": "httperr_slow_request_flood", "client": c["client"], "count": c["slow"], "reasons": c["reasons"]})
    e = d.get("elb")
    if e:
        r.observation(f"AWS load balancer access log ({', '.join(e['load_balancers']) or 'unnamed'}): {e['waf_evaluated']} request(s) evaluated by AWS WAF, "
                      f"{e['waf_blocked']} answered 403 by the load balancer after WAF (blocked); {e['lb_5xx_without_target']} 5xx answer(s) with no target; "
                      f"{e['connections']} TCP/TLS connection entr(y/ies) without an HTTP request"
                      + (f"; error reasons: {e['error_reasons']}" if e["error_reasons"] else ""),
                      basis=at(e["waf_blocked_first"]) if e["waf_blocked_first"] else [whole],
                      data={"artifact": "aws_elb", **e})
    if a["log_format"] == "bitbucket_access":
        r.warnings.append("Bitbucket access-log times have no zone: they are reported as written and not placed on the UTC timeline; request-start ('i@') "
                          "and gRPC mesh records are counted, not analysed")
    if a["log_format"] == "iis_w3c":
        r.warnings.append("IIS W3C times are taken as UTC (the format's default); a server configured for local-time rollover with local timestamps would be shifted")
    if a["truncated"]:
        r.warnings.append("Not every line was read (line limit reached)")
    r.warnings.append("An access log records requests and status codes only: request bodies, the application's behaviour and blocked traffic are not in it; "
                      "client addresses may be a proxy or load balancer; query strings are matched but never reproduced")
