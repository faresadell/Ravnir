"""Rules over Apache 2.4 error logs. Facts come from the recorded lines only; Apache wrote them, so an entry about a rejected or failed request records that
the request reached the server, not that it succeeded. Times are host local time with no zone, so nothing goes on the UTC timeline."""
from __future__ import annotations

import re

from .parsers.linuxart import classify_cmd, redact
from .parsers.netlogs import is_public
from .parsers.webaccess import classes_of
from .results import EvidenceRef

MAX_FINDINGS = 50
ERROR_BURST = 50
CRASH_MIN = 3
SEV = {"command_injection": "high", "jndi_lookup": "high", "shellshock": "high", "sql_injection": "medium", "path_traversal": "medium",
       "xss": "low", "sensitive_file_probe": "low"}
# Messages that carry a client-supplied request target. The target is matched with the access-log attack classes.
_REQ = (
    re.compile(r"^AH00126: Invalid URI in request (.{0,8192})$"),
    re.compile(r"^AH10244: invalid URI path \((.{0,8192})\)$"),
    re.compile(r"^AH00127: Cannot map (.{0,8192}) to file$"),
    re.compile(r"^AH00128: File does not exist: (.{0,4096})$"),
    re.compile(r"^AH01264: script not found or unable to stat: (.{0,4096})$"),
    re.compile(r"^AH01630: client denied by server configuration: (.{0,4096})$"),
    re.compile(r"^AH01276: Cannot serve directory (.{0,4096}?):"),
    re.compile(r"^AH00036: access to (.{0,4096}) failed"),
    re.compile(r"^AH01797: client denied by server configuration: (.{0,4096})$"),
)
_MODSEC = re.compile(r"ModSecurity: (?:Access denied|Warning)")
_MODSEC_ID = re.compile(r'\[id "(\d{1,10})"\]')
_MODSEC_MSG = re.compile(r'\[msg "([^"]{0,200})"\]')
_MODSEC_URI = re.compile(r'\[uri "([^"]{0,2048})"\]')
_PHP_DISABLED = re.compile(r"\b(system|exec|shell_exec|passthru|proc_open|popen|pcntl_exec)\(\) has been disabled for security reasons")
_PHP_EVAL = re.compile(r"eval\(\)'d code|assert\(\): Assertion|create_function\(\)")
_PHP_FILE = re.compile(r" in (/\S{1,1024}\.(?:php\d?|phtml|phar))(?:\(\d+\))? on line \d+|in (/\S{1,1024}\.(?:php\d?|phtml|phar))\(\d+\) : eval")
_UPLOAD_DIR = re.compile(r"/(?:wp-content/uploads|uploads?|files|images|img|media|tmp|cache)/", re.I)
_WRITABLE = re.compile(r"^/(?:tmp|var/tmp|dev/shm)/")
_CRASH = re.compile(r"^AH00052: child pid (\d{1,10}) exit signal ([A-Za-z ]{1,40}) \((\d{1,3})\)")
_CGI = re.compile(r"^AH01215: (.{0,4096})$")
_CGI_STDERR = re.compile(r"\b(?:sh|bash|dash): (?:\d+: )?(?:wget|curl|nc|ncat|python\d?|perl|base64|chmod|id|whoami|uname): |\b(?:wget|curl): (?:not found|command not found)"
                         r"|uid=\d+\([^)]{0,32}\) gid=\d+|Connecting to \S+\|[\d.]+\|:\d+|HTTP request sent, awaiting response")
_LIFECYCLE = re.compile(r"^(AH00489|AH00491|AH00492|AH00493|AH00494|AH00094|AH00163|AH00292):")


def _target(msg: str):
    for rx in _REQ:
        m = rx.match(msg)
        if m:
            return m.group(1)
    return None


def digest(k: dict) -> dict:
    ev = k["events"]
    attack: dict = {}
    modsec: dict = {}
    disabled, evals, upload_php, cgi, crashes, life = [], [], [], [], [], []
    per_client: dict = {}
    by_level: dict = {}
    by_module: dict = {}
    php_seen: set = set()
    for e in ev:
        by_level[e["level"]] = by_level.get(e["level"], 0) + 1
        mod = e["module"] or "(none)"
        by_module[mod] = by_module.get(mod, 0) + 1
        msg = e["message"]
        if e["client"] and e["level"] in ("emerg", "alert", "crit", "error"):
            c = per_client.setdefault(e["client"], {"client": e["client"], "count": 0, "first": e, "codes": {}})
            c["count"] += 1
            if e["code"]:
                c["codes"][e["code"]] = c["codes"].get(e["code"], 0) + 1
        t = _target(msg)
        if t:
            for cl in classes_of(t):
                a = attack.setdefault(cl, {"class": cl, "count": 0, "first": e, "clients": [], "examples": []})
                a["count"] += 1
                if e["client"] and e["client"] not in a["clients"] and len(a["clients"]) < 20:
                    a["clients"].append(e["client"])
                ex = redact(t, 200)
                if ex not in a["examples"] and len(a["examples"]) < 10:
                    a["examples"].append(ex)
        if _MODSEC.search(msg):
            i = _MODSEC_ID.search(msg)
            rid = i.group(1) if i else "unknown"
            s = modsec.setdefault(rid, {"rule_id": rid, "count": 0, "denied": 0, "first": e, "msg": None, "clients": [], "uris": []})
            s["count"] += 1
            s["denied"] += "Access denied" in msg
            mm = _MODSEC_MSG.search(msg)
            if mm and not s["msg"]:
                s["msg"] = mm.group(1)
            u = _MODSEC_URI.search(msg)
            if u and len(s["uris"]) < 10 and redact(u.group(1), 200) not in s["uris"]:
                s["uris"].append(redact(u.group(1), 200))
            if e["client"] and e["client"] not in s["clients"] and len(s["clients"]) < 20:
                s["clients"].append(e["client"])
        d = _PHP_DISABLED.search(msg)
        f = _PHP_FILE.search(msg)
        path = (f.group(1) or f.group(2)) if f else None
        if d and len(disabled) < MAX_FINDINGS:
            disabled.append(e | {"function": d.group(1), "php_file": path})
        if _PHP_EVAL.search(msg) and len(evals) < MAX_FINDINGS:
            evals.append(e | {"php_file": path})
        if path and (_UPLOAD_DIR.search(path) or _WRITABLE.match(path)) and path not in php_seen and len(upload_php) < MAX_FINDINGS:
            php_seen.add(path)
            upload_php.append(e | {"php_file": path})
        g = _CGI.match(msg)
        if g and len(cgi) < MAX_FINDINGS:
            out = g.group(1)
            cls = classify_cmd(out)
            if cls or _CGI_STDERR.search(out):
                cgi.append(e | {"classes": cls, "stderr": redact(out, 200)})
        c2 = _CRASH.match(msg)
        if c2 and c2.group(3) in ("4", "6", "7", "8", "11"):
            crashes.append(e | {"child_pid": int(c2.group(1)), "signal": c2.group(2).strip(), "signo": int(c2.group(3))})
        if _LIFECYCLE.match(msg) and len(life) < 100:
            life.append({"line": e["line"], "time": e["time"], "code": e["code"], "message": redact(msg, 160)})
    bursts = sorted((c | {"codes": dict(sorted(c["codes"].items(), key=lambda x: -x[1])[:10])} for c in per_client.values() if c["count"] >= ERROR_BURST),
                    key=lambda c: -c["count"])[:MAX_FINDINGS]
    times = [e["time"] for e in ev if e["time"]]
    return {"by_level": by_level, "by_module": dict(sorted(by_module.items(), key=lambda x: -x[1])[:30]), "attack": list(attack.values()),
            "modsecurity": sorted(modsec.values(), key=lambda s: -s["count"])[:MAX_FINDINGS], "php_disabled": disabled, "php_eval": evals,
            "php_in_upload": upload_php, "cgi_stderr": cgi, "crashes": {"count": len(crashes), "first": crashes[0] if crashes else None,
            "signals": sorted({c["signal"] for c in crashes})}, "client_bursts": bursts, "lifecycle": life,
            "clients": len(per_client), "first": min(times) if times else "", "last": max(times) if times else ""}


def artifact(k: dict) -> dict:
    ev = k["events"]
    return {"format": "apache_error", "unmatched_lines": k["unmatched_lines"], "truncated": k["truncated"], "entries_total": len(ev),
            "entries": [e | {"message": redact(e["message"], 400)} for e in ev[-300:]], "digest": digest(k)}


def run_apache_error(r, a: dict, ev: str, sha: str) -> None:
    at = lambda line: [EvidenceRef(ev, sha, f"line {line}")]                 # noqa: E731
    d = a["digest"]
    span = f" between {d['first']} and {d['last']} (host local time)" if d["first"] else ""
    r.observation(f"Apache error log: {a['entries_total']} entr(y/ies) by level {d['by_level']}{span}; {d['clients']} client address(es) with errors",
                  basis=[EvidenceRef(ev, sha)], data={"artifact": "apache_error_log", "by_level": d["by_level"], "by_module": d["by_module"]})
    for x in d["attack"]:
        c = x["class"]
        r.finding(f"{x['count']} request(s) matching {c.replace('_', ' ')} recorded in the Apache error log (from {', '.join(x['clients']) or 'unrecorded clients'})",
                  basis=at(x["first"]["line"]), severity=SEV[c], confidence=0.6,
                  detail="Apache logged these requests as errors (rejected, not found or denied), so the entry shows an attempt, not that it worked; check the access "
                         f"log for responses. Examples: {'; '.join(x['examples'])}",
                  data={"rule": f"apache_request_{c}", "count": x["count"], "clients": x["clients"], "examples": x["examples"]})
    for s in d["modsecurity"]:
        r.finding(f"ModSecurity rule {s['rule_id']} matched {s['count']} time(s){' (' + s['msg'] + ')' if s['msg'] else ''}, {s['denied']} request(s) denied",
                  basis=at(s["first"]["line"]), severity="medium" if s["denied"] else "low", confidence=0.6,
                  detail=f"Clients: {', '.join(s['clients']) or 'not recorded'}. URIs: {'; '.join(s['uris']) or 'not recorded'}. A WAF match shows the request "
                         "looked hostile to the rule set; false positives are common for broad rules.",
                  data={"rule": "apache_modsecurity_match", "rule_id": s["rule_id"], "count": s["count"], "denied": s["denied"], "clients": s["clients"],
                        "uris": s["uris"]})
    for e in d["php_disabled"]:
        r.finding(f"PHP code tried to call {e['function']}() (disabled) at {e['time']}" + (f" from {e['php_file']}" if e["php_file"] else ""),
                  basis=at(e["line"]), severity="high", confidence=0.65,
                  detail="Web shells call system()/exec()-style functions to run commands; php.ini blocked this call. Some legitimate applications try them too. "
                         f"Client: {e['client'] or 'not recorded'}.",
                  data={"rule": "apache_php_disabled_function", "function": e["function"], "php_file": e["php_file"], "ip": e["client"], "time": e["time"]})
    for e in d["php_eval"]:
        r.finding(f"PHP error inside eval()'d or assert() code at {e['time']}" + (f" in {e['php_file']}" if e["php_file"] else ""), basis=at(e["line"]),
                  severity="medium", confidence=0.5,
                  detail="Obfuscated web shells and injected code run through eval()/assert(); some frameworks and templating engines use eval() legitimately.",
                  data={"rule": "apache_php_eval_code", "php_file": e["php_file"], "ip": e["client"], "time": e["time"]})
    for e in d["php_in_upload"]:
        r.finding(f"PHP script {e['php_file']} ran from an upload or temporary directory (logged at {e['time']})", basis=at(e["line"]), severity="high",
                  confidence=0.6, detail="Upload and temp directories should hold data, not executed code; a PHP file executing there is how planted web shells "
                                         "show up. Some plugins keep code in such folders.",
                  data={"rule": "apache_php_in_upload_dir", "php_file": e["php_file"], "ip": e["client"], "time": e["time"]})
    for e in d["cgi_stderr"]:
        r.finding(f"CGI script error output looks like command execution at {e['time']}: {e['stderr']}", basis=at(e["line"]), severity="high", confidence=0.55,
                  detail="Shell errors or download-tool output in a CGI script's stderr suggest commands injected into the script (for example Shellshock or an "
                         f"unsanitised parameter). Patterns: {', '.join(e['classes']) or 'tool output'}.",
                  data={"rule": "apache_cgi_command_output", "classes": e["classes"], "ip": e["client"], "time": e["time"]})
    cr = d["crashes"]
    if cr["count"] >= CRASH_MIN:
        r.finding(f"{cr['count']} Apache child process crash(es) ({', '.join(cr['signals'])})", basis=at(cr["first"]["line"]), severity="low", confidence=0.4,
                  detail="Repeated child crashes can come from exploitation attempts against a module, and equally from buggy modules or resource limits.",
                  data={"rule": "apache_child_crashes", "count": cr["count"], "signals": cr["signals"]})
    for c in d["client_bursts"]:
        r.finding(f"{c['count']} error entries for client {c['client']}" + (" (public address)" if is_public(c["client"]) else ""), basis=at(c["first"]["line"]),
                  severity="low", confidence=0.5, detail=f"Many errors from one address is the shape of scanning or brute forcing. Codes: {c['codes']}.",
                  data={"rule": "apache_client_error_burst", "ip": c["client"], "count": c["count"], "codes": c["codes"]})
    for x in d["lifecycle"][:20]:
        r.observation(f"Apache server event at {x['time']}: {x['message']}", basis=at(x["line"]), data={"artifact": "apache_lifecycle", "code": x["code"], "time": x["time"]})
    if a.get("truncated"):
        r.warnings.append("the log has more lines than the parser reads: later lines were not analysed")
    r.warnings.append("Apache error log times are host local time with no zone: they are reported as written and not placed on the UTC timeline. Only the "
                      "default Apache 2.4 ErrorLogFormat is read; error-log entries show what the server rejected or failed on, not successful requests.")
