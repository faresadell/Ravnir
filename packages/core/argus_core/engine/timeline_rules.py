"""Windows Timeline (ActivitiesCache.db) rules, reached through the browser-history agent for SQLite evidence. Deterministic, hedged; the
parser (parsers/wintimeline.py) never reads clipboard content."""
from __future__ import annotations

import re

from ..errors import ValidationError
from .parsers.mft import is_executable
from .parsers.useract import USER_FOLDERS
from .results import EvidenceRef, Result
from .timeline import TimestampError

USER_WRITABLE = re.compile(r"(\\users\\[^\\]+\\(downloads|appdata|desktop|documents)\\|\\temp\\|\\windows\\temp\\|\\programdata\\|\\users\\public\\|\\\$recycle\.bin\\)", re.I)
DUAL_USE = re.compile(r"(^|[\\/%])(psexec(64)?|paexec|mimikatz|procdump(64)?|rclone|adfind|sharphound|rubeus|lazagne|netscan|advanced_ip_scanner|"
                      r"anydesk|atera\w*|screenconnect\.\w+|splashtop\w*|ngrok|plink|megasync)\.exe$", re.I)
MAX_FINDINGS = 20
MAX_EVENTS = 1000


def run_timeline(ev: str, sha: str, t: dict) -> Result:
    whole = EvidenceRef(ev, sha)
    acts = t["activities"]
    r = Result("partial" if t["truncated"] else "ok", f"Windows Timeline: {t['activities_total']} activit(y/ies), {len(t['apps'])} application(s)",
               output={"counts": {"activities": t["activities_total"], "read": len(acts), "pending_operations": t["pending_operations"]}}, evidence_refs=[whole])
    clips = sum(1 for a in acts if a["clipboard_present"])
    r.observation(f"Windows Timeline: {t['activities_total']} activities ({', '.join(f'{k} {v}' for k, v in t['types'].items())}); most frequent: "
                  + ", ".join(f"{a} ({n})" for a, n in t["apps"][:6]), basis=[whole],
                  data={"artifact": "windows_timeline", "types": t["types"], "apps": t["apps"][:50], "pending_operations": t["pending_operations"],
                        "clipboard_entries": clips, "devices": sorted({a["device"] for a in acts if a["device"]})[:20]})
    seen, n = set(), 0
    for a in acts:
        app = a["app"] or ""
        if not app or app in seen or n >= MAX_FINDINGS:
            continue
        loc = [EvidenceRef(ev, sha, f"Activity {a['id']}")]
        when = f"{a['type_name']} activity at {a['start']}" + (f", {a['duration_s']} s in focus" if a["duration_s"] else "")
        if DUAL_USE.search(app):
            seen.add(app)
            n += 1
            r.finding(f"Windows Timeline: dual-use tool used: {app}", basis=loc, severity="medium", confidence=0.5,
                      detail=f"{when}. Remote-access, credential and transfer tools like this are used by intruders and by administrators.",
                      data={"rule": "timeline_dual_use_tool", "app": app, "start": a["start"]})
        elif (app.startswith(USER_FOLDERS) or USER_WRITABLE.search(app)) and is_executable(app):
            seen.add(app)
            n += 1
            r.finding(f"Windows Timeline: program in a user-writable folder: {app}", basis=loc, severity="low", confidence=0.4,
                      detail=f"{when}. Malware is often run from these folders; installers and portable tools are too.",
                      data={"rule": "timeline_user_writable_program", "app": app, "start": a["start"]})
    events = 0
    for a in acts:
        if events >= MAX_EVENTS or not a["start"] or a["type_name"] not in ("open", "in_focus"):
            continue
        what = a["display_text"] or a["content"] or a["app"] or "(unknown)"
        try:
            r.timeline_event("win.timeline_activity", f"{a['type_name']}: {a['app'] or '?'} - {what}"[:400], a["start"], ts_kind="iso",
                             basis=[EvidenceRef(ev, sha, f"Activity {a['id']}")], source_field="Activity.StartTime (Unix seconds, UTC)",
                             data={"app": a["app"], "type": a["type_name"], "end": a["end"], "duration_s": a["duration_s"]})
            events += 1
        except (ValidationError, TimestampError):
            pass
    if t["truncated"]:
        r.warnings.append(f"Only the {len(acts)} most recent of {t['activities_total']} activities were read")
    if events >= MAX_EVENTS:
        r.warnings.append(f"Timeline limited to {MAX_EVENTS} Windows Timeline events")
    if clips:
        r.warnings.append(f"{clips} clipboard activit(y/ies) exist; their content was deliberately not read")
    r.warnings.append("Windows Timeline holds only what Activity History recorded for this account (it can be disabled; entries expire after about "
                      "30 days); content URIs lose their query strings; focus durations are as the application reported them")
    return r
