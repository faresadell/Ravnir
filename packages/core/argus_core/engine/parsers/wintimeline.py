"""Windows Timeline / Activity History (%LOCALAPPDATA%\\ConnectedDevicesPlatform\\<account>\\ActivitiesCache.db, Windows 10 1803 and later):
SQLite, read from BYTES with the stdlib sqlite3 (in-memory `deserialize`, `query_only`): no file is opened or written, no journal is replayed.

Read: the Activity table (and the count of ActivityOperation rows waiting to sync). Per activity: type (5 open/launch, 6 application in
focus, 10 clipboard, 16 copy/paste), application (AppId JSON: the first entry's application and platform; a known-folder GUID prefix is
shown as %Folder%), Payload JSON display text, description, content URI and active duration, start/end/last-modified times (Unix seconds,
UTC), device id. Clipboard payloads (ClipboardPayload) can hold copied secrets: their CONTENT IS NEVER READ INTO THE OUTPUT, only that one
exists and its length. Content URIs lose their query strings.

What it shows: that Windows recorded the activity for this account (Activity History must be enabled; entries expire, by default after
about 30 days). Type 6 durations are what the application reported as focus time."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Optional

from .linuxart import redact
from .useract import KNOWN_FOLDERS

MAX_ACTIVITIES = 5000
TYPES = {2: "notification", 3: "backup_restore", 5: "open", 6: "in_focus", 10: "clipboard", 11: "system", 12: "system", 15: "system", 16: "copy_paste"}
MIN_TS, MAX_TS = 631152000, 4102444800


def _ts(v) -> Optional[str]:
    if not isinstance(v, (int, float)) or not MIN_TS <= v <= MAX_TS:
        return None
    return datetime.fromtimestamp(v, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _json(v):
    if isinstance(v, bytes):
        v = v.decode("utf-8", "replace")
    if not isinstance(v, str) or not v.strip():
        return None
    try:
        return json.loads(v)
    except ValueError:
        return None


def _clean(s, n=600) -> Optional[str]:
    if not isinstance(s, str) or not s:
        return None
    return "".join(c if c.isprintable() else "?" for c in s)[:n]


def app_of(app_id) -> tuple:
    """(application, platform) from the AppId JSON list: the first entry, a known-folder GUID prefix shown as %Folder%."""
    j = _json(app_id)
    if not isinstance(j, list) or not j or not isinstance(j[0], dict):
        return None, None
    e = next((x for x in j if isinstance(x, dict) and x.get("platform") in ("windows_win32", "x_exe_path")), j[0])
    a = str(e.get("application") or "")
    if a.startswith("{") and "}" in a and a[1:a.index("}")].lower() in KNOWN_FOLDERS:
        a = f"%{KNOWN_FOLDERS[a[1:a.index('}')].lower()]}%" + a[a.index("}") + 1:]
    return _clean(a, 400), _clean(str(e.get("platform") or ""), 40)


def is_timeline(con) -> bool:
    names = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    return "Activity" in names and "ActivityOperation" in names


def read(con) -> dict:
    cols = {r[1] for r in con.execute("PRAGMA table_info(Activity)")}
    want = [c for c in ("Id", "AppId", "ActivityType", "Payload", "ClipboardPayload", "StartTime", "EndTime", "LastModifiedTime", "PlatformDeviceId",
                        "ExpirationTime", "IsLocalOnly") if c in cols]
    total = con.execute("SELECT COUNT(*) FROM Activity").fetchone()[0]
    rows = con.execute(f"SELECT {', '.join(want)} FROM Activity ORDER BY StartTime DESC LIMIT {MAX_ACTIVITIES}").fetchall() if "StartTime" in want else []
    out, apps = [], {}
    for row in rows:
        r = dict(zip(want, row))
        app, platform = app_of(r.get("AppId"))
        p = _json(r.get("Payload")) or {}
        p = p if isinstance(p, dict) else {}
        clip = r.get("ClipboardPayload")
        t = r.get("ActivityType")
        a = {"id": r["Id"].hex() if isinstance(r.get("Id"), bytes) else _clean(str(r.get("Id")), 64), "type": t, "type_name": TYPES.get(t, "other"),
             "app": app, "platform": platform, "display_text": _clean(p.get("displayText"), 300), "app_display_name": _clean(p.get("appDisplayName"), 120),
             "description": _clean(p.get("description"), 300), "content": redact(p["contentUri"], 400) if isinstance(p.get("contentUri"), str) else None,
             "duration_s": p.get("activeDurationSeconds") if isinstance(p.get("activeDurationSeconds"), (int, float)) else None,
             "start": _ts(r.get("StartTime")), "end": _ts(r.get("EndTime")), "last_modified": _ts(r.get("LastModifiedTime")),
             "device": _clean(str(r.get("PlatformDeviceId") or ""), 120) or None, "local_only": bool(r.get("IsLocalOnly")),
             "clipboard_present": bool(clip), "clipboard_length": len(clip) if isinstance(clip, (bytes, str)) else 0}
        out.append(a)
        if app:
            apps[app] = apps.get(app, 0) + 1
    ops = con.execute("SELECT COUNT(*) FROM ActivityOperation").fetchone()[0]
    return {"kind": "windows_timeline", "activities_total": total, "activities": out, "truncated": total > len(out),
            "apps": sorted(apps.items(), key=lambda kv: (-kv[1], kv[0]))[:200], "pending_operations": ops,
            "types": {TYPES.get(k, str(k)): v for k, v in con.execute("SELECT ActivityType, COUNT(*) FROM Activity GROUP BY ActivityType").fetchall()}}


def parse(data: bytes) -> dict:
    con = sqlite3.connect(":memory:")
    try:
        con.deserialize(data)
        con.execute("PRAGMA query_only = ON")
        if not is_timeline(con):
            raise ValueError("not a Windows Timeline database (no Activity and ActivityOperation tables)")
        return read(con)
    except sqlite3.DatabaseError as e:
        raise ValueError(f"SQLite: {e}"[:200])
    finally:
        con.close()
