"""Windows Timeline ActivitiesCache.db with the Activity / ActivityOperation columns publicly documented for Windows 10 1803+ (e.g. by the
WxTCmd and kacos2000 research): SYNTHETIC test data written with the stdlib sqlite3, not taken from a Windows system."""
import json
import sqlite3
import uuid

COLS = ("Id BLOB PRIMARY KEY, AppId TEXT, PackageIdHash TEXT, AppActivityId TEXT, ActivityType INT, ActivityStatus INT, ParentActivityId BLOB, "
        "Tag TEXT, \"Group\" TEXT, MatchId TEXT, LastModifiedTime DATETIME, ExpirationTime DATETIME, Payload BLOB, Priority INT, IsLocalOnly INT, "
        "PlatformDeviceId TEXT, CreatedInCloud DATETIME, StartTime DATETIME, EndTime DATETIME, LastModifiedOnClient DATETIME, GroupAppActivityId TEXT, "
        "ClipboardPayload BLOB, EnterpriseId TEXT, OriginalPayload BLOB, OriginalLastModifiedOnClient DATETIME, ETag INT")


def app_id(application, platform="windows_win32"):
    return json.dumps([{"application": application, "platform": platform}, {"application": application, "platform": "packageId"}])


def database(activities, operations=0) -> bytes:
    """activities: [dict(app, type, start, end=None, display=None, content=None, duration=None, clipboard=None, device="dev1")]."""
    con = sqlite3.connect(":memory:")
    con.execute(f"CREATE TABLE Activity ({COLS})")
    con.execute(f"CREATE TABLE ActivityOperation (OperationOrder INTEGER PRIMARY KEY, {COLS.replace(' PRIMARY KEY', '')})")
    for n, a in enumerate(activities):
        payload = {k: v for k, v in (("displayText", a.get("display")), ("appDisplayName", a.get("app_name")), ("contentUri", a.get("content")),
                                     ("activeDurationSeconds", a.get("duration")), ("type", "UserEngaged" if a["type"] == 6 else None)) if v is not None}
        con.execute("INSERT INTO Activity (Id, AppId, ActivityType, LastModifiedTime, Payload, IsLocalOnly, PlatformDeviceId, StartTime, EndTime, "
                    "ClipboardPayload) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (uuid.UUID(int=n + 1).bytes, app_id(a["app"]), a["type"], a["start"] + 5, json.dumps(payload).encode(), 0, a.get("device", "dev1"),
                     a["start"], a.get("end") or 0, a.get("clipboard")))
    for i in range(operations):
        con.execute("INSERT INTO ActivityOperation (OperationOrder, Id) VALUES (?, ?)", (i + 1, uuid.UUID(int=1000 + i).bytes))
    con.commit()
    return con.serialize()
