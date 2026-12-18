"""Rules over the Google Drive desktop client log. Facts come from the Drive requests the client logged: an InsertFile request records that the client
sent a new file to the named account, not that it arrived. Entry times carry their UTC offset, so uploads go on the UTC timeline."""
from __future__ import annotations

import re

from ..errors import ValidationError
from .results import EvidenceRef
from .timeline import TimestampError

MAX_FINDINGS = 50
MAX_TIMELINE = 300
BULK_MIN = 50
# Containers and data stores whose upload moves a lot of data, or a whole mailbox, database or password vault, in one file.
_BULK_EXT = re.compile(r"\.(?:zip|7z|rar|tar|tgz|gz|bz2|xz|zst|cab|iso|vhdx?|vmdk|ova|sql|bak|dump|dmp|mdb|accdb|sqlite3?|db|pst|ost|kdbx?|psafe3|wallet|pfx|p12|pem|key|ntds\.dit)$", re.I)


def digest(k: dict) -> dict:
    ups = k["uploads"]
    new = [u for u in ups if u["op"] == "InsertFile"]
    risky = [u for u in new if u["name"] and _BULK_EXT.search(u["name"])][:MAX_FINDINGS]
    levels: dict = {}
    for e in k["entries"]:
        levels[e["level"]] = levels.get(e["level"], 0) + 1
    times = [e["time"] for e in k["entries"] if e["time"]]
    offsets = sorted({e["utc_offset"] for e in k["entries"]})[:10]
    return {"uploads_new": len(new), "uploads_revision": len(ups) - len(new), "removals": len(k["removals"]), "folders": k["folders"][:100],
            "accounts": k["accounts"], "risky_uploads": risky, "bulk": len(new) >= BULK_MIN,
            "first_upload": new[0] if new else None, "last_upload": new[-1] if new else None, "by_level": levels, "offsets": offsets,
            "first": min(times) if times else "", "last": max(times) if times else ""}


def artifact(k: dict) -> dict:
    keep = ("line", "time", "level", "pid", "thread", "source")
    return {"format": "gdrive_sync", "entries_total": len(k["entries"]), "unmatched_lines": k["orphan_lines"], "truncated": k["truncated"],
            "entries": [{x: e[x] for x in keep} | {"message": e["message"].split("\n", 1)[0][:300]} for e in k["entries"][-200:]],
            "uploads": k["uploads"][:MAX_TIMELINE], "removals": k["removals"][:100], "digest": digest(k)}


def run_gdrive(r, a: dict, ev: str, sha: str) -> None:
    at = lambda line: [EvidenceRef(ev, sha, f"line {line}")]                 # noqa: E731
    d = a["digest"]
    acct = ", ".join(list(d["accounts"])[:3]) or "an unrecorded account"
    span = f" from {d['first']} to {d['last']} (UTC; offsets {d['offsets']})" if d["first"] else ""
    r.observation(f"Google Drive client log: {a['entries_total']} entr(y/ies){span}; account(s) {acct}; {d['uploads_new']} new file upload(s), "
                  f"{d['uploads_revision']} revision upload(s), {d['removals']} removal request(s)", basis=[EvidenceRef(ev, sha)],
                  data={"artifact": "gdrive_sync_log", "accounts": d["accounts"], "by_level": d["by_level"], "uploads_new": d["uploads_new"],
                        "uploads_revision": d["uploads_revision"], "removals": d["removals"]})
    for f in d["folders"][:30]:
        r.observation(f"Local folder '{f['name'] or '?'}' added to Google Drive backup at {f['time']}", basis=at(f["line"]),
                      data={"artifact": "gdrive_backup_folder", "name": f["name"], "time": f["time"]})
    for u in a["uploads"][:MAX_TIMELINE]:
        try:
            r.timeline_event("cloud.gdrive_upload", f"{'new file' if u['op'] == 'InsertFile' else 'new revision'} {u['name'] or '(name not logged)'} to {acct}"[:200],
                             u["time"], ts_kind="iso", basis=at(u["line"]), source_field="Google Drive client log time (with its UTC offset)",
                             data={"op": u["op"], "name": u["name"], "reason": u["reason"]})
        except (ValidationError, TimestampError):
            pass
    for u in d["risky_uploads"]:
        r.finding(f"Google Drive client uploaded '{u['name']}' to {acct} at {u['time']}", basis=at(u["line"]), severity="medium", confidence=0.6,
                  detail="An archive, disk image, database, mailbox, key store or password vault sent to a cloud account moves a lot of data, or a whole "
                         "store of credentials or mail, in one file: a common exfiltration step. Backups of a user's own files look the same; check whose account it is.",
                  data={"rule": "gdrive_archive_upload", "name": u["name"], "account": list(d["accounts"])[:1]})
    if d["bulk"]:
        f0, f1 = d["first_upload"], d["last_upload"]
        r.finding(f"Google Drive client uploaded {d['uploads_new']} new file(s) to {acct} between {f0['time']} and {f1['time']}", basis=at(f0["line"]),
                  severity="medium", confidence=0.5,
                  detail=f"At least {BULK_MIN} new files sent to a cloud account in one log is how bulk copying out of an organisation through a sync client looks. "
                         "A first sync of a user's folders looks the same.",
                  data={"rule": "gdrive_bulk_upload", "count": d["uploads_new"], "account": list(d["accounts"])[:1]})
    if d["uploads_new"] + d["uploads_revision"] > MAX_TIMELINE:
        r.warnings.append(f"only the first {MAX_TIMELINE} uploads are placed on the timeline")
    if a["truncated"]:
        r.warnings.append("the log has more lines than the parser reads: later lines were not analysed")
    r.warnings.append("Google Drive client logs record the requests the client made; a file name in an upload request is not proof the upload completed. "
                      "The account is the one named in the client's request lines.")
