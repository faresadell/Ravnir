"""Rules for Windows 11 Program Compatibility Assistant logs (parsers/pca.py). PcaAppLaunchDic.txt lists executables the PCA service saw launched
(Explorer-started programs, mostly) with the last launch time; PcaGeneralDb0/1.txt records compatibility events (abnormal exits, installer
failures) for programs. Presence shows the program ran on this machine; absence proves nothing, because many launches (services, command-line
children) are not tracked."""
from __future__ import annotations

import re

from ..errors import ValidationError
from .results import EvidenceRef, Result
from .timeline import TimestampError

SUSPECT_DIR = re.compile(r"\\(?:users\\public|downloads|appdata\\local\\temp|windows\\temp|temp|\$recycle\.bin|perflogs|programdata)\\", re.I)
OTHER_DRIVE = re.compile(r"^(?:[D-Zd-z]:\\|\\\\)")
MAX_FINDINGS = 50
MAX_TIMELINE = 5000
NAMES = {"pca_launch_dic": "PcaAppLaunchDic.txt (program launches)", "pca_general_db": "PcaGeneralDb (compatibility events)"}


def run_pca(ev: str, sha: str, x: dict, truncated: bool) -> Result:
    from .winagents import DUAL_USE                     # shared tool-name list; imported here to avoid an import cycle
    whole = EvidenceRef(ev, sha)
    es, kind = x["entries"], x["kind"]
    name = NAMES[kind]

    def at(line):
        return [EvidenceRef(ev, sha, f"line {line}")]

    times = sorted(e["time"] for e in es if e["time"])
    r = Result("partial" if truncated or x["truncated"] else "ok", f"PCA {name}: {len(es)} entr{'y' if len(es) == 1 else 'ies'}",
               output={"counts": {"entries": len(es)}}, evidence_refs=[whole])
    r.observation(f"Program Compatibility Assistant {name}: {len(es)} entr{'y' if len(es) == 1 else 'ies'}" + (f", {times[0]} to {times[-1]}" if times else ""),
                  basis=[whole], data={"artifact": "pca", "kind": kind, "first": times[0] if times else None, "last": times[-1] if times else None,
                                       "exit_messages": _top(e["exit_message"] for e in es if e["exit_message"])})
    n_dir = n_tool = n_drive = 0
    for e in es:
        p = e["path"] or ""
        fname = re.split(r"[\\/]", p)[-1]
        when = f"{e['time']} (UTC per community research)" if e["time"] else "an unreadable time"
        what = "last launched" if kind == "pca_launch_dic" else "had a compatibility event"
        if DUAL_USE.search(p) and n_tool < MAX_FINDINGS:
            n_tool += 1
            r.finding(f"Remote-access, credential, discovery or transfer tool ran: {fname}", basis=at(e["line"]), severity="medium", confidence=0.7,
                      detail=f"{p} {what} at {when}. These tools are used by administrators and by intruders alike; check who ran it and why.",
                      data={"rule": "pca_dual_use_tool", "path": p, "time": e["time"], "kind": kind})
        if SUSPECT_DIR.search(p) and n_dir < MAX_FINDINGS:
            n_dir += 1
            r.finding(f"Program ran from a user-writable or staging folder: {p[:200]}", basis=at(e["line"]), severity="medium", confidence=0.6,
                      detail=f"It {what} at {when}. Malware and intrusion tools are commonly started from Temp, Downloads, Users\\Public, ProgramData "
                             "or the Recycle Bin; so are installers and portable tools.",
                      data={"rule": "pca_execution_suspect_path", "path": p, "time": e["time"], "kind": kind})
        elif OTHER_DRIVE.match(p) and n_drive < MAX_FINDINGS:
            n_drive += 1
            r.finding(f"Program ran from another drive or a network share: {p[:200]}", basis=at(e["line"]), severity="low", confidence=0.5,
                      detail=f"It {what} at {when}. A drive letter other than C: or a UNC path can be removable media, a mapped share or a second "
                             "internal disk; the log does not say which.",
                      data={"rule": "pca_execution_other_drive", "path": p, "time": e["time"], "kind": kind})
    tl = 0
    for e in es:
        if tl >= MAX_TIMELINE or not e["time"]:
            continue
        try:
            r.timeline_event("win.pca_last_launch" if kind == "pca_launch_dic" else "win.pca_compat_event",
                             (f"PCA: {e['path']} launched" if kind == "pca_launch_dic" else f"PCA: {e['path']} - {e['exit_message'] or 'compatibility event'}")[:400],
                             e["time"], ts_kind="iso", assume_utc=True, basis=at(e["line"]),
                             source_field="PCA text log time (no zone in the file; UTC according to community research, not Microsoft documentation)",
                             data={"line": e["line"]})
            tl += 1
        except (ValidationError, TimestampError):
            pass
    if truncated or x["truncated"]:
        r.warnings.append("Not every line was read (size or line limit reached)")
    if x["unmatched_lines"]:
        r.warnings.append(f"{x['unmatched_lines']} line(s) did not match the PCA layout and were not interpreted")
    r.warnings.append("PCA tracks programs launched in ways it monitors (mainly from Explorer); a program missing here may still have run. Times are "
                      "taken as UTC following community research; Microsoft does not document the format. Windows 11 22H2 and later only.")
    if tl >= MAX_TIMELINE:
        r.warnings.append(f"Only the first {MAX_TIMELINE} entries were placed on the timeline")
    return r


def _top(vals, n=10):
    c: dict = {}
    for v in vals:
        c[v] = c.get(v, 0) + 1
    return dict(sorted(c.items(), key=lambda kv: -kv[1])[:n])
