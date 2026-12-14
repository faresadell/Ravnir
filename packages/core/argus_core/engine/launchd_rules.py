"""macOS launchd job rules (LaunchAgents / LaunchDaemons property lists). Deterministic and hedged: a job file says what launchd would start if
the file is installed and loaded, not that it ran."""
from __future__ import annotations

import re

from .results import EvidenceRef, Result

HIGH = ("reverse_shell", "encoded_payload", "download_and_execute", "anti_forensics")
MED = ("privilege_or_account_change", "defense_evasion")
WRITABLE = re.compile(r"^(/private)?/(tmp|var/tmp)/|^/Users/Shared/|^/Users/[^/]+/(Downloads|Library/Caches)/|^/Users/[^/]+/(?:[^/]+/)*\.[^/]+/|^/Library/Caches/")
INTERP = re.compile(r"(^|/)(sh|bash|zsh|dash|python[0-9.]*|perl|ruby|osascript|node)$")
INLINE = ("-c", "-e")
APPLE_HOME = ("/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/", "/Applications/", "/Library/Developer/")


def run_launchd(r: Result, a: dict, ev: str, sha: str) -> None:
    ref = [EvidenceRef(ev, sha, f"Label {a['label']}" if a.get("label") else None)]
    whole = [EvidenceRef(ev, sha)]
    if not a["launchd"]:
        r.observation(f"Property list ({a['encoding']}) that is not a launchd job definition; top-level keys: {', '.join(a['top_keys'][:12]) or '-'}", basis=whole,
                      data={"artifact": "plist", "top_keys": a["top_keys"]})
        r.warnings.append("Only launchd job definitions are analysed; other property lists are listed, not interpreted")
        return
    when = [w for w, on in (("at load", a["run_at_load"]), ("kept alive", a["keep_alive"]), (f"every {a['start_interval']} s", a["start_interval"]),
                            ("on a calendar schedule", a["calendar"]), ("when watched paths change", a["watch_paths"]), ("on queue directories", a["queue_directories"]),
                            ("on socket or Mach service demand", a["sockets"] or a["mach_services"])) if on]
    r.observation(f"launchd job '{a['label']}' runs {a['program']}" + (f" ({', '.join(when)})" if when else " (no start condition declared)")
                  + (" - marked Disabled" if a["disabled"] else ""), basis=ref,
                  data={"artifact": "launchd_job", "label": a["label"], "program": a["program"], "command": a["command"], "run_at_load": a["run_at_load"],
                        "keep_alive": a["keep_alive"], "user_name": a["user_name"], "environment_keys": a["environment_keys"], "encoding": a["encoding"]})
    prog = a["program"] or ""
    persistent = a["run_at_load"] or a["keep_alive"] or bool(a["start_interval"]) or a["calendar"]
    if WRITABLE.search(prog):
        r.finding(f"launchd job '{a['label']}' starts a program from a user-writable or hidden location: {prog}", basis=ref,
                  severity="medium" if persistent else "low", confidence=0.6,
                  detail="Legitimate software installs into /Applications, /Library or /usr/local; jobs pointing into /tmp, /Users/Shared, Downloads, caches "
                         "or dot-folders are a common persistence pattern for malware, and occasionally for developer tools.",
                  data={"rule": "launchd_writable_program", "label": a["label"], "program": prog, "persistent": persistent})
    argv = a["arguments"]
    inline = bool(INTERP.search(prog)) and any(x in INLINE for x in argv[1:3])
    if inline:
        r.finding(f"launchd job '{a['label']}' runs inline interpreter code ({prog.rsplit('/', 1)[-1]} {next(x for x in argv[1:3] if x in INLINE)})", basis=ref,
                  severity="medium", confidence=0.55, detail=f"Command (redacted): {a['command'][:300]}. Inline shell/script code in a job is used by malware to "
                                                         "avoid a file on disk; some management tools do it too.",
                  data={"rule": "launchd_inline_interpreter", "label": a["label"], "program": prog})
    for c in a["command_classes"]:
        sev = "high" if c in HIGH else "medium" if c in MED else "low"
        r.finding(f"launchd job '{a['label']}' command matches '{c}'", basis=ref, severity=sev, confidence=0.7,
                  detail=f"Command (redacted): {a['command'][:300]}. A pattern match on the job's arguments; it does not show that the job was loaded or ran.",
                  data={"rule": "launchd_command_pattern", "class": c, "label": a["label"], "ips": a["ips"]})
    if (a["label"] or "").lower().startswith("com.apple.") and (not prog.startswith(APPLE_HOME) or inline):
        r.finding(f"launchd job uses an Apple label '{a['label']}' but runs {prog}", basis=ref, severity="medium", confidence=0.5,
                  detail="Apple's own jobs run binaries under /System, /usr or /Applications, not inline interpreter code; a com.apple.* label that does otherwise is a known disguise. "
                         "Third-party software occasionally borrows the prefix.",
                  data={"rule": "launchd_apple_label_mimic", "label": a["label"], "program": prog})
    r.warnings.append("A job file shows what launchd would run if the file is installed in a launchd directory and loaded; it does not show that it was loaded "
                      "or when it was written; environment variable values are not read")
