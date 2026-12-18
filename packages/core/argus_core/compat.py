"""Operating-system differences in one place (Linux, macOS, Windows).

ARGUS is developed and verified on Linux. The workstation also runs on macOS and Windows; the code paths below are the only places where
the platforms differ. Everything security-relevant keeps its meaning:

* `os_open(..., nofollow=True)` refuses symbolic links. POSIX: O_NOFOLLOW. Windows has no O_NOFOLLOW: the path is checked with lstat
  first and refused if it is a symbolic link or any other reparse point (junction, mount point). That check and the open are two steps,
  so on Windows the guarantee is weaker against a local attacker racing the check; the data folder is private to the user (see below),
  which is what makes that race unreachable for other users. Windows opens are always binary (O_BINARY): without it, reads translate
  line endings and evidence hashes would be wrong.
* `private_file_ok(st)` is the "owner-only secret file" rule. POSIX: regular file, no group/other permission bits, owned by this user.
  Windows has no permission bits (os.stat reports 0o666): ownership and access are set with an ACL when the workstation creates the
  file (`restrict_to_user`), and this check only requires a regular file.
* `lock(fd)` is an advisory exclusive lock released when the process dies: flock on POSIX, msvcrt.locking on Windows.
* `CONFINEMENT_AVAILABLE` is False on Windows: third-party analysis tools are never started there (fail closed), because none of the
  confinement layers (Landlock, seccomp, namespaces, rlimits) exist. In-process parsers still run.
"""
from __future__ import annotations

import errno
import os
import platform
import stat
import subprocess
import sys

WINDOWS = os.name == "nt"
MACOS = sys.platform == "darwin"
O_BINARY = getattr(os, "O_BINARY", 0)
CONFINEMENT_AVAILABLE = not WINDOWS
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def os_open(path, flags: int, mode: int = 0o777, *, nofollow: bool = False) -> int:
    if not WINDOWS:
        return os.open(path, flags | (os.O_NOFOLLOW if nofollow else 0), mode)
    if nofollow:
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            st = None
        if st is not None and (stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & _REPARSE):
            raise OSError(errno.ELOOP, "refusing to follow a link", os.fspath(path))
    return os.open(path, flags | O_BINARY | getattr(os, "O_NOINHERIT", 0), mode)


def private_file_ok(st: os.stat_result, *, check_owner: bool = True, allow_root: bool = False) -> bool:
    """True if `st` describes an owner-only regular file (see the module docstring for Windows)."""
    if not stat.S_ISREG(st.st_mode):
        return False
    if WINDOWS:
        return True
    if st.st_mode & 0o077:
        return False
    if check_owner and st.st_uid != os.geteuid() and not (allow_root and st.st_uid == 0):
        return False
    return True


def dir_not_shared_writable(st: os.stat_result) -> bool:
    return True if WINDOWS else not st.st_mode & 0o022


def lock(fd: int, *, blocking: bool = True) -> None:
    """Exclusive advisory lock on an open file; raises OSError when `blocking` is False and another process holds it."""
    if WINDOWS:
        import msvcrt
        import time
        os.lseek(fd, 0, os.SEEK_SET)
        while True:
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError:
                if not blocking:
                    raise
                time.sleep(0.05)
    import fcntl
    fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))


def unlock(fd: int) -> None:
    if WINDOWS:
        import msvcrt
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        return
    import fcntl
    fcntl.flock(fd, fcntl.LOCK_UN)


def hostname() -> str:
    return platform.node() or "unknown"


def windows_runner() -> None:
    """Windows only, called by argus_core.analysis before anything imports analysis.runner. runner.py imports `resource` (rlimits), which
    Windows does not have, and it is a file the Capability Registry fingerprints, so it is left byte-identical to the evidenced version.
    Here it is imported with a stand-in `resource` that exists only for that import (removed from sys.modules right after, so no other
    code sees a fake module), and its `run_isolated` is replaced by one that refuses: no third-party tool is ever started on Windows.
    Adapters import `run_isolated` from the module after this, so they get the refusing one."""
    import types
    from .errors import ToolUnavailableError
    if "argus_core.analysis.runner" in sys.modules:
        raise RuntimeError("analysis.runner was imported before the Windows guard")
    stub = types.ModuleType("resource", "stand-in: Windows has no rlimits")

    def setrlimit(*_a):
        raise OSError(errno.ENOSYS, "Windows has no rlimits")
    stub.setrlimit = setrlimit
    for i, n in enumerate(("RLIMIT_CPU", "RLIMIT_AS", "RLIMIT_FSIZE", "RLIMIT_CORE", "RLIMIT_NPROC")):
        setattr(stub, n, i)
    had = sys.modules.get("resource")
    sys.modules["resource"] = stub
    try:
        from .analysis import runner
    finally:
        if had is None:
            sys.modules.pop("resource", None)
        else:
            sys.modules["resource"] = had

    def run_isolated(*_a, **_k):
        raise ToolUnavailableError("external analysis tools are not run on Windows: ARGUS has no confinement backend there (fail closed)")
    runner.run_isolated = run_isolated


def _windows_user_sid() -> str:
    r = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True)
    sid = r.stdout.strip().rsplit(",", 1)[-1].strip().strip('"') if r.returncode == 0 else ""
    if not sid.startswith("S-1-"):
        raise OSError(f"cannot determine the current user's SID: {r.stderr.strip()}")
    return sid


def restrict_to_user(path) -> None:
    """Make `path` (file or folder) accessible to the current user only. POSIX: chmod 0600/0700. Windows: replace the DACL with a
    PROTECTED one (no inheritance from the parent) holding a single full-control entry for the current user's SID, so explicit entries
    for SYSTEM, Administrators or anyone else are removed too; for a folder the entry is inherited by everything created inside.
    Raises OSError if that does not work."""
    p = os.fspath(path)
    if not WINDOWS:
        os.chmod(p, 0o700 if os.path.isdir(p) else 0o600)
        return
    import ctypes
    from ctypes import wintypes
    sddl = f"D:P(A;{'OICI' if os.path.isdir(p) else ''};FA;;;{_windows_user_sid()})"
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    sd = ctypes.c_void_p()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(ctypes.c_wchar_p(sddl), 1, ctypes.byref(sd), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        DACL, PROTECTED_DACL = 0x4, 0x80000000
        adv.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
        if not adv.SetFileSecurityW(p, DACL | PROTECTED_DACL, sd):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        ctypes.WinDLL("kernel32").LocalFree(sd)
