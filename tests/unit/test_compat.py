"""The platform layer (argus_core.compat) and the code that depends on it, on Linux, macOS and Windows (CI runs this file on all three).
No test here is skipped to make a platform pass: a platform-specific expectation is asserted for that platform."""
import hashlib
import io
import os
import stat
import subprocess
import sys
import textwrap
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from argus_core import compat  # noqa: E402
from argus_core.errors import ToolUnavailableError, ValidationError  # noqa: E402
from argus_core.store import EvidenceStore  # noqa: E402

EVIDENCE = b"line one\r\nline two\n\x00\x1a\xff binary tail\r" * 50       # CR/LF, NUL, Ctrl-Z (text-mode EOF on Windows) and high bytes


def test_binary_round_trip_is_byte_exact(tmp_path):
    p = tmp_path / "f.bin"
    fd = compat.os_open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, EVIDENCE)
    os.close(fd)
    fd = compat.os_open(p, os.O_RDONLY, nofollow=True)
    try:
        assert os.read(fd, len(EVIDENCE) + 10) == EVIDENCE
    finally:
        os.close(fd)


def _symlink(target: Path, link: Path) -> bool:
    try:
        link.symlink_to(target)
        return True
    except (OSError, NotImplementedError):          # Windows without Developer Mode or the symlink privilege
        return False


def test_nofollow_refuses_a_symlink(tmp_path):
    target = tmp_path / "real"
    target.write_bytes(b"x")
    link = tmp_path / "link"
    if not _symlink(target, link):
        assert compat.WINDOWS, "only Windows may lack the privilege to create symbolic links"
        return
    with pytest.raises(OSError):
        os.close(compat.os_open(link, os.O_RDONLY, nofollow=True))
    os.close(compat.os_open(link, os.O_RDONLY))           # without nofollow the link is followed


def test_private_file_rule(tmp_path):
    p = tmp_path / "secret"
    fd = compat.os_open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    compat.restrict_to_user(p)
    assert compat.private_file_ok(os.stat(p))
    assert not compat.private_file_ok(os.stat(tmp_path))           # a folder is never a secret file
    if not compat.WINDOWS:
        os.chmod(p, 0o640)
        assert not compat.private_file_ok(os.stat(p))


def test_restrict_to_user_on_a_folder(tmp_path):
    d = tmp_path / "home"
    d.mkdir()
    compat.restrict_to_user(d)
    if compat.WINDOWS:
        out = subprocess.run(["icacls", str(d)], capture_output=True, text=True, check=True).stdout
        entries = [ln.replace(str(d), "").strip() for ln in out.splitlines() if ":(" in ln]
        assert entries and all(os.environ["USERNAME"].lower() in e.lower() for e in entries), entries
        assert not any("(I)" in e for e in entries), "inherited entries were not removed"
    else:
        assert stat.S_IMODE(d.stat().st_mode) == 0o700
        assert compat.dir_not_shared_writable(d.stat())


def test_lock_is_exclusive_across_processes(tmp_path):
    p = tmp_path / "lock"
    fd = compat.os_open(p, os.O_RDWR | os.O_CREAT, 0o600)
    compat.lock(fd)
    try:
        probe = textwrap.dedent(f"""
            import os, sys
            sys.path.insert(0, {str(ROOT / 'packages' / 'core')!r})
            from argus_core import compat
            fd = compat.os_open({str(p)!r}, os.O_RDWR)
            try:
                compat.lock(fd, blocking=False)
            except OSError:
                sys.exit(3)
            sys.exit(0)
        """)
        assert subprocess.run([sys.executable, "-c", probe]).returncode == 3, "a second process took a held lock"
    finally:
        compat.unlock(fd)
        os.close(fd)
    fd = compat.os_open(p, os.O_RDWR)
    compat.lock(fd, blocking=False)                       # released: free again
    compat.unlock(fd)
    os.close(fd)


def test_hostname():
    assert compat.hostname() and compat.hostname() != "unknown"


def test_evidence_store_keeps_bytes_exact_and_read_only(tmp_path):
    src = tmp_path / "evidence.bin"
    src.write_bytes(EVIDENCE)
    store = EvidenceStore(tmp_path / "store")
    eid = str(uuid.uuid4())
    staged = store.stage(src, max_bytes=1 << 20, evidence_id=eid)
    assert staged.digests.sha256 == hashlib.sha256(EVIDENCE).hexdigest()
    rel = store.commit(staged, eid)
    store.release(staged)
    obj = store.path_for(rel)
    assert obj.read_bytes() == EVIDENCE
    assert not obj.stat().st_mode & 0o222                    # read-only (POSIX 0444; Windows read-only attribute)
    assert store.dispose_object(eid) is True                  # the read-only object can still be disposed of (Windows needs a chmod first)
    assert not obj.exists()


def test_evidence_store_from_a_stream(tmp_path):
    store = EvidenceStore(tmp_path / "store")
    staged = store.stage(io.BytesIO(EVIDENCE), max_bytes=1 << 20)
    assert staged.digests.sha256 == hashlib.sha256(EVIDENCE).hexdigest()
    store.discard(staged)


def test_evidence_store_refuses_a_symlinked_source(tmp_path):
    real = tmp_path / "real.bin"
    real.write_bytes(b"x")
    link = tmp_path / "link.bin"
    if not _symlink(real, link):
        assert compat.WINDOWS
        return
    with pytest.raises(ValidationError):
        EvidenceStore(tmp_path / "store").stage(link, max_bytes=100)


def test_external_tools_fail_closed_without_a_confinement_backend(tmp_path):
    from argus_core.analysis import runner
    from argus_core.engine import sandboxed
    exe = sys.executable
    if compat.WINDOWS:
        assert not compat.CONFINEMENT_AVAILABLE
        with pytest.raises(ToolUnavailableError):
            runner.run_isolated([exe, "-c", "print(1)"], cwd=str(tmp_path))
        with pytest.raises(OSError):
            sandboxed.run_bounded([exe, "-c", "print(1)"])
        assert sandboxed.landlock_abi() == 0 and not sandboxed.seccomp_inet_supported()
    elif sys.platform == "darwin":
        assert sandboxed.landlock_abi() == 0 and not sandboxed.seccomp_inet_supported()
        if not runner.network_isolation_available():
            with pytest.raises(ToolUnavailableError):     # no unshare on macOS: a tool is refused, not run without network isolation
                runner.run_isolated([exe, "-c", "print(1)"], cwd=str(tmp_path))
        r = sandboxed.run_bounded([exe, "-c", "print('ok')"], want_net_isolation=False)
        assert r["stdout"].strip() in ("ok", b"ok") and r["isolation"]["rlimits"]["as_mb"] is None   # not enforced there, so not claimed
    else:
        assert compat.CONFINEMENT_AVAILABLE
