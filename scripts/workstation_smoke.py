#!/usr/bin/env python3
"""Smoke test of a built Ravnir Workstation bundle, exactly as a customer would use it.

  python scripts/workstation_smoke.py dist/workstation/ravnir-workstation-<v>-<platform>.(tar.gz|zip)

Runs on Windows, macOS and Linux (CI runs it on each, on the bundle built there). In a fresh temporary directory it:
  1. checks the archive's .sha256 and every file against SHA256SUMS;
  2. runs `init`, checks that the secrets are private (0600 files in a 0700 folder; on Windows an ACL that names only the current
     user, no inherited entries) and that no password appears in the output;
  3. runs `start --no-browser` and checks that the API and console answer on 127.0.0.1 only;
  4. signs in as the examiner: with no licence the instance is read-only (creating a case is refused);
  5. installs an Individual licence (one seat) signed by an EPHEMERAL test key as the administrator; the runner's service account must
     not take that seat; the examiner can now create a case and upload evidence;
  6. runs `stop` and checks that no process it started is left.
The smoke test itself needs Python 3.11+ with `cryptography` (to sign the ephemeral licence); the bundle runs on its own Python.
Nothing here uses a real vendor key: the test key is trusted only through ARGUS_WORKSTATION_LICENSE_KEYS, which release builds refuse."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def listeners(ports) -> set:
    """(address, port) of LISTEN sockets on the given ports: /proc/net/tcp{,6} on Linux, `netstat -an` elsewhere."""
    import ipaddress
    out = set()
    if not Path("/proc/net/tcp").exists():
        text = subprocess.run(["netstat", "-an"], capture_output=True, text=True).stdout
        for line in text.splitlines():
            f = line.split()
            if not f or not any(x in ("LISTEN", "LISTENING") for x in f):
                continue
            local = f[1] if WINDOWS else f[3]                   # Windows: Proto Local Foreign State; macOS: Proto Recv-Q Send-Q Local ...
            sep = local.rfind(":") if WINDOWS else local.rfind(".")
            addr, port = local[:sep].strip("[]"), local[sep + 1:]
            if port.isdigit() and int(port) in ports:
                out.add(("0.0.0.0" if addr == "*" else addr.split("%")[0], int(port)))
        return out
    for fam in ("tcp", "tcp6"):
        try:
            lines = Path(f"/proc/net/{fam}").read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            f = line.split()
            if f[3] != "0A":
                continue
            hexip, hexport = f[1].split(":")
            port = int(hexport, 16)
            if port not in ports:
                continue
            raw = bytes.fromhex(hexip)
            raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))   # kernel stores each 32-bit word little-endian
            ip = ipaddress.ip_address(raw)
            if getattr(ip, "ipv4_mapped", None):
                ip = ip.ipv4_mapped
            out.add((str(ip), port))
    return out


def http(method, url, token=None, body=None, raw=None, headers=None):
    h = dict(headers or {})
    data = raw
    if body is not None:
        data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
    if token:
        h["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def check(cond, what):
    print(("PASS " if cond else "FAIL ") + what)
    if not cond:
        raise SystemExit(1)


def private_ok(home: Path) -> "tuple[bool, str]":
    """Secrets are readable by this user only. POSIX: modes. Windows: icacls lists only this user; the data and secrets folders have
    no inherited entry (the files inside inherit the secrets folder's single entry)."""
    secrets = home / "secrets"
    if not WINDOWS:
        files = all(stat.S_IMODE((secrets / f).stat().st_mode) == 0o600 for f in os.listdir(secrets))
        dirs = all(stat.S_IMODE(d.stat().st_mode) == 0o700 for d in (home, secrets))
        return files and dirs, "secret files 0600, data and secrets folders 0700"
    user = os.environ["USERNAME"].lower()
    bad = []
    for p in [home, secrets, *secrets.iterdir()]:
        out = subprocess.run(["icacls", str(p)], capture_output=True, text=True).stdout
        for line in out.splitlines():
            entry = line.replace(str(p), "").strip()
            if ":" not in entry or entry.startswith("Successfully"):
                continue
            who = entry.split(":")[0].lower()
            if ("(i)" in entry.lower() and p.is_dir()) or not (who.endswith("\\" + user) or who == user):
                bad.append(f"{p.name}: {entry}")
    return not bad, f"ACLs name only the current user, none inherited {bad[:4]}"


def unpack(bundle: Path, t: Path) -> Path:
    if bundle.name.endswith(".zip"):
        with zipfile.ZipFile(bundle) as z:
            z.extractall(t)
    else:
        with tarfile.open(bundle) as tf:
            tf.extractall(t, filter="data")
    return next(p for p in t.iterdir() if p.is_dir())


def sums_ok(root: Path) -> "tuple[bool, list]":
    bad = []
    for line in (root / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, name = line.split("  ", 1)
        p = root / name
        if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != digest:
            bad.append(name)
    return not bad, bad[:5]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle")
    a = ap.parse_args()
    sys.path.insert(0, str(ROOT / "packages" / "core"))
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from argus_core import licensing

    bundle = Path(a.bundle).resolve()
    expected = Path(str(bundle) + ".sha256").read_text().split()[0]
    check(hashlib.sha256(bundle.read_bytes()).hexdigest() == expected, "archive matches its .sha256")
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        root = unpack(bundle, t)
        ok, bad = sums_ok(root)
        check(ok, f"every file matches SHA256SUMS {bad}")

        key = Ed25519PrivateKey.generate()
        keys = t / "test-license-keys.txt"
        keys.write_text(licensing.public_key_line("smoke-test", key.public_key()) + "\n")
        home = t / "home"
        api_port, web_port = free_port(), free_port()
        env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "ARGUS_"))}
        env.update({"ARGUS_WORKSTATION_HOME": str(home), "ARGUS_WORKSTATION_API_PORT": str(api_port),
                    "ARGUS_WORKSTATION_WEB_PORT": str(web_port), "ARGUS_WORKSTATION_LICENSE_KEYS": str(keys)})
        launcher = [str(root / "ravnir-workstation.cmd")] if WINDOWS else [str(root / "bin" / "ravnir-workstation")]

        def run(*args):
            return subprocess.run([*launcher, *args], env=env, capture_output=True, text=True, timeout=300)

        def log(name, n=1500):
            p = home / "logs" / f"{name}.log"
            return p.read_text(errors="replace")[-n:] if p.exists() else ""

        r = run("init")
        check(r.returncode == 0, f"init (stdout: {r.stdout.strip()[-300:]} stderr: {r.stderr.strip()[-600:]})")
        secrets = home / "secrets"
        pw = {n: (secrets / f"{n}-password").read_text().strip() for n in ("admin", "examiner", "runner")}
        ok, what = private_ok(home)
        check(ok, what)
        check(not any(p in r.stdout + r.stderr for p in pw.values()), "init prints no password")
        check(run("init").returncode != 0, "a second init is refused")
        pids = []
        try:
            r = run("start", "--no-browser")
            check(r.returncode == 0, f"start (stderr: {r.stderr.strip()[-300:]}; api log: {log('api', 800)}; web log: {log('web', 800)})")
            pids = [int((home / "run" / f"{s}.pid").read_text()) for s in ("api", "runner", "web")]
            web, api = f"http://127.0.0.1:{web_port}", f"http://127.0.0.1:{api_port}"
            st, health = http("GET", web + "/api/health")
            check(st == 200 and health["api"]["ready"], "console and API are up")
            listening = listeners({api_port, web_port})
            check(len(listening) >= 2 and all(addr in ("127.0.0.1", "::1") for addr, _ in listening),
                  f"listening on loopback only {sorted(listening)}")

            st, ex = http("POST", api + "/v1/auth/login", body={"username": "examiner", "password": pw["examiner"]})
            check(st == 200, "examiner signs in")
            st, lic = http("GET", api + "/v1/license", ex["token"])
            check(st == 200 and lic["state"] == "unlicensed" and not lic["writable"], "no licence: read-only")
            st, err = http("POST", api + "/v1/cases", ex["token"], body={"name": "before licence"})
            check(st == 403, f"case creation refused without a licence ({st})")

            now = datetime.now(timezone.utc).replace(microsecond=0)
            doc = licensing.sign({"license_id": "SMOKE-1", "customer": "Smoke test", "plan": "individual", "deployment": "workstation",
                                  "issued_at": now.isoformat(), "not_before": (now - timedelta(minutes=1)).isoformat(),
                                  "not_after": (now + timedelta(days=30)).isoformat()}, key, "smoke-test")
            st, ad = http("POST", api + "/v1/auth/login", body={"username": "admin", "password": pw["admin"]})
            check(st == 200, "administrator signs in")
            st, lic = http("POST", api + "/v1/license", ad["token"], body={"document": json.dumps(doc)})
            check(st == 200 and lic["writable"], f"licence installed ({st} {lic if st != 200 else ''})")
            check(lic["usage"]["seats_used"] == 1 and lic["usage"]["seats_licensed"] == 1,
                  f"the runner's service account takes no seat (seats {lic['usage']})")
            st, case = http("POST", api + "/v1/cases", ex["token"], body={"name": "workstation smoke"})
            check(st == 201, "examiner creates a case")
            data = b"workstation smoke evidence\r\n\x00\x1a binary bytes\n" * 100       # CR/LF, NUL and Ctrl-Z must survive byte-exact
            st, ev = http("POST", f"{api}/v1/cases/{case['id']}/evidence?filename=note.bin", ex["token"], raw=data,
                          headers={"Content-Type": "application/octet-stream"})
            check(st == 201 and ev["sha256"] == hashlib.sha256(data).hexdigest(), "evidence ingested with the right SHA-256")
            r = run("status")
            check(r.returncode == 0 and "runner: running" in r.stdout,
                  f"status: api, runner and console running ({r.stdout.strip()}; runner log: {log('runner')})")
        finally:
            r = run("stop")
        check(r.returncode == 0, "stop")
        time.sleep(1)
        left = [p for p in pids if pid_alive(p)]
        if not WINDOWS:
            left += subprocess.run(["pgrep", "-f", str(root)], capture_output=True, text=True).stdout.split()
        check(not left, f"no process left behind {left}")
        if not WINDOWS:
            subprocess.run(["chmod", "-R", "u+w", str(t)], check=False)
    print("workstation smoke test passed")
    return 0


def pid_alive(pid: int) -> bool:
    if WINDOWS:
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
        return str(pid) in out
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


if __name__ == "__main__":
    sys.exit(main())
