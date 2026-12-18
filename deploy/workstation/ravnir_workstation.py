"""Ravnir Workstation launcher (Windows, macOS, Linux). One examiner, this machine only: every service listens on 127.0.0.1.

  ravnir-workstation init       create the data folder, keys and the two accounts (administrator + examiner)
  ravnir-workstation start      start the API, the analysis runner and the console, then open the browser (--no-browser to skip)
  ravnir-workstation stop       stop everything this launcher started
  ravnir-workstation status

Runs on the Python interpreter shipped inside the bundle (python/), so nothing has to be installed. Passwords are generated into files
only you can read; they are never printed. Data lives in ARGUS_WORKSTATION_HOME, by default:
  Windows  %LOCALAPPDATA%\\Ravnir Workstation
  macOS    ~/Library/Application Support/Ravnir Workstation
  Linux    ~/.local/share/ravnir-workstation
The folder is restricted to you when it is created: mode 0700 on macOS and Linux, an ACL with only your account on Windows."""
from __future__ import annotations

import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

WINDOWS = os.name == "nt"
HERE = Path(__file__).resolve().parents[1]                     # the unpacked bundle
SERVICES = ("api", "runner", "web")
PY_PATH = [HERE / "app" / "packages" / "core", HERE / "app" / "services" / "api", HERE / "app" / "services" / "runner",
           HERE / "app" / "packages" / "client", HERE / "lib"]
BOOT = ("import os, runpy, sys; sys.path[:0] = os.environ['ARGUS_WS_PATH'].split(os.pathsep); m = sys.argv.pop(1); sys.argv[0] = m; "
        "runpy.run_module(m, run_name='__main__', alter_sys=True)")
sys.path[:0] = [str(p) for p in PY_PATH]
from argus_core import compat  # noqa: E402  (the bundle's own copy, found through PY_PATH)


class Fail(Exception):
    pass


def default_home() -> Path:
    if os.environ.get("ARGUS_WORKSTATION_HOME"):
        return Path(os.environ["ARGUS_WORKSTATION_HOME"])
    if WINDOWS:
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "Ravnir Workstation"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Ravnir Workstation"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "ravnir-workstation"


HOME = default_home()
S, RUN, LOGS, DATA, ENGINE = HOME / "secrets", HOME / "run", HOME / "logs", HOME / "data", HOME / "engine"
API_PORT = int(os.environ.get("ARGUS_WORKSTATION_API_PORT", "18700"))
WEB_PORT = int(os.environ.get("ARGUS_WORKSTATION_WEB_PORT", "18701"))
NODE = HERE / "node" / ("node.exe" if WINDOWS else "bin/node")


def base_env() -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ARGUS_", "PYTHON"))}
    env.update({"ARGUS_WS_PATH": os.pathsep.join(str(p) for p in PY_PATH), "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONUTF8": "1", "ARGUS_ENV": "workstation", "ARGUS_AUTH": "session", "ARGUS_DB_BACKEND": "sqlite",
                "ARGUS_DATA_DIR": str(DATA), "ARGUS_MFA_KEY_FILE": str(S / "mfa.key"),
                "ARGUS_EXPORT_SIGNING_KEY_FILE": str(S / "export-signing.pem")})
    keys = os.environ.get("ARGUS_WORKSTATION_LICENSE_KEYS")
    if keys:                                                    # test builds only; release builds refuse extra licence keys
        env["ARGUS_LICENSE_PUBLIC_KEYS"] = keys
    return env


def py(module: str, *args: str) -> list:
    return [sys.executable, "-I", "-c", BOOT, module, *args]


def cli(*args: str, **extra: str) -> None:
    r = subprocess.run(py("argus_core.cli", *args), env={**base_env(), **extra}, cwd=str(HOME), capture_output=True, text=True)
    if r.returncode != 0:                                       # the CLI never prints secrets; its error says what went wrong
        raise Fail(f"'{args[0]}' failed: {(r.stderr or r.stdout).strip()[-600:]}")


def write_secret(path: Path, text: str) -> None:
    fd = compat.os_open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, nofollow=True)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(text + "\n")


def new_password() -> str:
    return "Ws-" + secrets.token_urlsafe(18) + "-7!"


# ---- processes ---------------------------------------------------------------------------------------------------------------------------
def alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if WINDOWS:
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        h = k32.OpenProcess(0x1000, False, pid)                 # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        try:
            code = ctypes.c_ulong()
            return bool(k32.GetExitCodeProcess(h, ctypes.byref(code))) and code.value == 259   # STILL_ACTIVE
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def pid_of(svc: str) -> int:
    try:
        return int((RUN / f"{svc}.pid").read_text().strip())
    except (OSError, ValueError):
        return 0


def running(svc: str) -> bool:
    return alive(pid_of(svc))


def port_free(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) != 0


def spawn(svc: str, argv: list, env: dict) -> None:
    log = open(LOGS / f"{svc}.log", "ab")
    kw: dict = {"stdin": subprocess.DEVNULL, "stdout": log, "stderr": subprocess.STDOUT, "env": env, "cwd": str(HOME), "close_fds": True}
    if WINDOWS:                                                 # own process group, no console window, survives the launcher exiting
        kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS
    else:
        kw["start_new_session"] = True
    p = subprocess.Popen(argv, **kw)
    log.close()
    (RUN / f"{svc}.pid").write_text(f"{p.pid}\n")


def wait_http(url: str, pid: int, seconds: int = 90) -> bool:
    for _ in range(seconds):
        try:
            urllib.request.urlopen(url, timeout=2)
            return True
        except OSError:
            if not alive(pid):
                return False
            time.sleep(1)
    return False


def kill(pid: int) -> None:
    if WINDOWS:                                                 # the whole tree (node and Python children); SQLite's journal makes this safe
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)
        return
    import signal
    for sig, tries in ((signal.SIGTERM, 20), (signal.SIGKILL, 10)):
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            return
        except PermissionError:
            os.kill(pid, sig)
        for _ in range(tries):
            if not alive(pid):
                return
            time.sleep(0.5)


# ---- commands ----------------------------------------------------------------------------------------------------------------------------
def cmd_init() -> int:
    if (HOME / "initialised").exists():
        raise Fail(f"already initialised: {HOME}")
    HOME.mkdir(parents=True, exist_ok=True)
    compat.restrict_to_user(HOME)                               # first, so everything created inside inherits it (Windows ACL)
    for d in (S, RUN, LOGS, DATA, ENGINE):
        d.mkdir(exist_ok=True)
        compat.restrict_to_user(d)
    write_secret(S / "mfa.key", secrets.token_hex(32))
    r = subprocess.run(py("argus_core.export", "keygen", "--out", str(S / "export-signing.pem")), env=base_env(), cwd=str(S),
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise Fail(f"export key generation failed: {r.stderr.strip()[-600:]}")
    (S / "export-fingerprint.json").write_text(r.stdout)
    for n in ("admin", "examiner", "runner"):
        write_secret(S / f"{n}-password", new_password())
    session = str(S / "admin.session")
    cli("bootstrap-admin", "--username", "admin", ARGUS_PASSWORD_FILE=str(S / "admin-password"))
    cli("login", "--username", "admin", ARGUS_SESSION_FILE=session, ARGUS_PASSWORD_FILE=str(S / "admin-password"))
    try:
        cli("user-create", "--username", "examiner", "--role", "examiner", ARGUS_SESSION_FILE=session,
            ARGUS_PASSWORD_FILE=str(S / "examiner-password"))
        cli("user-create", "--username", "argus-runner", "--role", "service", ARGUS_SESSION_FILE=session,
            ARGUS_PASSWORD_FILE=str(S / "runner-password"))
    finally:
        try:
            cli("logout", ARGUS_SESSION_FILE=session)
        except Fail:
            pass
        Path(session).unlink(missing_ok=True)
    (HOME / "initialised").touch()
    start = "ravnir-workstation.cmd start" if WINDOWS else "ravnir-workstation start"
    print(f"""Ravnir Workstation is initialised in {HOME}

  Administrator (licence, accounts):  admin     password in {S / 'admin-password'}
  Examiner (cases and evidence):      examiner  password in {S / 'examiner-password'}

Change both passwords after the first sign-in. Install your licence as the administrator (System > Licence):
without one, Ravnir opens read-only. Then run: {start}""")
    return 0


def cmd_start(no_browser: bool) -> int:
    if not (HOME / "initialised").exists():
        raise Fail("run 'ravnir-workstation init' first")
    for svc in SERVICES:
        if running(svc):
            raise Fail(f"already running ({svc}); use 'ravnir-workstation stop'")
    for port, var in ((API_PORT, "ARGUS_WORKSTATION_API_PORT"), (WEB_PORT, "ARGUS_WORKSTATION_WEB_PORT")):
        if not port_free(port):
            raise Fail(f"port {port} is in use (set {var})")
    env = base_env()
    spawn("api", py("argus_api"), {**env, "ARGUS_API_HOST": "127.0.0.1", "ARGUS_API_PORT": str(API_PORT)})
    if not wait_http(f"http://127.0.0.1:{API_PORT}/readyz", pid_of("api")):
        cmd_stop(quiet=True)
        raise Fail(f"the API did not start; see {LOGS / 'api.log'}")
    spawn("runner", py("argus_runner", "serve"), {**env, "ARGUS_RUNNER_USERNAME": "argus-runner",
                                                 "ARGUS_RUNNER_PASSWORD_FILE": str(S / "runner-password"),
                                                 "ARGUS_RUNNER_STATE_DIR": str(ENGINE)})
    web_env = {k: v for k, v in os.environ.items() if not k.startswith(("ARGUS_", "NODE_"))}
    web_env.update({"ARGUS_API_URL": f"http://127.0.0.1:{API_PORT}", "ARGUS_COOKIE_SECURE": "0", "HOSTNAME": "127.0.0.1",
                    "PORT": str(WEB_PORT), "NODE_ENV": "production"})
    spawn("web", [str(NODE), str(HERE / "web" / "server.js")], web_env)
    if not wait_http(f"http://127.0.0.1:{WEB_PORT}/api/health", pid_of("web")):
        cmd_stop(quiet=True)
        raise Fail(f"the console did not start; see {LOGS / 'web.log'}")
    url = f"http://127.0.0.1:{WEB_PORT}"
    print(f"Ravnir Workstation is running: {url}")
    if not no_browser:
        try:
            webbrowser.open(url)
        except webbrowser.Error:
            pass
    return 0


def cmd_stop(quiet: bool = False) -> int:
    for svc in reversed(SERVICES):
        pid = pid_of(svc)
        if alive(pid):
            kill(pid)
        (RUN / f"{svc}.pid").unlink(missing_ok=True)
    if not quiet:
        print("stopped")
    return 0


def cmd_status() -> int:
    rc = 0
    for svc in SERVICES:
        if running(svc):
            print(f"{svc}: running (pid {pid_of(svc)})")
        else:
            print(f"{svc}: stopped")
            rc = 3
    return rc


def main(argv: list) -> int:
    cmd = argv[0] if argv else ""
    if not WINDOWS:
        os.umask(0o077)                                         # everything the launcher and its services create is private
    try:
        if cmd == "init":
            return cmd_init()
        if cmd == "start":
            return cmd_start("--no-browser" in argv[1:])
        if cmd == "stop":
            return cmd_stop()
        if cmd == "status":
            return cmd_status()
    except Fail as e:
        print(f"ravnir-workstation: {e}", file=sys.stderr)
        return 1
    print(__doc__.split("\n\n")[1])
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
