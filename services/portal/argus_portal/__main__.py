"""python -m argus_portal serve [--host 127.0.0.1 --port 8095]
                    create-admin --email EMAIL --name NAME     (asks for a password; prints the authenticator secret ONCE)
                    trial-public-key                           (the line to add to license_keys.txt of a release build)

Configuration: environment variables, see config.py and docs/PORTAL.md."""
from __future__ import annotations

import argparse
import getpass
import os
import sys


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m argus_portal")
    sp = ap.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("serve")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8095)
    c = sp.add_parser("create-admin")
    c.add_argument("--email", required=True)
    c.add_argument("--name", required=True)
    sp.add_parser("trial-public-key")
    a = ap.parse_args(argv)

    from .config import PortalConfigError, build
    try:
        portal = build()
    except PortalConfigError as e:
        print(f"configuration error: {e}", file=sys.stderr)
        return 2

    if a.cmd == "serve":
        import uvicorn

        from .app import create_app
        uvicorn.run(create_app(portal), host=a.host, port=a.port, proxy_headers=True, forwarded_allow_ips=os.environ.get("ARGUS_PORTAL_TRUSTED_PROXIES", "127.0.0.1"),
                    server_header=False, date_header=False)
        return 0
    if a.cmd == "trial-public-key":
        print(portal.issuer.public_key_line())
        return 0
    if a.cmd == "create-admin":
        from argus_core import mfa
        if portal.mfa_box is None:
            print("ARGUS_PORTAL_MFA_KEY_FILE is required for admin accounts (their second factor is encrypted with it)", file=sys.stderr)
            return 2
        email = a.email.strip().lower()
        if portal.store.account_by_email(email):
            print("an account with that email already exists", file=sys.stderr)
            return 1
        pw = os.environ.get("ARGUS_PORTAL_ADMIN_PASSWORD") or getpass.getpass("Admin password (12+ characters): ")
        from argus_core.errors import ValidationError
        try:
            pw = portal.policy.check(pw, email.split("@")[0])
        except ValidationError as e:
            print(f"password refused: {e}", file=sys.stderr)
            return 1
        aid = portal.store.create_account(email=email, name=a.name, company="Ravnir", country="Other", password_hash=portal.hasher.hash(pw),
                                          role="admin", verified=True)
        secret = mfa.new_secret()
        portal.store.set_totp(aid, portal.mfa_box.seal(aid, secret))
        portal.store.audit("cli", "admin_created", aid, email)
        print(f"admin {email} created.\nAdd this to your authenticator app now; it is not shown again:\n  secret: {secret}\n"
              f"  uri:    {mfa.otpauth_uri(secret, email)}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
