"""Portal database (SQLite, WAL, file created 0600).

Secrets are never stored in the clear: passwords are Argon2id hashes, and email links and session cookies are stored as SHA-256 of
random tokens, so a copy of the database cannot be used to sign in or to activate anything. The audit table refuses UPDATE and DELETE."""
from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, company TEXT NOT NULL, country TEXT NOT NULL,
  password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('customer', 'admin')), created_at TEXT NOT NULL,
  verified_at TEXT, disabled_at TEXT, last_login_at TEXT, marketing INTEGER NOT NULL DEFAULT 0,
  totp_sealed TEXT, totp_counter INTEGER NOT NULL DEFAULT -1);
CREATE TABLE IF NOT EXISTS email_tokens (
  token_hash TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id), purpose TEXT NOT NULL CHECK (purpose IN ('verify', 'reset')),
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id), csrf TEXT NOT NULL, created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS trials (
  license_id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id), issued_at TEXT NOT NULL, not_after TEXT NOT NULL,
  issued_by TEXT NOT NULL, reason TEXT NOT NULL, document TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS paid_licences (
  license_id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id), subscription_id TEXT NOT NULL, plan TEXT NOT NULL,
  not_after TEXT NOT NULL, issued_at TEXT NOT NULL, imported_at TEXT NOT NULL, document TEXT NOT NULL, emailed_at TEXT);
CREATE TABLE IF NOT EXISTS downloads (
  account_id TEXT NOT NULL REFERENCES accounts(id), file TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
  detail TEXT NOT NULL, ip TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TABLE IF NOT EXISTS reviews (
  id TEXT PRIMARY KEY, account_id TEXT NOT NULL UNIQUE REFERENCES accounts(id), name TEXT NOT NULL, role TEXT NOT NULL, org TEXT NOT NULL,
  stars INTEGER NOT NULL CHECK (stars BETWEEN 1 AND 5), text TEXT NOT NULL, consent INTEGER NOT NULL CHECK (consent = 1),
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')), created_at TEXT NOT NULL, decided_at TEXT, decided_by TEXT);
CREATE INDEX IF NOT EXISTS trials_account ON trials(account_id);
CREATE INDEX IF NOT EXISTS sessions_account ON sessions(account_id);
"""

ACCOUNT_COLS = ("id", "email", "name", "company", "country", "role", "created_at", "verified_at", "disabled_at", "last_login_at", "marketing")


def now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(d: datetime) -> str:
    return d.astimezone(timezone.utc).isoformat()


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(32)


class Store:
    def __init__(self, path: str, clock=now_utc) -> None:
        if path != ":memory:" and not os.path.exists(path):
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("PRAGMA journal_mode=WAL" if path != ":memory:" else "PRAGMA journal_mode=MEMORY")
        self._db.executescript(SCHEMA)
        self.clock = clock
        self.lock = threading.RLock()

    def close(self) -> None:
        self._db.close()

    def _one(self, q: str, args=()) -> tuple | None:
        return self._db.execute(q, args).fetchone()

    # ---- accounts --------------------------------------------------------------------------------------------------------------------
    def account_by_email(self, email: str) -> dict | None:
        r = self._one(f"SELECT {', '.join(ACCOUNT_COLS)}, password_hash FROM accounts WHERE email=?", (email,))
        return {**dict(zip(ACCOUNT_COLS, r[:-1])), "password_hash": r[-1]} if r else None

    def account(self, account_id: str) -> dict | None:
        r = self._one(f"SELECT {', '.join(ACCOUNT_COLS)} FROM accounts WHERE id=?", (account_id,))
        return dict(zip(ACCOUNT_COLS, r)) if r else None

    def create_account(self, *, email, name, company, country, password_hash, role="customer", verified=False, marketing=False) -> str:
        aid = "acc_" + secrets.token_hex(8)
        t = iso(self.clock())
        self._db.execute("INSERT INTO accounts (id, email, name, company, country, password_hash, role, created_at, verified_at, marketing) "
                         "VALUES (?,?,?,?,?,?,?,?,?,?)", (aid, email, name, company, country, password_hash, role, t, t if verified else None,
                                                          1 if marketing else 0))
        return aid

    def set_password(self, account_id: str, password_hash: str) -> None:
        self._db.execute("UPDATE accounts SET password_hash=? WHERE id=?", (password_hash, account_id))

    def mark_verified(self, account_id: str) -> None:
        self._db.execute("UPDATE accounts SET verified_at=COALESCE(verified_at, ?) WHERE id=?", (iso(self.clock()), account_id))

    def set_totp(self, account_id: str, sealed: str) -> None:
        self._db.execute("UPDATE accounts SET totp_sealed=?, totp_counter=-1 WHERE id=?", (sealed, account_id))

    def totp(self, account_id: str) -> tuple:
        r = self._one("SELECT totp_sealed, totp_counter FROM accounts WHERE id=?", (account_id,))
        return (r[0], r[1]) if r else (None, -1)

    def use_totp_counter(self, account_id: str, counter: int) -> bool:
        """Record the time step a code was accepted for; refuses a step at or before the last one (no replay)."""
        with self.lock:
            cur = self._db.execute("UPDATE accounts SET totp_counter=? WHERE id=? AND totp_counter<?", (counter, account_id, counter))
            return cur.rowcount == 1

    def set_disabled(self, account_id: str, disabled: bool) -> None:
        self._db.execute("UPDATE accounts SET disabled_at=? WHERE id=?", (iso(self.clock()) if disabled else None, account_id))
        if disabled:
            self._db.execute("DELETE FROM sessions WHERE account_id=?", (account_id,))

    def touch_login(self, account_id: str) -> None:
        self._db.execute("UPDATE accounts SET last_login_at=? WHERE id=?", (iso(self.clock()), account_id))

    def accounts(self, q: str = "", limit: int = 200, offset: int = 0) -> list:
        sql = f"SELECT {', '.join(ACCOUNT_COLS)} FROM accounts"
        args: tuple = ()
        if q:
            like = f"%{q.lower()}%"
            sql += " WHERE lower(email) LIKE ? OR lower(name) LIKE ? OR lower(company) LIKE ?"
            args = (like, like, like)
        sql += " ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?"
        return [dict(zip(ACCOUNT_COLS, r)) for r in self._db.execute(sql, args + (limit, offset))]

    # ---- email tokens ----------------------------------------------------------------------------------------------------------------
    def issue_email_token(self, account_id: str, purpose: str, ttl: timedelta) -> str:
        tok = new_token()
        t = self.clock()
        with self.lock:
            # A new link replaces the older unused ones for the same purpose: only the latest email works.
            self._db.execute("UPDATE email_tokens SET used_at=? WHERE account_id=? AND purpose=? AND used_at IS NULL",
                             (iso(t), account_id, purpose))
            self._db.execute("INSERT INTO email_tokens VALUES (?,?,?,?,?,NULL)", (token_hash(tok), account_id, purpose, iso(t), iso(t + ttl)))
        return tok

    def consume_email_token(self, token: str, purpose: str) -> str | None:
        """The account id if the token is valid, unused, unexpired and for this purpose; marks it used. One use only."""
        if not token or len(token) > 200:
            return None
        h = token_hash(token)
        t = iso(self.clock())
        with self.lock:
            r = self._one("SELECT account_id, expires_at, used_at, purpose FROM email_tokens WHERE token_hash=?", (h,))
            if not r or r[2] is not None or r[3] != purpose or r[1] <= t:
                return None
            self._db.execute("UPDATE email_tokens SET used_at=? WHERE token_hash=?", (t, h))
            return r[0]

    def recent_email_tokens(self, account_id: str, purpose: str, since: datetime) -> int:
        return self._one("SELECT count(*) FROM email_tokens WHERE account_id=? AND purpose=? AND created_at>=?",
                         (account_id, purpose, iso(since)))[0]

    # ---- sessions --------------------------------------------------------------------------------------------------------------------
    def create_session(self, account_id: str, ttl: timedelta) -> tuple:
        tok, csrf = new_token(), new_token()
        t = self.clock()
        self._db.execute("INSERT INTO sessions VALUES (?,?,?,?,?)", (token_hash(tok), account_id, csrf, iso(t), iso(t + ttl)))
        return tok, csrf

    def session(self, token: str) -> dict | None:
        if not token or len(token) > 200:
            return None
        r = self._one("SELECT s.account_id, s.csrf, s.expires_at FROM sessions s JOIN accounts a ON a.id=s.account_id "
                      "WHERE s.token_hash=? AND a.disabled_at IS NULL", (token_hash(token),))
        if not r or r[2] <= iso(self.clock()):
            return None
        acc = self.account(r[0])
        return {"account": acc, "csrf": r[1]} if acc else None

    def end_session(self, token: str) -> None:
        self._db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(token),))

    def end_all_sessions(self, account_id: str) -> None:
        self._db.execute("DELETE FROM sessions WHERE account_id=?", (account_id,))

    # ---- trials and downloads --------------------------------------------------------------------------------------------------------
    def add_trial(self, *, license_id, account_id, not_after, issued_by, reason, document) -> None:
        self._db.execute("INSERT INTO trials VALUES (?,?,?,?,?,?,?)",
                         (license_id, account_id, iso(self.clock()), not_after, issued_by, reason, document))

    def trials(self, account_id: str | None = None) -> list:
        cols = ("license_id", "account_id", "issued_at", "not_after", "issued_by", "reason")
        q, args = f"SELECT {', '.join(cols)} FROM trials", ()
        if account_id:
            q, args = q + " WHERE account_id=?", (account_id,)
        return [dict(zip(cols, r)) for r in self._db.execute(q + " ORDER BY issued_at DESC, rowid DESC", args)]

    def trial_document(self, license_id: str, account_id: str | None = None) -> str | None:
        q, args = "SELECT document FROM trials WHERE license_id=?", (license_id,)
        if account_id:
            q, args = q + " AND account_id=?", (license_id, account_id)
        r = self._one(q, args)
        return r[0] if r else None

    # ---- paid licences: signed by the vendor key in the billing service, copied here so the customer can download them ----------------
    def has_paid(self, license_id: str) -> bool:
        return self._one("SELECT 1 FROM paid_licences WHERE license_id=?", (license_id,)) is not None

    def add_paid(self, *, license_id, account_id, subscription_id, plan, not_after, issued_at, document) -> None:
        self._db.execute("INSERT INTO paid_licences (license_id, account_id, subscription_id, plan, not_after, issued_at, imported_at, document) "
                         "VALUES (?,?,?,?,?,?,?,?)", (license_id, account_id, subscription_id, plan, not_after, issued_at, iso(self.clock()), document))

    def mark_paid_emailed(self, license_id: str) -> None:
        self._db.execute("UPDATE paid_licences SET emailed_at=? WHERE license_id=?", (iso(self.clock()), license_id))

    def paid(self, account_id: str | None = None) -> list:
        cols = ("license_id", "account_id", "subscription_id", "plan", "not_after", "issued_at", "emailed_at")
        q, args = f"SELECT {', '.join(cols)} FROM paid_licences", ()
        if account_id:
            q, args = q + " WHERE account_id=?", (account_id,)
        return [dict(zip(cols, r)) for r in self._db.execute(q + " ORDER BY not_after DESC, rowid DESC", args)]

    def paid_document(self, license_id: str, account_id: str | None = None) -> str | None:
        q, args = "SELECT document FROM paid_licences WHERE license_id=?", (license_id,)
        if account_id:
            q, args = q + " AND account_id=?", (license_id, account_id)
        r = self._one(q, args)
        return r[0] if r else None

    def record_download(self, account_id: str, file: str) -> None:
        self._db.execute("INSERT INTO downloads VALUES (?,?,?)", (account_id, file, iso(self.clock())))

    def downloads(self, account_id: str) -> list:
        return [{"file": r[0], "at": r[1]} for r in self._db.execute(
            "SELECT file, at FROM downloads WHERE account_id=? ORDER BY at DESC, rowid DESC LIMIT 100", (account_id,))]

    # ---- audit and figures -----------------------------------------------------------------------------------------------------------
    def audit(self, actor: str, action: str, target: str = "", detail: str = "", ip: str = "") -> None:
        self._db.execute("INSERT INTO audit (at, actor, action, target, detail, ip) VALUES (?,?,?,?,?,?)",
                         (iso(self.clock()), actor, action, target, detail[:500], ip[:64]))

    def audit_log(self, limit: int = 200, target: str | None = None) -> list:
        cols = ("seq", "at", "actor", "action", "target", "detail", "ip")
        q, args = f"SELECT {', '.join(cols)} FROM audit", ()
        if target:
            q, args = q + " WHERE target=? OR actor=?", (target, target)
        return [dict(zip(cols, r)) for r in self._db.execute(q + " ORDER BY seq DESC LIMIT ?", args + (limit,))]

    # ---- reviews: written by a signed-in customer, published only after an admin approves them ------------------------------------
    REVIEW_COLS = ("id", "account_id", "name", "role", "org", "stars", "text", "status", "created_at", "decided_at", "decided_by")

    def save_review(self, account_id: str, name: str, role: str, org: str, stars: int, text: str) -> str:
        """One review per account. Writing it again replaces the text and sends it back for approval."""
        rid = "rv_" + secrets.token_hex(8)
        self._db.execute("INSERT INTO reviews (id, account_id, name, role, org, stars, text, consent, status, created_at) "
                         "VALUES (?,?,?,?,?,?,?,1,'pending',?) ON CONFLICT(account_id) DO UPDATE SET name=excluded.name, role=excluded.role, "
                         "org=excluded.org, stars=excluded.stars, text=excluded.text, status='pending', created_at=excluded.created_at, "
                         "decided_at=NULL, decided_by=NULL", (rid, account_id, name, role, org, stars, text, iso(self.clock())))
        return self._one("SELECT id FROM reviews WHERE account_id=?", (account_id,))[0]

    def review_of(self, account_id: str) -> dict | None:
        r = self._one(f"SELECT {', '.join(self.REVIEW_COLS)} FROM reviews WHERE account_id=?", (account_id,))
        return dict(zip(self.REVIEW_COLS, r)) if r else None

    def reviews(self, status: str | None = None) -> list:
        q, args = f"SELECT {', '.join(self.REVIEW_COLS)} FROM reviews", ()
        if status:
            q, args = q + " WHERE status=?", (status,)
        return [dict(zip(self.REVIEW_COLS, r)) for r in self._db.execute(q + " ORDER BY created_at DESC", args)]

    def decide_review(self, review_id: str, status: str, by: str) -> dict | None:
        if status not in ("approved", "rejected"):
            raise ValueError("status")
        self._db.execute("UPDATE reviews SET status=?, decided_at=?, decided_by=? WHERE id=?", (status, iso(self.clock()), by, review_id))
        r = self._one(f"SELECT {', '.join(self.REVIEW_COLS)} FROM reviews WHERE id=?", (review_id,))
        return dict(zip(self.REVIEW_COLS, r)) if r else None

    def figures(self) -> dict:
        t = self.clock()
        week = iso(t - timedelta(days=7))
        one = lambda q, a=(): self._one(q, a)[0]
        return {
            "accounts": one("SELECT count(*) FROM accounts WHERE role='customer'"),
            "verified": one("SELECT count(*) FROM accounts WHERE role='customer' AND verified_at IS NOT NULL"),
            "signups_7d": one("SELECT count(*) FROM accounts WHERE role='customer' AND created_at>=?", (week,)),
            "trials": one("SELECT count(*) FROM trials"),
            "trials_active": one("SELECT count(*) FROM trials WHERE not_after>?", (iso(t),)),
            "downloads_7d": one("SELECT count(*) FROM downloads WHERE at>=?", (week,)),
            "disabled": one("SELECT count(*) FROM accounts WHERE disabled_at IS NOT NULL"),
            "reviews_pending": one("SELECT count(*) FROM reviews WHERE status='pending'"),
        }
