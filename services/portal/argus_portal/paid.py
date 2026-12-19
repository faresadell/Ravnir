"""Paid licences: from the billing ledger to the customer's portal account.

The billing service (vendor side, holds the vendor signing key) issues a licence when Paddle reports an active subscription. This module
copies those licences into the portal so the customer can download them, and emails them once. It never signs anything:

- it holds only PUBLIC keys: every document is verified against them before it is stored, so a forged or altered ledger row is refused;
- a licence signed by a `trial-` key is refused (the product refuses it too): the portal's own trial key cannot reach a paid plan here;
- the customer is found from the checkout's `custom_data.portal_account` (the account id the portal put there), never from a name or an
  email guess. A licence with no matching account is NOT stored and is reported, so an operator assigns it knowingly;
- the ledger is opened read-only; importing the same licence twice changes nothing.
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from typing import Callable

from argus_core import licensing
from argus_core.errors import ValidationError


@dataclass
class ImportReport:
    imported: list = field(default_factory=list)
    already: int = 0
    unmatched: list = field(default_factory=list)      # (license_id, reason)
    rejected: list = field(default_factory=list)       # (license_id, reason)


def read_ledger(path: str) -> list:
    """Licences with the body of the webhook event that caused them. Read-only: the billing ledger is never written from here."""
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        rows = db.execute("SELECT l.license_id, l.subscription_id, l.plan, l.not_after, l.issued_at, l.document, e.body "
                          "FROM licences l JOIN events e ON e.provider=l.provider AND e.event_id=l.event_id ORDER BY l.rowid").fetchall()
    finally:
        db.close()
    return [dict(zip(("license_id", "subscription_id", "plan", "not_after", "issued_at", "document", "body"), r)) for r in rows]


def portal_account_of(body) -> str | None:
    try:
        data = json.loads(body)["data"]
        v = (data.get("custom_data") or {}).get("portal_account")
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    return v if isinstance(v, str) and 1 <= len(v) <= 64 else None


def import_paid(store, rows: list, keys: dict, notify: Callable[[dict, dict], bool] | None = None) -> ImportReport:
    rep = ImportReport()
    for r in rows:
        lid = r["license_id"]
        with store.lock:
            if store.has_paid(lid):
                rep.already += 1
                continue
            try:
                lic = licensing.verify(r["document"], keys)
            except ValidationError as ex:
                rep.rejected.append((lid, f"signature or content refused: {ex}"))
                continue
            if lic.license_id != lid or lic.plan == "trial" or lic.key_id.startswith(licensing.TRIAL_KEY_PREFIX):
                rep.rejected.append((lid, "not a paid licence for this ledger row"))
                continue
            aid = portal_account_of(r["body"])
            acc = store.account(aid) if aid else None
            if not acc:
                rep.unmatched.append((lid, "the checkout carried no known portal account"))
                continue
            if acc["disabled_at"]:
                rep.unmatched.append((lid, "the portal account is disabled"))
                continue
            store.add_paid(license_id=lid, account_id=acc["id"], subscription_id=r["subscription_id"], plan=lic.plan,
                           not_after=lic.not_after.isoformat(), issued_at=lic.issued_at.isoformat(), document=r["document"])
            store.audit("billing", "paid_licence_imported", acc["id"], f"{lid} {lic.plan}")
        rep.imported.append(lid)
        if notify and notify(acc, {"license_id": lid, "plan": lic.plan, "not_after": lic.not_after.isoformat()}):
            store.mark_paid_emailed(lid)
    return rep
