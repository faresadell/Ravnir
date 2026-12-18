"""Automatic trial licences. The portal holds a TRIAL-ONLY signing key (key id starting with `trial-`): the product refuses any
non-trial licence signed with such a key (argus_core.licensing.TRIAL_KEY_PREFIX), so this key can never grant a paid plan."""
from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta, timezone

from argus_core import licensing

from .store import iso


class TrialIssuer:
    def __init__(self, private_key, key_id: str, days: int = 14) -> None:
        if not key_id.startswith(licensing.TRIAL_KEY_PREFIX):
            raise ValueError(f"the portal's key id must start with {licensing.TRIAL_KEY_PREFIX!r} (a trial-only key)")
        if not 1 <= days <= licensing.TRIAL_MAX.days:
            raise ValueError(f"trial days must be 1-{licensing.TRIAL_MAX.days}")
        self.key, self.key_id, self.days = private_key, key_id, days
        # Self-check: what we sign must verify under the product's own rules.
        probe = self._payload("probe", "Probe", datetime(2030, 1, 1, tzinfo=timezone.utc))
        licensing.verify(licensing.sign(probe, private_key, key_id), {key_id: private_key.public_key()})

    def _payload(self, license_id: str, customer: str, start) -> dict:
        return {"license_id": license_id, "customer": customer, "plan": "trial", "deployment": "self_hosted",
                "issued_at": iso(start), "not_before": iso(start), "not_after": iso(start + timedelta(days=self.days))}

    def issue(self, customer: str, start) -> dict:
        lid = "TRIAL-" + secrets.token_hex(6).upper()
        payload = self._payload(lid, customer[:200], start)
        doc = licensing.sign(payload, self.key, self.key_id)
        return {"license_id": lid, "not_after": payload["not_after"], "document": json.dumps(doc, indent=2, sort_keys=True)}

    def public_key_line(self) -> str:
        return licensing.public_key_line(self.key_id, self.key.public_key())
