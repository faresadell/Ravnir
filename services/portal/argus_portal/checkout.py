"""Paddle checkout settings for the portal's buy page.

Everything here is PUBLIC configuration (a client-side token is meant to be in the browser; price and discount ids are not secrets).
Secrets (the API key, the webhook secret, the licence-signing key) never enter the portal. The file is JSON:

  {"environment": "sandbox" | "production",
   "client_token": "test_..." | "live_...",
   "prices": {"individual": {"monthly": "pri_...", "annual": "pri_..."}, "professional": {...}, "team": {...}},
   "discounts": {"monthly": "dsc_...", "annual": "dsc_..."},          (optional)
   "offer_ends": "2027-01-18"}                                         (optional, the day the launch offer stops)

The environment and the token prefix must agree (test_ with sandbox, live_ with production), so a sandbox token can never be used for
real charges by mistake and the other way round."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import date

PLANS = ("individual", "professional", "team")
CYCLES = ("monthly", "annual")
MAX_EXAMINERS = 10                     # the Team plan is "up to 10 examiners"
_TOKEN = re.compile(r"^(test|live)_[A-Za-z0-9]{20,64}$")
_PRICE, _DISC = re.compile(r"^pri_[a-z0-9]{20,40}$"), re.compile(r"^dsc_[a-z0-9]{20,40}$")


class CheckoutConfigError(Exception):
    pass


@dataclass(frozen=True)
class Checkout:
    environment: str
    client_token: str
    prices: dict
    discounts: dict
    offer_ends: date | None

    def price_id(self, plan: str, cycle: str) -> str | None:
        return self.prices.get(plan, {}).get(cycle)

    def discount_id(self, cycle: str, today: date) -> str | None:
        if self.offer_ends is not None and today > self.offer_ends:
            return None                          # the offer is over: no discount is sent, Paddle would refuse it anyway
        return self.discounts.get(cycle)


def load(path: str) -> Checkout:
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError) as ex:
        raise CheckoutConfigError(f"checkout settings cannot be read: {type(ex).__name__}") from ex
    return parse(doc)


def parse(doc: dict) -> Checkout:
    if not isinstance(doc, dict) or set(doc) - {"environment", "client_token", "prices", "discounts", "offer_ends"}:
        raise CheckoutConfigError("checkout settings: unexpected or missing keys")
    env, tok = doc.get("environment"), doc.get("client_token")
    if env not in ("sandbox", "production"):
        raise CheckoutConfigError("environment must be sandbox or production")
    m = _TOKEN.match(tok or "")
    if not m or (m.group(1) == "test") != (env == "sandbox"):
        raise CheckoutConfigError("client_token must be a test_ token for sandbox or a live_ token for production (never an API key)")
    prices = doc.get("prices")
    if not isinstance(prices, dict) or set(prices) - set(PLANS):
        raise CheckoutConfigError("prices: unknown plan")
    for plan, by in prices.items():
        if not isinstance(by, dict) or set(by) != set(CYCLES) or not all(isinstance(v, str) and _PRICE.match(v) for v in by.values()):
            raise CheckoutConfigError(f"prices.{plan}: needs a pri_ id for monthly and for annual")
    disc = doc.get("discounts", {})
    if not isinstance(disc, dict) or set(disc) - set(CYCLES) or not all(isinstance(v, str) and _DISC.match(v) for v in disc.values()):
        raise CheckoutConfigError("discounts: monthly/annual dsc_ ids only")
    ends = doc.get("offer_ends")
    try:
        ends = date.fromisoformat(ends) if ends else None
    except (TypeError, ValueError) as ex:
        raise CheckoutConfigError("offer_ends must be a date such as 2027-01-18") from ex
    return Checkout(env, tok, {k: dict(v) for k, v in prices.items()}, dict(disc), ends)
