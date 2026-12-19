# Paddle live catalog (public ids only)

- `price-map.live.json` is for `ARGUS_BILLING_PRICE_MAP` (billing service).
- `checkout.live.json` is for `ARGUS_PORTAL_CHECKOUT` (portal). Replace `client_token` with the public client-side token
  (`live_...`) from Paddle, Developer tools, Authentication. The portal refuses to start while the placeholder is in place.
- Never put an API key, the webhook secret, or anything starting `pdl_` or `ntfset_` in these files.
- The 40% launch offer ends on 2027-02-01 (the site, the portal and the two Paddle discounts all use that date).
