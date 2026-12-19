# Legal review (prepared without a lawyer)

The owner asked for the legal work to be done here. This document records what was done and what it does **not** replace.

**Status update (2026-12-19):** the owner stated that a lawyer has reviewed these texts and set `legal_reviewed: true`. That is the owner's attestation; it was not verified here and no reviewer name or date is recorded in the repository.

**Original status: drafts.** The texts below were written from how Ravnir actually works (the code and the launch ledger). They have not
been reviewed by a qualified lawyer in the company's jurisdiction. `site/site.json` keeps `legal_reviewed: false` until that review
happens, and the release build of the website refuses to run while it is false. Setting it to true is the owner's decision, after
a lawyer has read the texts.

## Texts drafted

| File | Content |
|---|---|
| `site/legal/privacy.html` | Privacy notice: the website (no cookies, no scripts, no third parties; hosting logs), enquiries, customers (Paddle as merchant of record, offline licences, support bundles without evidence), what we never receive, retention, rights |
| `site/legal/terms.html` | Website and purchase terms: quotes and orders, Paddle, evaluation licences (14 days), expiry to read-only, support, liability cap, governing law |
| `site/legal/eula.html` | End-user licence: grant per deployment and seats, restrictions (no bypassing licence, audit or integrity controls), customer data stays with the customer, third-party components, expiry and termination, 90-day warranty, liability, export control |

Values the owner must supply in `site/site.json` (the release gate refuses placeholders and undefined tokens): `company`,
`contact_email`, `support_email`, `jurisdiction`.

## Facts the texts rely on (checked against the code)

- Licence checks are offline; licences are not revoked remotely; an expired licence makes the installation read-only (docs/LICENSING.md).
- Evaluation licences last up to 14 days.
- Support bundles contain no evidence, names or hashes (ledger row "Support diagnostics without evidence").
- Billing goes through Paddle (ledger row "Billing (Paddle)"); Paddle is merchant of record by the owner's decision.
- One installation per customer (owner decision, 2026-12).
- The website sets no cookies and makes no third-party requests (tests/unit/test_site.py; checked in Chromium).

## Third-party licences

Python dependencies bundled in the workstation build (read from package metadata of the built bundle on 2026-12-18): MIT,
BSD-3-Clause, Apache-2.0 OR BSD-3-Clause (cryptography), MIT-0 (cffi), MIT-CMU (pillow), PSF-2.0 (typing_extensions), BSD (reportlab).
Console: Next.js and React (MIT), lucide-react (ISC). Website typeface: Archivo (SIL OFL 1.1, text in `site/assets/archivo-OFL.txt`).
No copyleft licence was found among bundled components. Existing decisions stay in force: Volatility 3 and tshark are never bundled,
SigmaHQ rules are not redistributed, Atlas-Community is reference only (docs/LICENSE_MATRIX.md).

## Questions for the lawyer

1. Governing law and courts, and whether consumer-law carve-outs are needed (sales are business to business).
2. The liability cap (12 months of fees) and the 90-day warranty: acceptable in the chosen jurisdiction?
3. Data protection: the company is controller for enquiries and customer records only; confirm no processor agreement is needed
   because no customer evidence reaches the company. Confirm the support-bundle process keeps that true.
4. Export control classification of the software (forensic and encryption functions).
5. Whether Paddle's buyer terms need to be linked from the order flow.
6. Use of the words "court" and "defend" in marketing copy (the site says "evidence that may end up in court"; it makes no
   admissibility claim).
