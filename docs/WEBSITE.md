# Website

`scripts/build_site.py` builds the public website from `site/` into `dist/site/`. The output is static HTML with one stylesheet and one
self-hosted typeface (Archivo, SIL OFL 1.1). It has no JavaScript, no cookies, no fonts or analytics from third parties, and a
Content-Security-Policy that allows only its own stylesheet, images and font.

## Design

The layout follows the conventions of enterprise security sites (reviewed on crowdstrike.com and elastic.co on 2026-12-18; splunk.com
refused automated browsers): white pages, a black hero block with rounded corners, a single brand colour (red, `#e3141b`), centred
section headings that set a light line over a bold line, a tabbed capability section with the active tab as a filled pill, dark
cards, and a ticker of facts. Nothing is copied: no logos, images, text or code from those sites.

Motion is CSS only and stops under `prefers-reduced-motion`:

- the hero case illustration plays once on load (hash reveal, verification, findings arriving);
- the fact ticker scrolls and pauses on hover;
- tabs and cards respond to the visitor.

The tabs are radio inputs and labels, so they work without scripts and with the keyboard. The hero case is labelled as an
illustration with example data. The ticker uses only statements from verified claims. There is no customer-logo row, because there
are no customers to show yet. The row lists the evidence types instead.

```
python3 scripts/build_site.py                                              # preview build, with a "Preview build" banner
python3 scripts/build_site.py --release --release-manifest release.json    # publishable build
```

## Claims are tied to the launch ledger

Every feature statement lives in `site/claims.json` and names a row of `docs/LAUNCH_PROGRAM.md`. The build fails when any of these
is true:

- the row does not exist;
- the key matches more than one row;
- the row's status is not **V** (implemented and verified by tests that ran).

The **Current limits** page is generated from every row that is not V, with the gap text from the ledger. When a capability is
downgraded in the ledger, the next build either refuses or moves it to the limits page. Copy outside `claims.json` (hero, security,
pricing) is kept to statements that are also V in the ledger, and it is reviewed with the same rule.

## Release gate

`--release` refuses to build when any of these is true:

- a value in `site/site.json` is still a `[placeholder]`: company, sales and support addresses;
- `legal_reviewed` is false;
- there is no release manifest;
- a download has no `https://` URL or no SHA-256.

Legal pages (`site/legal/privacy.html`, `terms.html`, `eula.html`) are drafts written from how the product works; see
docs/LEGAL_REVIEW.md. Each page shows a visible "Draft, requires legal review" notice until `legal_reviewed` is true. `{{token}}`
values in them come from `site/site.json`. The release gate refuses a token that site.json does not define, and any value that is
still a `[placeholder]`.

The download page shows files only from a release manifest. Without one, it says there is no public release. It never shows a
placeholder link.

## Pricing

`pricing_mode` is `contact` (the owner's decision): plans are described and prices are quoted on request. Public prices are refused
until they are decided and implemented.

## Hosting

The site is hosted on Vercel, connected to the GitHub repository. `vercel.json` at the repository root does three things:

- builds with `python3 scripts/build_site.py --out dist/site`, so every deploy runs the claim check;
- serves `dist/site`;
- sets these response headers, because a `<meta>` policy cannot set them:

- `Content-Security-Policy: frame-ancestors 'none'`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: no-referrer`
- `Strict-Transport-Security`
- `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `X-Frame-Options: DENY`

A Vercel deployment is a **preview** build (with the preview notice). A release build needs `--release`, and therefore the company
details, reviewed legal texts and a release manifest. The domain comes later; the owner connects it in Vercel.

## Tests

`tests/unit/test_site.py` covers:

- the real claims all map to V rows;
- an unverified, missing or ambiguous row is refused;
- an unknown ledger status is refused;
- HTML is escaped;
- pages make no remote references and contain no scripts;
- the release gate;
- public pricing is refused.

The pages were also loaded in Chromium with every non-local request recorded. There were none, and the console showed no errors.
