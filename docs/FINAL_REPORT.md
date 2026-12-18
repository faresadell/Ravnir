# Ravnir: final hand-over report

Written 2026-12-18 at commit `8ba7d64` (master = `ccr-5959b24e-crrbva`), for the owner and for the next coding agent (Codex or
another). Read with `AGENTS.md`, `docs/PROJECT_MAP.md` (layout, rules, what is done and missing), `docs/LAUNCH_PROGRAM.md` (the
ledger) and `docs/AI_AGENTS_PLAN.md` (the next program). Where this report and those files disagree, those files win.

## ملخص بالعربي (للمالك)

**Ravnir إيه؟** منصة تحقيق جنائي رقمي واستجابة للحوادث (DFIR). بتتثبت عند كل عميل لوحده، والأدلة مبتخرجش من عنده. الاسم القديم
في الكود ARGUS.

**اللي خلص:**
- **قلب المنتج:**
  - استلام الأدلة وحساب بصماتها أثناء الرفع، وتخزينها للقراءة بس.
  - تحليل بأدوات معزولة من غير شبكة.
  - محرك تحقيق بـ agents متخصصة.
  - نتائج كل واحدة بتقول جت منين.
  - سجل تدقيق متسلسل بالـ hash.
  - تصدير موقّع.
- **حول المنتج:**
  - استجابة للحوادث بموافقة شخصين.
  - صيد التهديدات.
  - جمع الأدلة من الأجهزة من غير remote shell.
  - التراخيص offline بتجربة 14 يوم، والدفع عن طريق Paddle.
  - بوابة العملاء.
  - نسخ desktop.
  - بوابة الإصدار.
- **الموقع** (nirsec.vercel.app):
  - متقسم زي Splunk: رئيسية، وصفحة Investigation، وصفحة Response، وSecurity، وLive demo، وPricing، وDownload.
  - كل صفحة داخلية فيها شريط فوق بأقسامها.
  - فيه إعلان حقيقي 34 ثانية بممثلين رجالة معمولين بالـ AI، وأيقونات 3D، وصفحة الأسعار شهري وسنوي.
  - فيه مساعد "Ask Ravnir".

**الدفتر (ledger):** حوالي 54 قدرة متأكد منها بالاختبارات (V)، و48 متنفذة واتجربت على عينات بس (I)، و8 جزئية (P)، و4 ناقصة (M).
صفحة "Current limits" في الموقع بتتولد من الحالات دي لوحدها.

**المطلوب منك إنت (مش كود):**
- **بيانات واتفاقات:**
  - اسم الشركة والإيميلات.
  - مراجعة قانونية للشروط والخصوصية.
- **حسابات وإعدادات:**
  - ربط الدومين ravnir.org.
  - حساب Paddle.
  - `XAI_API_KEY` في Vercel.
  - استضافة البوابة والـ SMTP.
- **مفاتيح وشهادات:**
  - مفاتيح التوقيع، وتفضل على جهازك بس.
  - شهادات توقيع نسخ Windows وmacOS.

**الخطوة الجاية مع Codex:** برنامج الـ AI agents في `docs/AI_AGENTS_PLAN.md`:
- Director agent والـ agents المتخصصة.
- مساعد جوه الـ console.
- كتالوج أدوات.
- مزوّدين LLM مقفولين افتراضيًا.
- تكامل مع Wireshark وAutopsy لو العميل مثبتهم.

**القواعد اللي Codex لازم يمشي عليها مكتوبة في `AGENTS.md`:**
- مفيش ادعاء من غير اختبار.
- مفيش أسرار في الريبو.
- مفيش LLM يقرر نتيجة.
- مفيش agent عنده shell أو إنترنت مفتوح.
- مفيش force-push.

## 1. State of the repository

| Item | Value |
|---|---|
| Repository | github.com/faresadell/Ravnir (old name argus-dfir; the remote prints "repository moved", pushes still work) |
| Branches | `master` and `ccr-5959b24e-crrbva`, both at `8ba7d64`, nothing unpushed |
| Commits | 269 |
| Website | nirsec.vercel.app (Vercel builds `scripts/build_site.py` from master on every push) |
| Code names | `argus_*` / `ARGUS_*` identifiers stay (renaming breaks migrations and deployments); public name Ravnir |

## 2. Tests: what ran for this report

Results are from this container, on `8ba7d64`.

| Suite | Result |
|---|---|
| `tests/unit/test_site.py` and `tests/portal` | **42 passed** |
| Website overflow check (Chromium, every page at 320, 390, 768, 1024, 1280 and 1440 px) | no horizontal overflow on any page |
| `tests/unit` (full, via `scripts/run_tests.sh`) | **1154 run, 3 failed, 56 skipped**. The run is detailed below. |
| Other suites (integration, api, security, isolation, worker, graph, e2e, billing, perf, tools) | **Not run for this report.** `scripts/run_tests.sh` hit the 10-minute command limit during `tests/integration`. Run them in CI or locally before claiming anything about them. |

The 3 unit failures are `test_release_attestation` ×2 and `test_tool_drift_closure`.
- They are environment failures, already documented as item 8 in `docs/TEST_FAILURES.md`.
- This container has exiftool 12.76 and TSK 4.12 from apt. The evidence is pinned to ExifTool 13.59 and TSK 4.14.
- The release gate therefore correctly reports drift.
- They pass with the pinned builds from `scripts/build_forensic_tools.sh`.
- **Do not re-record capability evidence or lower anything to make them pass.**

## 3. The product (short)

See `docs/PROJECT_MAP.md` §1–§5 for detail.

- **Evidence:**
  - streaming SHA-256/SHA-1/MD5 on intake;
  - read-only originals;
  - custody and audit hash chains;
  - signed case export with a standalone verifier.
- **Analysis:**
  - deterministic engine with specialist agents (`packages/core/argus_core/engine`);
  - third-party tools confined: Landlock, seccomp, no network, private read-only copy, rlimits, timeout;
  - malware is analysed statically, never executed.
- **Verified analysis paths:**
  - Windows EVTX with Sigma (37,364 real records);
  - disk images through TSK;
  - executables through capa, FLOSS and YARA;
  - PDFs through qpdf and ExifTool.
  - About 60 other artifact parsers are implemented and checked on synthetic or public samples (ledger status I).
- **Results:** every finding carries evidence, tool, version, run and basis, labelled observation, hypothesis or finding.
- **Response and hunting:**
  - incidents and reviewed playbooks, with two-person approval;
  - hunt library and bounded query language;
  - IOC import (CSV, STIX 2.1, MISP);
  - legal hold and retention.
- **Endpoints:** enrolment, reviewed collection profiles, signed jobs. No remote shell.
- **Organisation:** Argon2id, deny-by-default RBAC, TOTP, OIDC (P), backup and restore drill, support bundle without evidence.
- **Commercial:**
  - offline signed licences with a 14-day trial;
  - Paddle billing service;
  - customer portal (not hosted yet);
  - desktop bundles (unsigned);
  - release gate with attestation, SBOM and vulnerability gate.

## 4. Ledger snapshot (`docs/LAUNCH_PROGRAM.md`)

Counted from the ledger's status column on `8ba7d64`.

| Status | Rows | Meaning |
|---|---|---|
| V | about 54 | verified by tests that ran |
| I | about 48 | implemented, limited verification (mostly parsers not yet run on a real corpus) |
| P | 8 | partial |
| M | 4 | missing |
| D | 1 | deferred by decision |

A status changes only with a commit plus a test that ran. The site's limits page lists every row that is not V (62 rows today), and the
build fails if a public claim is not V.

## 5. The website, as it is now

Sources:
- `scripts/build_site.py`;
- `site/` (`site.json`, `claims.json`, `limits_public.json`, `reviews.json`, `style.css`, `site.js`, `intro.js`, `assets/`);
- `api/ask.py`.

Build: `python3 scripts/build_site.py --out dist/site`. It also writes `api/ask_kb.json`, which must be committed when it changes.
Full details are in `docs/WEBSITE.md`.

**Structure**, modelled on a large vendor's site. The home page is an overview, and each pillar leads to its own page.

| Page | Content |
|---|---|
| `index.html` | Home, in this order: <ol><li>Hero, with the brand film card under the buttons.</li><li>Overview heading and three pillars (3D icons, outline buttons) that link to Investigation, Security and Response.</li><li>"From the first byte to a signed report", with four feature sections.</li><li>Live demo film.</li><li>Toolchain.</li><li>Figures.</li><li>Pricing teaser.</li><li>Reviews, shown only when approved ones exist.</li><li>Limits in a glass card.</li><li>News.</li><li>CTA.</li></ol> |
| `investigation.html` | Product page, contents listed below this table. |
| `response.html` | Product page, contents listed below this table. |
| `security.html`, `pricing.html`, `demo.html`, `download.html`, `limits.html`, `contact.html`, `trial.html`, `legal/*` | Existing pages. Each now has the sticky title bar, whose menu is built from the page's `h2` ids. |

- **`investigation.html`:**
  - evidence, integrity and tool routing;
  - detections, findings, timeline and report;
  - the platform diagram;
  - every capability from `claims.json`.
- **`response.html`:**
  - hunting and two-person response;
  - dashboard, findings and report;
  - audit and role controls.
- **Shared layout of both product pages** (method `Site.product()`, data in `PRODUCTS`):
  - title bar with a section menu;
  - two start cards (free trial, live demo);
  - a visual;
  - an announcement;
  - sections with glowing screens;
  - a feature list.

Navigation: Investigation, Response, Security, Live demo, Pricing, Download. The footer follows the same structure.

**Media**

| Asset | Source |
|---|---|
| Hero background | `scripts/hero_video.py` |
| Demo film (real console recording on synthetic evidence) | `scripts/demo_film.py` |
| Brand film, `site/assets/media/brand.{mp4,webm}`, `brand-poster.jpg`, 34 s | Two 15-second live-action parts plus a 4-second end card. Details below the table. |
| Promo films from screenshots (no longer shown on the site) | `scripts/promo_ad.py` |
| 3D icons in `site/assets/media/3d/*.jpg` | Generated renders, brand colours, no text. `art()` falls back to the SVG line art when a file is missing. |

Details for the brand film:
- **Content:**
  - part one is a night investigation;
  - part two is the signed report handed over at dawn.
- **How it was made:**
  - the actors are AI-generated, made with Canva's video generator;
  - `scripts/brand_film.py PART1 PART2` assembles it;
  - the two Canva parts are not stored in the repo.
- **What it says:**
  - the lightbox labels it a dramatisation and links to the live demo for real screens;
  - it makes no claim beyond hashing on intake, findings linked to evidence and signed reports.
- **Known flaw:** a laptop in part two briefly shows a real manufacturer's logo. Regenerate that part if this matters.

**Other website facts**
- **CSP:** strict, self only. No inline script or style; the only network request is the page's own `/api/ask`.
- **Ask Ravnir:**
  - Uses Grok through `api/ask.py` when `XAI_API_KEY` is set in Vercel.
  - Otherwise it uses built-in English and Arabic answers.
  - The footer's privacy line changes to match.
- **Pricing:** monthly or annual switch, saving pill, and a comparison table derived from `PLAN_FEATURES`.
- **Removed on request:** the top banners, the hero checklist, the Ask announcement card, and the film scene strip.

## 6. What is missing

### 6a. Owner actions (no code can do these)

| Item | Where |
|---|---|
| Company legal name, sales and support emails, jurisdiction | `site/site.json` (placeholders block `--release`) |
| Legal review of privacy notice, terms, EULA, terms of sale | `site/legal/*`, `docs/LEGAL_REVIEW.md`, then `legal_reviewed: true` |
| Domain ravnir.org in Vercel | Done 2026-12-18 (owner confirmed it opens) |
| `XAI_API_KEY` (optional `XAI_MODEL`, `ASK_ALLOWED_ORIGINS`) | Vercel environment |
| Portal hosting (VPS + HTTPS), SMTP, trial-only key, then `portal_url` | `docs/PORTAL.md`, `site/site.json` |
| Vendor licence key and release signing key | owner's machine only (`docs/OWNER_SIGNING_AR.md`), never in the repo |
| Paddle account, live webhook secret, price ids | `docs/BILLING.md` |
| Code-signing certificates (Authenticode, Apple Developer ID) | desktop bundles |
| Licence decisions: Volatility (never bundled), TShark/Wireshark (GPL, operator-installed) | `docs/LICENSE_MATRIX.md` |
| Real reviews | customers write them in the portal; the admin publishes; `scripts/pull_reviews.py` |
| Decision: which LLM provider (Grok, another, or local) and the per-case opt-in policy for evidence | `docs/AI_AGENTS_PLAN.md` |

### 6b. Engineering, suggested order for Codex

1. **AI agents program** (`docs/AI_AGENTS_PLAN.md`):
   - Director agent and specialist catalogue;
   - console assistant;
   - tool catalogue with icons;
   - pluggable LLM providers, off by default;
   - TShark and Autopsy interoperability, operator-installed only.
   - Start with the provider interface and the audit of model calls, then the Director's planning on top of the existing orchestrator and Investigation Manager.
2. **Real-data validation of the I parsers** (ledger section 2) and FP/FN measurement beyond Sigma.
3. **Missing specialist agents:** threat intel, incident response, hunting, endpoint.
4. **Endpoints:**
   - Windows and macOS agent builds;
   - signed packages and updates (owner key);
   - live memory and containment only after a reviewed design.
5. **Enterprise:**
   - more roles;
   - forced MFA per role;
   - WebAuthn, SAML and SCIM;
   - a real IdP test;
   - trusted timestamps;
   - HSM/KMS signing.
6. **Isolation:**
   - rootless runc;
   - macOS and Windows confinement backends;
   - a dynamic-analysis VM (needs KVM).
7. **Release:**
   - signed container images and desktop bundles;
   - automated licence delivery after Paddle checkout.
8. **Console:** ATT&CK matrix view, QR code for TOTP.
9. **Portal:** shared rate limiter across workers; a tested Caddy + Docker deploy recipe.

## 7. Rules for whoever continues

The short form is in `AGENTS.md`; the full list is in `docs/PROJECT_MAP.md` §7.

**Truth and tests**
- Never claim something works without a test that ran.
- Never fabricate results, metrics, reviews or findings.
- Never weaken, skip or delete tests, security controls, the release gate or the vulnerability gate.
- Do not edit `tests/support.py`.

**Secrets and evidence**
- Never commit or print secrets, private keys or real evidence.
- Never send evidence to an external service, an LLM included, without explicit per-case authorisation.

**Agents and analysis**
- No LLM creates or confirms findings; AI output is a labelled hypothesis.
- No agent gets shell or unrestricted network access.
- No agent may modify evidence or security policy.
- No remote shell.
- Never execute malware.

**Licensing**
- No AGPL or non-commercial code.
- GPL tools are operator-installed, never bundled.
- Volatility is never bundled.

**Git**
- No force-push and no history rewriting.
- No `git stash` while suites run.
- Push to the working branch and to `master`.

**Website**
- Every public claim maps to a V row.
- The CSP stays strict.
- Commit the regenerated `api/ask_kb.json`.
- Update `docs/WEBSITE.md`.
