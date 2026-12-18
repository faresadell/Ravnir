# Ravnir: project map, what is done, what is missing

Written 2026-12-18 at commit `0dc5645` (master) for whoever continues the work, human or coding agent (Codex reads `AGENTS.md`
first, which points here). It summarises; the sources of truth are the files it names. When this map and a source disagree, the source
wins and this map must be corrected.

## ملخص بالعربي

Ravnir (اسمه القديم في الكود ARGUS، وفيه أسماء كتير لسه `argus_*`) منصة تحقيق جنائي رقمي واستجابة للحوادث (DFIR) بتتثبت عند
العميل نفسه، نسخة واحدة لكل عميل. بتستقبل الأدلة وتحسب بصماتها أثناء الرفع، وتخزنها للقراءة فقط، وتشغّل أدوات التحليل جوه عزل
(Landlock وseccomp ومن غير شبكة). وكل نتيجة بتقول جت من أنهي دليل وأنهي أداة وأنهي تشغيل.

**الأجزاء:**
- واجهة ويب (Next.js).
- API (Starlette).
- Runner وWorker للتحليل.
- محرك تحقيق فيه agents متخصصة (Windows وLinux وmacOS والشبكة والذاكرة والمستندات والسحابة…).
- الاستجابة للحوادث، وصيد التهديدات، وجمع الأدلة من الأجهزة.
- الترخيص offline بتجربة 14 يوم، والدفع عن طريق Paddle.
- بوابة العملاء.
- الموقع التسويقي.
- نسخ desktop لـ Windows وmacOS وLinux.
- بوابة إصدار موقّعة.

**اللي فاضل نوعين:**
- **قرارات وحاجات على صاحب المشروع:**
  - بيانات الشركة.
  - مراجعة قانونية.
  - الدومين.
  - استضافة البوابة.
  - مفاتيح التوقيع.
  - حساب Paddle.
  - مفتاح xAI.
- **شغل هندسي:** كله مكتوب في القسم 6 تحت، ومعاه خطة الـ AI agents في `docs/AI_AGENTS_PLAN.md`.

القاعدة الأساسية: محدش يكتب إن حاجة شغالة إلا لو فيه اختبار اشتغل فعلاً وأثبتها.

## 1. What the product is

Ravnir is self-hosted digital forensics and incident response (DFIR) software. **One installation per customer**: there is no shared
cloud tenant, and evidence never leaves the customer's infrastructure.

- **Intake:**
  - evidence is hashed (SHA-256, SHA-1, MD5) while it streams in;
  - it is checked against a declared hash and stored read-only.
- **Analysis:**
  - deterministic engine with specialist agents;
  - third-party tools run on private read-only copies under Landlock, seccomp, rlimits, an isolated network namespace and a timeout;
  - malware is analysed statically, never executed.
- **Results:**
  - every finding carries its evidence reference, tool, tool version, run id and basis, labelled as observation, hypothesis or finding;
  - hash-chained audit log;
  - signed case export with a standalone verifier.
- **Around the core:**
  - incident response with two-person approval;
  - threat hunting;
  - governed endpoint collection (no remote shell);
  - legal hold and retention;
  - MFA and OIDC;
  - offline signed licences with a 14-day trial;
  - Paddle billing;
  - customer portal, marketing website and desktop bundles.

Old name: ARGUS. Code identifiers still use `argus_*` and `ARGUS_*` (renaming them is not required and would break migrations and
deployments). The public name is **Ravnir**. Domain: ravnir.org (bought at Spaceship, connected to the Vercel site project; DNS: A @ to Vercel, CNAME www to the Vercel target; verified from public resolvers on 2026-12-18). Repository: github.com/faresadell/Ravnir (formerly argus-dfir).

## 2. Repository layout

| Path | What it is | Docs |
|---|---|---|
| `packages/core/argus_core` | The core library. Contents listed below the table. | docs/spec/*.md |
| `packages/core/argus_core/engine` | Investigation engine. Contents listed below the table. | docs/spec/ENGINE.md, docs/INVESTIGATION_MANAGER.md |
| `packages/core/argus_core/graph` | Entities, relationships, timeline, with verified/inferred labels | docs/spec/GRAPH.md |
| `packages/core/migrations` | PostgreSQL/SQLite migrations, checksum-pinned (`scripts/pg_migrate.sh`) | docs/spec/POSTGRES.md |
| `packages/client` | Python API client | |
| `services/api/argus_api` | Starlette HTTP API (OpenAPI in `openapi.py`) | docs/spec/API.md |
| `services/runner` | Runs investigations as their requester (seatless `service` role) | |
| `services/worker` | Sandboxed analyzer worker (runc/OCI) | docs/spec/WORKER.md |
| `services/billing` | Vendor side: Paddle webhooks. Details below the table. | docs/BILLING.md |
| `services/portal` | Vendor side: Ravnir Portal. Details below the table. | docs/PORTAL.md |
| `apps/web` | Web console (Next.js, TypeScript). Details below the table. | |
| `apps/endpoint-agent` | Reference endpoint agent. Details below the table. | docs/ENDPOINTS.md |
| `tools/argus-acquire` | Standalone acquisition CLI | |
| `deploy/` | Deployment and content. Details below the table. | docs/DOCKER.md, docs/DEPLOYMENT.md |
| `sandbox/` | Container images, seccomp profiles, per-tool runtime classes | docs/ISOLATION.md |
| `capabilities/` | Generated Capability Registry and its evidence (pinned hashes; do not hand-edit) | docs/spec/CAPABILITY_REGISTRY.md |
| `release/` | Release attestation, trust material (public keys only), vulnerability waivers | docs/RELEASE_ENVIRONMENT.md, docs/SBOM.md |
| `scripts/` | Build, release, packaging and site scripts (section 4) | |
| `site/` | Marketing website sources. Details below the table. | docs/WEBSITE.md |
| `api/` | Vercel function for the site assistant. Details below the table. | docs/WEBSITE.md |
| `tests/` | Test suites. Details below the table. | docs/VALIDATION.md, docs/TEST_FAILURES.md |
| `docs/` | Everything else. Details below the table. | |

Details for the rows above:

- **`packages/core/argus_core`:**
  - models;
  - evidence store and streaming hash;
  - custody and audit hash chains;
  - auth (passwords, sessions, RBAC, MFA, OIDC);
  - licensing;
  - incidents, hunting, fleet (endpoints), retention, export, support bundle;
  - repositories (SQL/PG).
- **`packages/core/argus_core/engine`:**
  - orchestrator, policy, runtime, scheduler;
  - the agent contract (`agents.py`);
  - specialist agents (`builtin.py`, `winagents.py`, `linuxagents.py`, `malware.py`, `netanalysis.py`, `memanalysis.py`, `docagents.py`, `emailagents.py`, `cloudagents.py`, `netlogagents.py`, …);
  - about 40 `*_rules.py` rule sets;
  - Sigma, timeline, correlation, the report, the Investigation Manager (`manager.py`);
  - the sandboxed tool runner (`sandboxed.py`).
- **`services/billing`:** append-only ledger; licences issued from a price map.
- **`services/portal`:**
  - sign-up with email activation;
  - downloads;
  - automatic trial licence;
  - reviews;
  - admin dashboard.
- **`apps/web`:**
  - console pages: cases, incidents, hunts, endpoints, tools, licence, system, admin (users, audit, retention), account;
  - EN/AR (RTL) plus FR/DE/ES;
  - server-side proxy to the API.
- **`apps/endpoint-agent`:** reads files only, signed jobs, no listening socket.
- **`deploy/`:**
  - Docker Compose stack, systemd, PostgreSQL roles;
  - content: Sigma, YARA, hunts, playbooks, collectors.
- **`site/`:**
  - `site.json` holds prices, trial and flags;
  - `claims.json` holds claims tied to the ledger;
  - `limits_public.json`;
  - `reviews.json`;
  - `style.css`, `site.js`, `intro.js`, assets.
- **`api/`:** `ask.py` plus the generated `ask_kb.json`.
- **`tests/`:** unit, integration, api, security, isolation, worker, graph, e2e, portal, billing, perf, tools; `fixtures/` (synthetic, marked).
- **`docs/`:** the launch ledger, status, roadmap, per-feature docs, threat model, licence matrix, ADRs.

## 3. Where truth lives

1. **`docs/LAUNCH_PROGRAM.md`, the launch ledger.**
   - Every capability has a status:
     - **V**: verified by tests that ran;
     - **I**: implemented, limited verification;
     - **P**: partial;
     - **M**: missing;
     - **B**: blocked;
     - **D**: deferred by decision.
   - A status changes only with a commit and a test that ran.
   - The website build fails if a public claim is not V, and the site's "Current limits" page is generated from every row that is not V.
2. `docs/STATUS.md`: older status log; README defers to it.
3. `capabilities/registry.json`: the generated Capability Registry (`scripts/capability_registry.py`, `scripts/run_capability_tests.py`).
   Its evidence is pinned to tool versions. **Never re-record capability evidence in an environment whose tool versions differ from the
   pins** (exiftool 13.59, TSK 4.14 at the time of writing).
4. `docs/TEST_FAILURES.md`: known failures and why.

## 4. How to run things

| Task | Command |
|---|---|
| All Python tests | `scripts/run_tests.sh` (stdlib unittest; skips are listed, never hidden) |
| One suite | `python3 -m pytest -q tests/portal` or `python3 -I -m unittest discover -s tests/unit -p "test_*.py"` |
| Full stack | `docker compose -f deploy/docker/compose.yaml up -d --build` |
| Dev API | `PYTHONPATH=packages/core:services/api:services/runner:packages/client ARGUS_AUTH=session python3 -m argus_api` |
| First admin | `PYTHONPATH=packages/core ARGUS_AUTH=session python3 -m argus_core.cli bootstrap-admin --username admin` |
| Console | `cd apps/web && npm ci && npm run dev`; e2e: `scripts/e2e_web.sh` |
| Website | `python3 scripts/build_site.py --out dist/site` (writes `api/ask_kb.json` too); release: `--release --release-manifest release.json` |
| Reviews into the site | `python3 scripts/pull_reviews.py https://<portal>` |
| Desktop bundles | `scripts/package_workstation.py` (CI: `.github/workflows/workstation.yml`) |
| SBOM / vulnerability gate | `scripts/sbom.sh`, `scripts/vuln_gate.py` |
| Release gate | `scripts/release_gate.py` (refuses without the owner key; signing happens once, at the end, on the owner's machine) |
| Hero video / demo film | `scripts/hero_video.py`, `scripts/demo_film.py` |

CI is defined in `.github/workflows/ci.yml` (unit, PostgreSQL, isolation with real tools, Docker image, web e2e) and `workstation.yml`.

## 5. What is done

Every item below is V in the ledger unless marked.

**Evidence and integrity**
- Streaming intake hashes.
- Immutable originals.
- Custody and audit hash chains with external anchors.
- Tool confinement with a recorded isolation profile per result.
- Signed case export and standalone verifier.

**Analysis**
- Windows EVTX with Sigma: V, validated on 37,364 real records.
- Disk images through TSK.
- Executables through capa, FLOSS and YARA.
- PDFs through qpdf and ExifTool.
- About 60 more artifact types: registry, MFT, USN, SRUM, browser, Linux and macOS logs, cloud and identity logs, email, network logs, and many application logs. Most are **I**: implemented, checked on synthetic or public samples, not yet on a real corpus.

**Engine**
- Deterministic orchestrator.
- Agent contract with JSON-schema capabilities and permissions.
- Investigation planning by content classification.
- Investigation Manager (coverage, gaps, next evidence).
- Fact / observation / hypothesis / finding separation with an explanation per finding.
- Timeline and correlation.
- ATT&CK coverage.

**Response and hunting**
- Incidents and reviewed playbooks (ransomware, account compromise, malware, intrusion, endpoint, containment).
- Two-person approval.
- Hunt library, bounded query language, IOC import (CSV, STIX 2.1, MISP).
- Legal hold, retention and two-person disposal with a certificate.

**Endpoints**
- Enrolment with single-use tokens.
- Reviewed collection profiles.
- Signed jobs.
- Read-only live snapshots on Linux (I).

**Organisation**
- Argon2id accounts and deny-by-default RBAC.
- TOTP MFA.
- OIDC SSO (P: tested only against a loopback provider).
- Backup and restore drill.
- Support bundle without evidence.
- Checksum-pinned migrations.

**Commercial**
- Offline signed licences, editions, seats and a 14-day trial that turns read-only.
- Paddle billing service (vendor side).
- Customer portal with reviews (P: not hosted yet).
- Website (P: preview).
- Desktop bundles for Windows, macOS and Linux built and smoke-tested in CI (P: unsigned).

**Release**
- Release gate with attestation.
- Hash-pinned build environment.
- CycloneDX SBOM.
- OSV vulnerability gate (I).

**Website, live at nirsec.vercel.app as a preview** (current structure: `docs/FINAL_REPORT.md` §5 and `docs/WEBSITE.md`)
- Dark navy and flare brand.
- Intro.
- Moving hero.
- Real demo film.
- Scroll reveals and counters.
- Pricing with a launch discount.
- Limits page generated from the ledger.
- Draft legal pages.
- Reviews published only after approval.
- "Ask Ravnir", which uses one of two backends:
  - Grok through `api/ask.py`;
  - built-in English and Arabic answers.

## 6. What is missing

### 6a. Owner actions (blocked on the owner, not on code)

| Item | Where it plugs in |
|---|---|
| Company legal name, sales and support emails, jurisdiction | `site/site.json` (placeholders block `--release`) |
| Legal review of privacy notice, terms, EULA, terms of sale | `site/legal/*.html`, docs/LEGAL_REVIEW.md, then `legal_reviewed: true` |
| Domain ravnir.org connected in Vercel | Done 2026-12-18 (ravnir.org redirects to www.ravnir.org). Still open: set `ASK_ALLOWED_ORIGINS` only if the site is served from another origin |
| xAI key for the site assistant | Vercel env `XAI_API_KEY` (optional `XAI_MODEL`, `ASK_ALLOWED_ORIGINS`) |
| Portal hosting (VPS + HTTPS), SMTP, trial-only key | docs/PORTAL.md; then `portal_url` in site.json |
| Vendor licence key, release signing key | Owner's machine only (docs/OWNER_SIGNING_AR.md); never in the repo |
| Paddle account, live webhook secret, price ids | docs/BILLING.md |
| Code-signing certificates (Windows Authenticode, Apple Developer ID) | desktop bundles |
| Licence decisions: Volatility (never bundled) and TShark/Wireshark (GPL) | docs/LICENSE_MATRIX.md |
| Real reviews | customers write them in the portal; admin publishes |

### 6b. Engineering work, in a sensible order

1. **AI agents program.** See `docs/AI_AGENTS_PLAN.md`:
   - Director (CEO) agent and specialist agent catalogue;
   - console assistant;
   - tool catalogue with icons;
   - pluggable LLM providers, off by default;
   - Wireshark/TShark and Autopsy interoperability.
2. **Real-data validation** of the **I** parsers (ledger section 2): MFT against MFTECmd, registry, browser, email, cloud and others on real corpora; FP/FN measurement beyond Sigma (section 10).
3. **Specialist agents still missing:** threat intel, incident response, hunting, endpoint (ledger section 3).
4. **Endpoints:**
   - Windows and macOS agent builds and service installation;
   - signed agent packages and updates (needs the owner key);
   - live memory acquisition and containment, only after a reviewed design (no remote shell, ever).
5. **Enterprise:**
   - more roles (viewer, lead, responder, hunter);
   - forced MFA per role;
   - WebAuthn;
   - SAML and SCIM;
   - a real IdP test;
   - trusted timestamps;
   - HSM/KMS-held signing.
6. **Isolation:**
   - rootless runc support (SV);
   - confinement backends for macOS and Windows;
   - dynamic-analysis VM (needs KVM; interface only today).
7. **Threat intel:** opt-in online enrichment that never sends evidence (P).
8. **Release:**
   - signed container images (M);
   - signed desktop bundles;
   - automated licence delivery after Paddle checkout.
9. **Console:**
   - ATT&CK matrix view (table only today);
   - QR code for TOTP setup.
10. **Portal:**
    - shared rate limiter for more than one worker;
    - deploy recipe (Caddy + Docker) tested end to end.

The complete list with the exact gap per row is the ledger and the generated limits page (`dist/site/limits.html`, 62 rows today).

## 7. Rules every contributor must follow

These come from the owner and from the repository's own rules. Breaking one is a bug, even if the tests pass.

**Truth and testing**
- Do not claim anything works unless a test that ran proves it. Do not fabricate tool runs, findings, metrics, reviews or success states.
- Never weaken, skip or delete a test, a security control, the release gate or the vulnerability gate to get CI green.
- Do not edit `tests/support.py`. Keep the 64 MiB read limit.

**Secrets and evidence**
- Never commit secrets, private keys, tokens or real evidence. Never print them in logs, reports or commits.
- Trust material in the repo is public keys only. The owner's signing and licence keys stay on the owner's machine.
- Never upload evidence to an external service (including an LLM) without explicit, per-case authorisation.

**Analysis and LLMs**
- Never execute malware samples or suspicious evidence; static analysis only. Do not claim isolation that was not verified.
- No LLM decides or confirms a finding. AI output is a labelled hypothesis referencing recorded evidence (`AgentSpec.ai_assisted`).
- No agent gets unrestricted shell or network access, or permission to modify evidence or security policy. No remote shell.
- Never silently treat an unsupported Sigma rule as evaluated. Keep SigmaHQ rules external.

**Licensing**
- No AGPL or non-commercial code.
- Volatility and TShark need legal review; Volatility is never bundled.
- GPL tools (Wireshark/TShark, Autopsy) are operator-installed, never shipped inside Ravnir.

**Git**
- No force-push or history rewriting. No interactive git commands.
- Do not `git stash` while suites run.
- `dist/`, `secrets/` and `deploy/docker/backups/` are ignored; keep them so.
- Commits end with the trailer the session asks for.
- Pushes go to the working branch and to `master` (owner's standing instruction).

**Website**
- Every public claim maps to a V row (the build enforces it).
- The CSP stays strict (self only; the only network request is the page's own `/api/ask`).
- Customer-facing copy is plain, specific and never overstates.
