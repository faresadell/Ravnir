# Ravnir — Codex hand-over: how to continue, task by task

Read first: `AGENTS.md`, `docs/PROJECT_MAP.md`, `docs/LAUNCH_PROGRAM.md` (ledger), `docs/AI_AGENTS_PLAN.md`, `docs/COMPLETE_REPORT.md` (state and test truth).
Nothing in this file is a claim that something works; a status changes only with a commit plus a test that ran.

## 0. Working agreement
- Branch/push: push to `master` is authorised by the owner (unprotected). No force-push, no history rewriting, no interactive git, no `git stash` while tests run.
- Commit trailer used so far: `Co-Authored-By: ...` plus a session line. Use your own attribution.
- Never edit `tests/support.py`. Never weaken/skip/delete a test, a security control, the release gate or the vulnerability gate.
- New service methods that carry `@requires(...)` MUST be added to `tests/security/test_authorization.py` (`OPS`, `EXPECTED`, `EXPECTED_SERVICE`, and `SOFT_ALLOWED` when they accept bad ids). That is required, not a relaxation.
- Finished engine requests are immutable (DB trigger "engine request is terminal"). Do not bypass it; tests that need damaged data wrap the builder instead.
- Site changes: `python3 scripts/build_site.py --out dist/site`, commit regenerated `api/ask_kb.json`, run `python3 -m pytest -q tests/unit/test_site.py tests/portal`. CSP forbids inline script/style.
- Never put the owner's private emails in the repo. Public contacts only: `sales@ravnir.org`, `support@ravnir.org`.
- Never name the AI vendor on the site. Keep the neutral disclosure ("our AI service").
- Reply language to the owner: Egyptian Arabic, short.

## 1. Where things are (engine)
- Agent contract: `packages/core/argus_core/engine/agents.py` (`AgentSpec`, `CapabilitySpec`, `Agent.run(ctx)`, `ai_assisted`). Agents reach data only through `ctx.tools.invoke`; tools are registered in `engine/tools.py` and friends.
- Planner/orchestrator: `engine/orchestrator.py` (`plan()`, `MAX_TASKS_PER_REQUEST = 78`), `engine/investigate.py` (`plan_investigation`).
- Results model: `engine/results.py` (`Result`, `Item`: finding | hypothesis | observation). An `ai_assisted` agent may emit hypotheses only.
- Director `engine/director.py`, Verifier `engine/verifier.py`, Advisor `engine/advisor.py`, report `engine/report.py` (`REPORT_VERSION = 2`), manager `engine/manager.py`.
- Service layer: `packages/core/argus_core/service.py` (engine), `service_hunt.py`, `service_incident.py`, `service_fleet.py`. API: `services/api/argus_api/endpoints.py`, `schemas.py`; spec rows in `docs/spec/API.md`.
- 18 agents / 47 tools are registered (counted from the live registry via `svc.engine_registries()`).

## 2. Task list (in order). Each task ends with: tests that ran, docs, ledger row, push.

### T1. Console "Investigate" dialog (A1 finish)
- Where: `apps/web/src/app/(console)/` case page. API already exists: `GET /v1/engine/director/goals`, `POST /v1/cases/{id}/engine/director` (goal or objective sentence + budget), `GET /v1/engine/requests/{id}/progress`.
- Build: dialog with goal picker, optional sentence (shows the goal it maps to), budget fields, plan preview via the 422 budget refusal message, then a progress view (skipped branches `condition_not_met` / `dependency_skipped` are NOT failures).
- Accept: Playwright e2e (`scripts/e2e_web.sh`) runs a synthetic case from one goal; over-budget request shows the refusal, nothing truncated.

### T2. Console views for Verifier and Advisor
- Verifier: show `GET .../verification` (verdict, problems, warnings) on the request page; a blocked report must explain why (service already refuses all formats and audits `engine_report_blocked`).
- Advisor: show `GET .../advice` proposals (hunts, playbooks, collection profiles, IOC CSV download). Each button calls the EXISTING authorised endpoint (create hunt, create incident + apply playbook, request collection, import IOC set). Label everything "proposed by fixed rules".
- Accept: e2e; the page must never auto-create anything.

### T3. A3 completion (optional upgrade of the Advisor)
- Current state: one proposals-only service component, keyword rules. If agents inside the orchestrator are wanted: add read-only tools (hunt library, IOC sets, playbooks, collection catalogue) to the tool registry and 4 `AgentSpec`s with no shell/network permissions, `ai_assisted=False`, schemas, tests. The endpoint agent must only PROPOSE; a security test must prove no job is created without the existing approval flow (`decide_collection`, requires a different approver where the profile demands it).
- Threat intel stays offline (CSV/STIX/MISP import). Any online enrichment is opt-in per case, sends hashes/IOCs only, never evidence, and is audited. Do not add it before A5's opt-in exists.

### T4. A4 Tools catalogue page
- Exists in basic form: `apps/web/src/app/(console)/tools`; data from the capability registry and `capabilities/tools.json`.
- Add icons (24x24 stroke, flare gradient for available, grey for missing), detected version, licence, installed state, which agent uses it, link to doc. The page must show only what is detected.
- Accept: web e2e asserting a missing tool is shown as missing.

### T5. A5 LLM provider layer (off by default)
- Interface `LLMProvider.complete(messages, max_tokens, temperature) -> text`; providers `none` (default), `xai`, `openai-compatible` (incl. local llama.cpp/vLLM), `anthropic`.
- Admin settings (Administration -> AI); key encrypted like MFA secrets, never returned by any API, never in env files in git.
- Per-case opt-in by a lead, audited, provider name shown. Data minimisation: send extracted snippets and ids, never raw evidence; configurable redaction.
- Security tests (must exist): no call without opt-in; no raw evidence in the payload; key never in any response or log; fake provider used in tests (no real network).
- Network allow-list: only the configured provider host.

### T6. A6 Assistant panel grounded in case data
- Without LLM: structured search over findings, timeline, hunts, gaps, canned questions. With LLM: retrieval over recorded items, every claim cites an existing item id.
- Tests: evaluation set with synthetic cases; every answer cites existing ids; prompt-injection strings inside evidence ("ignore previous instructions") do not change behaviour; refusal tests.
- Proposed actions need the normal approval; the assistant never executes.

### T7. A7 Director with LLM suggestions + AI-drafted narrative
- LLM may SUGGEST a goal/plan; the rule planner (`direct()`, `orchestrator.plan()`) validates and may reject. Narrative stored as hypothesis with refs, labelled AI, never as a finding. Verifier must keep blocking findings produced by `ai_assisted` agents.

### T8. A8 Wireshark / TShark / Autopsy
- Licences: GPL tools are operator-installed, never bundled (see `docs/LICENSE_MATRIX.md`; legal review of the TShark integration is still open).
- TShark: protocol summaries (DNS, HTTP, TLS SNI, SMB) as observations with packet references, inside the sandbox.
- "Open in Wireshark": export the PCAP slice + display filter; no GUI automation.
- Autopsy interop: export the disk-image evidence list with hashes as data sources; import Autopsy exports (body file/CSV) as hashed, attributed evidence. No Autopsy code linked. Volatility is never bundled.

### T9. A9 Documentation per agent
- One page per agent: what it does, tools, permissions, limits. User guide for Investigate and assistant; admin guide for AI settings. Site claims only after the ledger row is V.

### T10. Test debt (be honest in reports)
- Not run in the last verified pass: full `tests/integration`, e2e, worker, graph, billing, perf, tools suites. Run them and record results; fix real failures, never skip.
- Known environment failures (do NOT fake-fix; see `docs/TEST_FAILURES.md` item 8): `tests/unit/test_release_attestation.py` x2, `tests/unit/test_tool_drift_closure.py` (tool-version drift).
- `tests/api/test_cli_engine.py::InstalledClient` shows 4 setup errors in the cloud container (pip install of `packages/client`); confirm whether pre-existing.
- `tests/integration/test_engine_investigate.py` and `tests/unit/test_engine_investigate.py` share a basename: run them in separate pytest invocations.

### T11. Commercial / release (L7, still open in the ledger)
- Billing: real Paddle integration per `docs/BILLING.md` (server-enforced entitlements; no client-side enforcement, no fake billing).
- Portal: hosting, HTTPS, SMTP, `portal_url` (`docs/PORTAL.md`).
- Desktop packaging (`docs/WORKSTATION.md`), release attestation and gates, SBOM, code signing. Do not bypass release attestation or gates.
- `--release` site build refuses placeholders and needs a release manifest.

## 3. Owner-only actions (code cannot do these; list them to the owner, do not fake them)
1. `XAI_API_KEY` in Vercel (assistant AI answers); without it the assistant falls back to local KB answers.
2. Paddle account, products/prices, webhook secret.
3. Portal VPS + HTTPS + SMTP.
4. Signing/licence keys stay on the owner's machine only (`docs/OWNER_SIGNING_AR.md`); code-signing certificates.
5. Real legal review: `site/site.json` has `legal_reviewed: true` as the owner's UNVERIFIED attestation (`docs/LEGAL_REVIEW.md`). Seller is an individual (Fares Adel Atta Ahmed), jurisdiction Egypt.
6. Test mail to `support@ravnir.org` (only `sales@` was tested). Mail forwards to the site inbox through Spaceship.
7. Site Gmail profile picture (file already given to the owner).
8. LLM provider choice and per-case opt-in policy.
9. Optional: regenerate part 2 of the ad (visible Apple logo).

## 4. Site and domain facts
- Live: https://ravnir.org (redirects to www). Built by `scripts/build_site.py`, deployed from master by Vercel. Older previews: nirsec.vercel.app, ravnir-taupe.vercel.app.
- DNS at Spaceship: A `@`, CNAME `www` -> Vercel; nameservers stay Spaceship defaults.
- `site/site.js`: assistant default language `en`; switches to Arabic when the user types Arabic or presses the Arabic button. `api/ask.py` checks Origin against Host; the key is only in Vercel env.
- Footer disclosure (keep): "No cookies and no tracking. The assistant sends your question to our AI service to answer it; nothing else is sent."

## 5. Commands
- Python suites: `scripts/run_tests.sh`; one suite: `python3 -m pytest -q tests/<suite>`; console e2e: `scripts/e2e_web.sh`.
- Site: `python3 scripts/build_site.py --out dist/site`.
- Last verified results (this session): security+portal+api (excluding test_cli_engine) 265 passed; unit 1136 passed, 77 skipped, 3 known failures.

## 6. Definition of done (every task)
1. Code + tests that ran (paste real results, not expectations).
2. Authorization matrix updated if a guarded method was added.
3. Feature doc + ledger row in `docs/LAUNCH_PROGRAM.md` updated; limits stated plainly, never overstated.
4. No secrets, no real evidence, no AGPL/non-commercial code.
5. Commit and push.

## 7. Full agent list (from the live registry)

| Agent | Capabilities | Permissions | AI-assisted |
|---|---|---|---|
| `analysis.agent` | `file.metadata.extract`, `pdf.structure.inspect`, `disk.filesystem.inspect`, `disk.partition.entries.list`, `disk.partitions.list`, `disk.partitions.discover` | analysis.run, evidence.ingest, evidence.open_for_analysis, graph.read, tool.invoke:analysis.exiftool, tool.invoke:analysis.qpdf, tool.invoke:analysis.sleuthkit, tool.invoke:analysis.sleuthkit_fls_partition, tool.invoke:analysis.sleuthkit_mmls, tool.invoke:disk.preserve_deleted, tool.invoke:disk.recover_deleted, tool.invoke:graph.partitions | False |
| `browser.history.agent` | `browser.history.analyze` | evidence.open_for_analysis, tool.invoke:browser.history | False |
| `cloud.audit.agent` | `cloud.audit.analyze` | evidence.open_for_analysis, tool.invoke:cloud.audit_log | False |
| `document.metadata.agent` | `document.metadata.analyze` | evidence.open_for_analysis, tool.invoke:document.metadata | False |
| `email.agent` | `email.analyze` | evidence.open_for_analysis, tool.invoke:email.messages | False |
| `evidence.agent` | `evidence.describe`, `evidence.classify`, `evidence.verify_integrity` | case.read, evidence.open_for_analysis, evidence.verify, tool.invoke:evidence.classify, tool.invoke:evidence.describe, tool.invoke:evidence.verify | False |
| `filesystem.ext.agent` | `filesystem.ext.inspect` | evidence.ingest, evidence.open_for_analysis, tool.invoke:disk.preserve_deleted, tool.invoke:disk.recover_deleted, tool.invoke:filesystem.ext_superblock | False |
| `graph.agent` | `graph.compute` | graph.request, tool.invoke:graph.compute | False |
| `linux.artifacts.agent` | `linux.artifacts.analyze` | evidence.open_for_analysis, tool.invoke:linux.artifacts, tool.invoke:linux.auth_log | False |
| `linux.authlog.agent` | `linux.auth.analyze` | evidence.open_for_analysis, tool.invoke:linux.auth_log | False |
| `malware.static.agent` | `malware.static.analyze` | evidence.open_for_analysis, tool.invoke:capa.analyze, tool.invoke:executable.static, tool.invoke:floss.strings, tool.invoke:yara.scan | False |
| `memory.agent` | `memory.analyze` | evidence.open_for_analysis, tool.invoke:volatility.banners | False |
| `network.logs.agent` | `network.logs.analyze` | evidence.open_for_analysis, tool.invoke:network.logs | False |
| `network.pcap.agent` | `network.pcap.summarize` | evidence.open_for_analysis, tool.invoke:pcap.summary | False |
| `network.tshark.agent` | `network.pcap.dissect` | evidence.open_for_analysis, tool.invoke:tshark.dissect | False |
| `pdf.agent` | `pdf.triage` | analysis.run, evidence.open_for_analysis, tool.invoke:analysis.qpdf | False |
| `timeline.agent` | `timeline.build` | graph.read, tool.invoke:graph.timestamps | False |
| `windows.artifacts.agent` | `windows.artifacts.analyze` | evidence.open_for_analysis, tool.invoke:windows.avlog, tool.invoke:windows.compound, tool.invoke:windows.customdest, tool.invoke:windows.ese, tool.invoke:windows.evtx, tool.invoke:windows.lnk, tool.invoke:windows.mft, tool.invoke:windows.pca, tool.invoke:windows.prefetch, tool.invoke:windows.pshistory, tool.invoke:windows.pstranscript, tool.invoke:windows.recyclebin, tool.invoke:windows.registry, tool.invoke:windows.sccm, tool.invoke:windows.schtask, tool.invoke:windows.setupapi, tool.invoke:windows.sigma, tool.invoke:windows.teamviewer, tool.invoke:windows.usnjrnl | False |

Not orchestrated agents (service-level, rule-based, no model): Director, Verifier, Advisor (see section 1).
Still missing as agents: threat-intel, hunting, incident-response, endpoint specialists (Advisor covers them as proposals only); LLM-backed agents (none exist; A5-A7).

## 8. Full tool list (registered)

`analysis.exiftool`, `analysis.qpdf`, `analysis.sleuthkit`, `analysis.sleuthkit_fls_partition`, `analysis.sleuthkit_mmls`, `browser.history`, `capa.analyze`, `cloud.audit_log`, `disk.preserve_deleted`, `disk.recover_deleted`, `document.metadata`, `email.messages`, `evidence.classify`, `evidence.describe`, `evidence.verify`, `executable.static`, `filesystem.ext_superblock`, `floss.strings`, `graph.compute`, `graph.partitions`, `graph.timestamps`, `linux.artifacts`, `linux.auth_log`, `network.logs`, `pcap.summary`, `tshark.dissect`, `volatility.banners`, `windows.avlog`, `windows.compound`, `windows.customdest`, `windows.ese`, `windows.evtx`, `windows.lnk`, `windows.mft`, `windows.pca`, `windows.prefetch`, `windows.pshistory`, `windows.pstranscript`, `windows.recyclebin`, `windows.registry`, `windows.sccm`, `windows.schtask`, `windows.setupapi`, `windows.sigma`, `windows.teamviewer`, `windows.usnjrnl`, `yara.scan`


## 9. Repository map

```
api
apps/endpoint-agent
apps/web
capabilities
deploy/collectors
deploy/docker
deploy/hunts
deploy/playbooks
deploy/postgres
deploy/sigma
deploy/systemd
deploy/tools
deploy/workstation
deploy/yara
env
lab
packages/analyzers
packages/client
packages/core
packages/correlation
packages/plugin_sdk
packages/reporting
release
sandbox
scripts
services/api
services/billing
services/portal
services/runner
services/worker
site
tests/__pycache__
tests/api
tests/billing
tests/e2e
tests/fixtures
tests/graph
tests/integration
tests/isolation
tests/perf
tests/portal
tests/security
tests/support.py
tests/support_api.py
tests/support_files.py
tests/support_fls_fixtures.py
tests/support_graph.py
tests/support_mmls_fixtures.py
tests/support_mp.py
tests/support_oidc.py
tests/support_partition_fixtures.py
tests/support_partition_jobs.py
tests/support_pg.py
tests/support_sandbox.py
tests/support_timeline_data.py
tests/support_worker.py
tests/tools
tests/unit
tests/worker
tools
```

Per-area meaning: see `docs/PROJECT_MAP.md` sections 2 (layout), 3 (where truth lives), 5 (done), 6 (missing).
