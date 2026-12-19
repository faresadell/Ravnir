# Ravnir delivery tracker

Read this alongside [the full launch ledger](LAUNCH_PROGRAM.md), [the handoff](CODEX_HANDOFF.md), [the report](FINAL_REPORT.md) and [the agent plan](AI_AGENTS_PLAN.md). Those documents retain the detailed inventories and acceptance criteria. A partial row stays open until its acceptance checks pass.

| Scope | Current delivery | Open verification and work |
| --- | --- | --- |
| T1 / A1 · intake and Director | Optional full triage after upload, manual scope and goals, budget refusal, read-only plan preview, eligible specialists, dependencies, task status and skip reasons | Upload and submission are separate requests. Closing the browser during intake can interrupt submission. Persistent background intake policy remains open |
| T2 / A2–3 · review | Verifier explanations, Advisor proposals, offline IOC CSV, correlation run provenance | Buttons for hunt, incident, collection and IOC import via existing approvals. Old unsupported reports remain blocked |
| T3 · executive and specialists | Rule planner, scheduler, existing agent registry, offline proposals | Executive delegation across cases, four specialist agents for intelligence, hunting, incident and endpoint proposals, independent review and evaluation. No unrestricted autonomous actions |
| T4 / A4 · inventory | Runtime status, permissions, licence details when known, capability and agent links | Complete detection metadata, per-tool missing-state tests and documentation. Registry versions can differ from installed binary versions |
| T5 / A5 · providers | Disabled by default. Local OpenAI-compatible loopback option, explicit per-call creator consent and audit | Live evaluation, admin settings, encrypted secret handling, provider governance and redaction for any future hosted adapters including xAI and Anthropic |
| T6 / A6 · assistant | Cited search across recent results. Synthetic case, authorization and injection checks | Older requests, hunt results, coverage gaps, additional language and quality evaluation |
| T7 / A7 · AI Director | Model may suggest a fixed goal with a recorded reference. Examiner must select and validate the plan | Evidence-grounded narrative with hypothesis-only storage and independent review |
| T8 / A8 · external tools | TShark frame references and SMB counts, Wireshark reference JSON, Autopsy source list and attributed hashed uploads | Live dissector validation, packet slice export, row-level import validation and legal review. No third-party binaries bundled |
| T9 / A9 · guides | Dynamic agent pages, [Director](DIRECTOR.md) and [assistant and model setup](ASSISTANT.md) | Per-agent examples and limits, complete admin guide after settings land |
| T10 · tests | See results below | Full reference runs and real-data validation, release attestation, tool drift and client installation checks from handoff |
| T11 · commercial | Existing preview site, billing tests, workstation CI | Paddle checkout and entitlement delivery, hosted portal, SBOM, signing, release gates and production deployment |
| Console and website | 3D activity indicator with reduced motion, plan table, case search, bilingual website guidance | Full interactive visualization, ATT&CK matrix, TOTP QR, accessibility and multilingual review, real customer reviews with consent |
| Windows, macOS and Linux | Workstation build and smoke workflow. [Earlier branch run](https://github.com/faresadell/Ravnir/actions/runs/50458149369) | Verify each new commit. Unsigned bundles are previews. Endpoint builds, native confinement, signed updates and platform acceptance remain separate work |

## Additional engineering in FINAL_REPORT section 6b

- Validate parser coverage with licensed real datasets and measure false positives and negatives beyond Sigma.
- Review live memory acquisition and containment design. Keep approval requirements for collection and response.
- Add role-specific MFA enforcement, extended roles, WebAuthn, SAML, SCIM and live identity provider tests.
- Evaluate trusted timestamps, HSM/KMS signing, rootless runc and a separate KVM analysis environment.
- Test shared portal rate limits and deployment with Caddy and Docker.

## Deployment dependencies

Keep private keys outside the repository. Owner-controlled items in CODEX_HANDOFF section 3 and FINAL_REPORT section 6a remain tracked there. They include legal and seller verification, branding and optional ad changes, support mailbox testing, optional website AI credentials, provider and plan decisions, real customer reviews, certificate provisioning, Paddle, hosting, TLS, SMTP and licensing keys. Site changes here are source changes only.

## Local checks on this revision

- Production console build and draft site build completed. The focused Python run passed 170 tests and 547 subtests. Nine integration checks skipped because qpdf or TSK were unavailable. This run included the authorization matrix, API roles, synthetic evidence, preview, assistant, portal and site.
- Local provider tests used a fake model and mocked HTTP. The packet tests used synthetic field rows. The UI handoff test used a synthetic capture. No production evidence or external inference was used.
- Wider diagnostic runs in this environment, before installing local filesystem tools, reported billing 12 passed, Python e2e 19 passed and 2 skipped, and integration 152 passed, 464 skipped, 6 failures and 6 setup errors. Dependency trace tests require working external binaries and isolation. The focused real-filesystem rerun used relocated Debian e2fsprogs. It does not clear the full integration failures.
- Worker checks reported 8 passed and 384 skipped. All 293 graph checks skipped. The performance harness skipped SQLite because network namespaces were unavailable and PostgreSQL because psycopg was absent. No throughput claim. The standalone reference scripts in tests/tools need separate oracle environments and datasets. Pytest discovery alone does not run them.
- Chromium ran 47 checks against the production console build, API and runner with synthetic evidence. All passed, including preview, linked search, capture reference and attributed CSV intake.
