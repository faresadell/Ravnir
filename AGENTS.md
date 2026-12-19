# Instructions for coding agents (Codex and others)

Read these first:
1. `docs/PROJECT_MAP.md`: what the project is, the layout, how to run things, what is done and what is missing, and the rules.
2. `docs/LAUNCH_PROGRAM.md`: the ledger. A status changes only with a commit plus a test that ran.
3. `docs/AI_AGENTS_PLAN.md`: the next big program (Director agent, specialist agents, assistant, LLM providers).
4. `docs/FINAL_REPORT.md`: hand-over report (state at 8ba7d64, tests that ran, website structure, owner actions, next steps).
5. `docs/COMPLETE_REPORT.md`: the latest complete report (agents A1-A3, tests that ran, everything missing).
6. `docs/CODEX_HANDOFF.md`: task-by-task continuation plan for Codex, full agent/tool list and repo map.

## Non-negotiable rules (short form; full list in docs/PROJECT_MAP.md §7)

**Truth and tests**
- Never claim something works without a test that ran. Never fabricate results, metrics, findings or reviews.
- Never weaken, skip or delete tests, security controls, the release gate or the vulnerability gate to make CI pass.

**Secrets and evidence**
- Never commit or print secrets, private keys, tokens or real evidence. The owner's signing and licence keys never enter the repo.
- Never send evidence to external services (including LLMs) without explicit per-case authorisation.

**Agents and analysis**
- No LLM creates or confirms findings: AI output is a labelled hypothesis.
- No agent gets shell or unrestricted network access, or the right to modify evidence or security policy. No remote shell.
- Never execute malware or suspicious evidence.

**Licensing**
- No AGPL or non-commercial code. GPL tools (Wireshark/TShark, Autopsy) are operator-installed, never bundled.
- Volatility is never bundled.

**Git**
- No force-push, no history rewriting, no interactive git. Do not `git stash` while tests run.
- Do not edit `tests/support.py`.

## Before you push

- Run the relevant suites:
  - `scripts/run_tests.sh` for Python;
  - `python3 -m pytest -q tests/<suite>` for one suite;
  - `scripts/e2e_web.sh` for the console.
- If you touched the website, run `python3 scripts/build_site.py --out dist/site` and commit the regenerated `api/ask_kb.json`.
- Update the ledger row and the feature doc you changed.
