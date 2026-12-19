# Advisor (phase A3)

`engine/advisor.py` — `GET /v1/engine/requests/{request_id}/advice` (permission `engine.read`, case access required).

It reads the recorded result of a **finished** request and returns four kinds of proposal. It uses fixed rules, no model, and has no network or process access (a test asserts the module imports none).

| Proposal | Source | Rule |
|---|---|---|
| `hunts` | `deploy/hunts` library | at least one required record type of the hunt exists in the investigation's records (same record model the hunting module uses) |
| `playbooks` | `deploy/playbooks` | the playbook's categories include a category derived from the findings by whole-word keyword rules; approval steps are listed |
| `collections` | `deploy/collectors` | the profile's platform matches the platform the recorded item types point to (win./linux./mac.); the profile's `requires_approval` is shown |
| `iocs` | the result's own indicators | a CSV for the case's own IOC import; values that cannot be normalised are listed as skipped; **no enrichment, nothing is sent** |

Every proposal carries `proposed_only: true`. The Advisor creates no hunt, incident, IOC set or collection job and runs no tool. Acting on a proposal uses the normal endpoints, with the examiner's own permission, and collection keeps its existing approval flow. The read is audited as `engine_advice_read` (counts only).

## Limits (do not overstate)
- Keyword matching is coarse: a proposal is a lead, not a conclusion. The examiner decides the incident category.
- Hunts see only what ARGUS recorded (see `hunting.COVERAGE_NOTES`).
- There is no live threat-intelligence feed. Offline IOC sets are imported by the examiner.
- Orchestrated specialist agents for these four roles are not built; this is the safe, proposal-only subset. Console: "Next steps" tab on the investigation page (type-checked and built; no e2e yet).

Tests: `tests/unit/test_advisor.py` (8), `tests/api/test_api_director.py::test_advice_is_proposals_only_and_guarded`, `tests/security/test_authorization.py`.
