# The Director (rule-based, phase A1)

The Director turns an examiner's goal into one budgeted request for the investigation engine. **No model is consulted.** It only chooses among tasks
the engine already defines, and every task goes through the normal submission path: same validation, scope, grants, two-person rules and audit.

Code: `packages/core/argus_core/engine/director.py`. Service: `submit_director`, `director_goals`, `director_progress`. Tests: `tests/unit/test_director.py`,
`tests/api/test_api_director.py`.

## What it does
1. **Goal.** A goal id (`GET /v1/engine/director/goals`), or a sentence of at most 300 characters that fixed keyword rules map to one goal. The most keyword
   hits win; ties go to the first goal in the table; no match means full triage, and the answer says "no keyword matched". Whole words only.
2. **Plan.** It takes the full evidence-aware plan from `investigate.py` (so a capability with no usable agent or tool is still reported as unplanned) and keeps the
   capabilities the goal needs. Integrity, description and classification always stay. Any task that depended on a removed one is removed too.
3. **Budget.** `max_tasks` (default 40, at most 78), `max_task_timeout_s`, `max_attempts`, `max_total_runtime_s` (worst-case serial time). A plan that does not
   fit is **refused with the numbers**, never truncated. Per-task caps are enforced by the engine at run time.
4. **Audit.** `engine_director_planned` records the goal, who chose it (examiner or keyword rule), the task count, the budget and what was left out. The
   examiner's sentence is **not** stored, only its length.
5. **Progress.** `GET /v1/engine/requests/{id}/progress`: counts per state, percent, failed tasks, and branches skipped because they did not apply (these are not
   failures and do not hold the request open).

## What it cannot do
Run a tool, approve anything, change a policy, or turn a hypothesis into a finding. It has no permission of its own beyond the caller's `engine.submit`.

## Goals today
Full triage, Windows triage, Linux and macOS triage, malware triage (static only), network review, disk overview, cloud and identity logs, email and phishing,
document review, memory review (needs an operator-installed Volatility 3), browser history.

## Not done yet (rest of phase A1 and later phases)
- The console "Investigate" dialog (the API exists; the page does not).
- The optional model layer (A5 to A7): suggestions would be validated by this same planner, and any narrative would be labelled AI-drafted.
- Goal templates are rules, not learning. Adding a goal is a code change with a test.
