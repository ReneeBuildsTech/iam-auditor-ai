# False Positive / False Negative Testing — Risk Scoring

ITDR Wave, Sub-wave 2. Grounded in eight real test cases run against
`scorer/risk_scorer.py`'s actual scoring functions (`score_policy`,
`score_credentials`, `score_azure_role_definitions`,
`score_azure_role_assignments`) — not a hypothetical description of
methodology. Every case below was proposed with a stated prediction
*before* being run, then actually executed; one prediction turned out
wrong, and that's reported here too, not smoothed over.

Two real bugs were found and fixed as a direct result. One real
limitation was found and deliberately **not** fixed — documented instead,
same posture as the `RemediationEngine`-no-production-trigger and
no-reachable-Azure-tenant gaps already logged in
`ITDR_WAVE_BUILD_LOG.md`.

## Method

For a representative slice of the rule set across all three
`FindingType` categories (`policy`, `credential`, `azure_rbac`), constructed
paired known-good/known-bad inputs, plus at least one deliberately
tricky case per category designed to probe a plausible false positive or
false negative — not just an obvious pass/fail. Ran every case against
the real scoring functions and compared actual output to the stated
prediction.

## Results

| # | Case | Prediction | Actual (before fix) | Actual (after fix) |
|---|---|---|---|---|
| 1 | `WILDCARD_RESOURCE` known-bad: `Resource: '*'` | Triggers, HIGH/75 | ✅ Triggers, HIGH/75 | — |
| 2 | Known-good: fully-specific ARN | No findings | ✅ No findings | — |
| 3 | **Tricky**: `Resource: 'arn:aws:s3:::company-data-*/*'` | No findings (predicted gap) | ✅ Confirmed gap — no findings | **Fixed** — now triggers |
| 4 | `CREDENTIALS_NEVER_USED` known-bad: `last_used_date: 'N/A'` | Triggers | ✅ Triggers | — |
| 5 | Boundary: 90 days / 89 days unused | Triggers / no findings | ✅ Both correct | — |
| 6 | **Tricky**: `last_used_date: 'not-a-real-date'`, active key | No findings, silent (predicted gap) | ✅ Confirmed gap — silently skipped | **Fixed** — now logs a warning |
| 7 | **Tricky** (azure): narrow `actions` + `notActions` present | No findings | ✅ Correct — validates gating logic | — |
| 8 | **Tricky** (azure): `Contributor` resource-scoped to an Automation Account | No findings (predicted gap) | ✅ Confirmed gap — no findings | **Not fixed** — documented below |

All 8 predictions matched actual behavior on the first run (case 3's
"prediction wrong" only appears when re-run post-fix, which is the
expected/correct outcome of having fixed it — not a surprise).

## Bug 1 (fixed): `WILDCARD_RESOURCE` used exact-string list membership, not pattern matching

**Case 3.** The check was `'*' in resource` — exact list-element
membership. `resource = ['arn:aws:s3:::company-data-*/*']` doesn't
contain the literal element `'*'`, so a prefix-wildcarded bucket name
(matching an open-ended *set* of buckets, a genuinely broad grant)
silently passed as clean.

**Fix**: `_resource_has_broad_wildcard()` splits each resource ARN on the
first `/` and checks the identifier segment (before the first `/`) for a
wildcard character. This had to thread a needle: `arn:aws:s3:::example-bucket/*`
(a wildcard confined to the trailing object-key segment of one specific,
named bucket) is an existing, already-tested "known-good" case
(`test_clean_scoped_policy_produces_no_findings`) and a common, legitimate
IAM pattern — it must stay unflagged. Splitting on the first `/` catches
`company-data-*` (broad, in the identifier segment) while leaving
`example-bucket/*` (narrow, wildcard only in the trailing segment)
correctly clean. Verified both directions after the fix: case 3 now
triggers, the existing clean-policy test still passes.

Regression test: `tests/test_risk_scorer.py::test_prefix_wildcard_bucket_name_flagged_wildcard_resource`
(exact case-3 input).

## Bug 2 (fixed): unparseable `last_used_date` on an active key was silently skipped

**Case 6.** `datetime.fromisoformat()` failing on a malformed
`last_used_date` value was caught by a bare `except (ValueError, TypeError): continue`
— no finding, no log line, nothing. An active credential with an unknown/
unparseable usage date is itself a state worth surfacing, not silence.

**Fix**: logs a warning (`log.warning(...)`, including the username and
the malformed value) before continuing. Deliberately **not** a new
finding type or severity — this could just as easily be a rare
credential-report data-quality anomaly, not a security finding in its
own right, so a new scoring category would be overclaiming what's known.
A visible warning is the proportionate fix.

Regression test: `tests/test_risk_scorer.py::test_malformed_last_used_date_logs_warning_not_silent`
(exact case-6 input, asserts both "still no finding" and "warning
actually logged" via `caplog`).

## Known limitation (not fixed): scope-breadth check has no notion of blast radius through managed identities

**Case 8.** `Contributor` assigned at
`/subscriptions/{id}/resourceGroups/automation-rg/providers/Microsoft.Automation/automationAccounts/prod-automation`
passes `_is_broad_scope()` as narrow — it's resource-scoped, not
subscription- or management-group-scoped, exactly what that function
checks for. But Azure Automation Accounts commonly run under a
high-privilege managed identity — a real, documented escalation pattern
(low-privilege write access to an Automation Account that runs as a
high-privilege identity; same class of risk as a Contributor role able to
deploy Azure Functions that execute under a high-privilege identity — see
the sources cited when this rule set was proposed). `Contributor` on just
this one resource can mean subscription-wide reach in practice, and the
current heuristic can't see that.

**Why this isn't fixed here**: `_is_broad_scope()` checks the *shape of
the scope string* — it has no way to know what a given resource actually
*is*, let alone what identity it runs as or what that identity can do.
Closing this gap for real would mean resolving the scope to its actual
resource, looking up whether it has a managed identity, and then
recursively evaluating *that* identity's own role assignments — a
graph-traversal problem, not a string check. This is the same class of
gap as the `RemediationEngine`-no-production-trigger and
no-reachable-Azure-tenant items already in `ITDR_WAVE_BUILD_LOG.md`: real,
worth knowing about, and a nontrivial future enhancement rather than a
quick fix bundled into this pass.

## What this exercise did and didn't cover

Covered: a representative slice (`WILDCARD_RESOURCE`, both credential
rules, and azure_rbac's wildcard/notActions/scope rules), each with a
paired known-good/known-bad case and at least one adversarial probe per
category. Not covered: an exhaustive sweep of all 13 rules — `WILDCARD_ACTION`,
`PRIVILEGE_ESCALATION_PATH`, `MISSING_MFA_CONDITION`, `NOT_ACTION_ALLOW`,
`ROLE_ASSIGNMENT_ESCALATION_PATH`, `CUSTOM_ROLE_WILDCARD_ACTION`, and
`EXTERNAL_GUEST_PRIVILEGED_ROLE` weren't independently FP/FN-probed this
pass (though `WILDCARD_ACTION` and `PRIVILEGE_ESCALATION_PATH` do have
existing known-good/known-bad unit coverage in `tests/test_risk_scorer.py`
from before this exercise). A full sweep is legitimate future work, not
assumed complete here.
