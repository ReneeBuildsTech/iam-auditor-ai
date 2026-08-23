# JIT / Time-Bound Access Remediation

ITDR Wave, Sub-wave 2. The first JIT/time-bound remediation concept in
either repo — `remediator/remediator.py::remediate_stale_role_assignment()`
+ `remediate_azure_rbac()`.

## Candidate: `STALE_ROLE_ASSIGNMENT_90_DAYS`

Evaluated against all 13 rules across `policy`/`credential`/`azure_rbac`
before picking one (full table in the conversation that proposed this —
summarized here, not re-derived): the requirement was an unambiguous
condition with a safely reversible remediation, specifically *not*
routing through anything with `RemediationEngine`'s Sub-wave-1
no-production-trigger problem.

`STALE_ROLE_ASSIGNMENT_90_DAYS` won on conceptual fit, not convenience:
Azure PIM's eligible-vs-active model exists *specifically* to convert
standing, rarely-used privileged access into activate-on-demand access —
that's not an analogy stretched to fit, it's the literal purpose of the
feature (see the CIS Azure Foundations Benchmark / Microsoft sources
cited when `STALE_ROLE_ASSIGNMENT_90_DAYS` itself was proposed in Sub-wave
2). The honest cost, stated plainly rather than glossed over: it inherits
`azure_rbac`'s existing fixture-only status (no reachable Azure tenant —
`ADR-006` in `multicloud-identity-governance`), so this remediation is
simulated too, not actually callable.

The runner-up, `CREDENTIALS_UNUSED_90_DAYS` (AWS, live-testable today),
was rejected specifically because actually wiring in a live remediation
for it would mean real, unguarded AWS write calls (`update_access_key`)
— reopening the exact risk class flagged for `RemediationEngine` in
Sub-wave 1, not avoiding it.

## What "remediated" means here — a state migration, not a binary flag

Every other remediated/not-remediated model in this portfolio
(`multicloud-identity-governance`'s `ledger.py`, a `remediated` INTEGER
column flipped by `mark_remediated()`) is a **binary flag on a durable
record**: the same `finding_id` recurs across scans until something
explicitly marks it fixed.

`STALE_ROLE_ASSIGNMENT_90_DAYS` doesn't fit that model, and forcing it to
would be wrong, not just inconvenient. Converting a standing assignment
to PIM-eligible doesn't eliminate the access — the principal can still
get it, just has to activate it first. There's no "risk is now zero"
moment to flip a flag at. But there's a cleaner property available
instead: `score_azure_role_assignments()` only ever scans
`Microsoft.Authorization/roleAssignments` — **standing** assignments. A
converted assignment stops existing in that collection at all (it becomes
a `roleEligibilityScheduleRequests` schedule, a different Azure object
type). A future real scan would simply stop seeing it — structurally, not
because a flag was consulted. Same effect a deleted AWS access key has on
a future credential report. No remediated-flag bookkeeping needed for
this finding type; `remediate_stale_role_assignment()`'s return value
doesn't include one on purpose (`test_remediate_stale_role_assignment_is_not_a_binary_flag`).

## The remediation shape, grounded in the real Azure PIM API

`remediate_stale_role_assignment()` returns a `SimulatedApiCalls` list —
two real Azure Resource Manager calls a live implementation would
actually make, not invented endpoints:

1. `DELETE {assignment.id}` — remove the standing
   `Microsoft.Authorization/roleAssignments` record.
2. `PUT .../providers/Microsoft.Authorization/roleEligibilityScheduleRequests/{id}`
   — the real Azure PIM API for creating an eligible-assignment schedule,
   with `requestType: "AdminAssign"` and a `scheduleInfo` block, matching
   Azure's actual request shape for this operation.

Every result also carries an explicit `Note` stating this is simulated
and citing `ADR-006` — never presented as live-equivalent.

## Closing the landmine: an explicit `azure_rbac` routing branch

`scheduler/cron_runner.py`'s remediation dispatch was a plain
`if FindingType == 'credential' ... else: remediate_policy(...)`.
`remediate_policy()` is built entirely around AWS IAM policy-document
shapes (`Document.Statement`). Proven directly, not assumed
(`test_remediate_policy_would_have_silently_mishandled_azure_rbac_shape`):
handing it a raw `azure_rbac` `Document` (a role assignment dict, no
`Statement` key) doesn't crash — `.get('Statement', [])` defaults to an
empty list — it silently returns `Changes: []`, implying "nothing to fix"
even for a real, scored finding.

`azure_rbac` scoring isn't wired into the live pipeline yet (confirmed —
`cron_runner.py` never calls `score_azure_role_definitions`/
`score_azure_role_assignments`), so this fallthrough has never actually
fired in practice. Fixed anyway, structurally, rather than left as a
documented risk waiting for whoever wires the scan step in later to
rediscover it: `cron_runner.py` now has an explicit
`elif FindingType == 'azure_rbac': remediate_azure_rbac(...)` branch.

`remediate_azure_rbac()` itself only handles `STALE_ROLE_ASSIGNMENT_90_DAYS`
— the other five `azure_rbac` rules get an honest
"no automated remediation built yet, manual review required" placeholder,
not a fabricated fix. Most of them wouldn't want a JIT conversion anyway
(`EXTERNAL_GUEST_PRIVILEGED_ROLE`'s correct remediation is removal, per
Microsoft's own guidance already cited when that rule was proposed) —
building remediation for all five is real future scope, not assumed done
here.

## Tests: real output

`tests/test_azure_rbac_remediation.py` — 7 new tests: the PIM API call
shape (method/URL/body fields), the "not a binary flag" property, the
justification citing the real staleness detail, the dispatcher routing
`STALE_ROLE_ASSIGNMENT_90_DAYS` correctly and everything else to the
honest placeholder, and the landmine reproduced directly against
`remediate_policy()` before showing the dispatcher's correct behavior.

```
$ python -m pytest tests/ -v
...
46 passed in 0.18s
```
(39 from before this pass + 7 new.)
