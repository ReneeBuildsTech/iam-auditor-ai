# ADR-001: Verification methodology — live proof and negative testing over config review

**Status:** Accepted

## Context

This is the first ADR in this repo — `docs/adr/` didn't exist before it —
written as part of the ITDR Wave's closing pass (Sub-wave 5). The practice
it documents isn't new to this wave, though; it's the consistent pattern
across this repo's own `ITDR_WAVE_BUILD_LOG.md`, worth naming explicitly
now. Three companion repos already carry the same ADR, each grounded in
its own examples: `keycloak-iam-lab`
(`docs/adr/0004-verification-methodology.md`), `grc-access-ai`
(`docs/adr/0001-verification-methodology.md`), and this wave's paired repo,
`multicloud-identity-governance` (MIG)
(`docs/adr/ADR-009-verification-methodology.md`). This one follows their
structure — five verification habits, each cited against a real instance —
rather than inventing a new format.

The problem this addresses: this repo's detection and remediation logic is
easy to under-verify. A rule addition, a metric, a remediation function
that looks pure on inspection, or an assumption carried over from the
paired MIG repo can all look correct in the diff while being subtly wrong
in ways that only surface once actually run, actually scored against a
real fixture, or actually checked against this repo's own code rather than
assumed to mirror MIG's. More than once this wave, that gap — between "the
code looks right" and "it's been shown to actually work, in this repo,
specifically" — is where the real bug or the real correction turned out to
live.

## Decision

Five verification habits, adopted as standing practice, each grounded in a
real instance from this repo's own `ITDR_WAVE_BUILD_LOG.md`:

### 1. Negative-test every grant or policy, not just the positive case

- **NetworkPolicy default-deny** (Sub-wave 1): re-verified independently
  for this namespace, not assumed identical to MIG's on the grounds of
  "same node, same CNI." A throwaway pod (`netpol-deny-test`) was actually
  run against all three Services (`prometheus`, `pushgateway`, `grafana`)
  in the `iam-auditor` namespace; all three failed identically with
  `curl: (7) Failed to connect`, paired with the positive case already
  proven by a real Pushgateway push and Grafana's own datasource-proxy
  query succeeding through the same policies.

### 2. Live verification over config review — check the real code before shipping something that depends on its shape

- **The metric designed, then removed, before it shipped** (Sub-wave 1):
  `iam_auditor_critical_alert_errors_total`, plus an
  `IAMAuditorCriticalAlertPublishFailed` alert rule, were initially
  designed mirroring MIG's dead-letter-style tracking. Caught before
  applying, by actually reading `reporter.py`'s
  `publish_critical_alerts()`: it has no `try`/`except` around
  `sns.publish()` (unlike MIG's `alerting.py::publish_with_deadletter`) —
  a real failure there crashes the whole run before any per-alert error
  metric could execute, making the counter and rule structurally
  unreachable. Both were removed, the success-side counter was kept, and
  the gap was documented in code comments and the rules file instead of
  shipping an alert that could never fire.

### 3. Distinguish "not found" from "doesn't exist" — state search-coverage limits honestly

- **The `cron_runner.py` crontab investigation** (Sub-wave 1): historical
  logs confirmed the pipeline ran on a real schedule through 2026-07-18,
  and `crontab -l` confirms the line is now commented out — but no record
  was found of *when* or *why* it was disabled, or whether a previously
  planned credential-debugging session ever happened. Recorded explicitly
  as "this search was conducted from within a MIG-context session... this
  reflects incomplete search coverage, not a confirmed conclusion that no
  record exists" — an earlier "possible stopgap" idea was named as a
  hypothesis, not asserted as the finding.

### 4. Correct your own claims when evidence contradicts a planning assumption

- **The "3 finding types" premise, corrected before building** (Sub-wave
  2): the wave's original scoping session implied a 3-item finding-type
  scheme this repo's 4th type would extend. A fresh read of
  `scorer/risk_scorer.py` (confirmed unchanged via `git log` since Sub-wave
  1) found the real structure — 7 rule IDs across exactly 2 `FindingType`
  categories (`policy`, `credential`) — with no "3" to correct to.
  Reframed as adding a new category structurally parallel to the existing
  two, before any scoring logic was written against the wrong premise.

  > **Update (2026-10-31):** The "exactly 2" count describes the code as it
  > stood when this investigation ran, before the Azure RBAC category was
  > added. `scorer/risk_scorer.py` now defines three `FindingType` values
  > (`policy`, `credential`, `azure_rbac`) and 13 rule IDs. The text above
  > is left as originally written.

### 5. Follow the investigation to the real root cause, even when it changes the plan

- **FP/FN testing found two real bugs, fixed both, before any code
  shipped** (Sub-wave 2): eight structured known-good/known-bad/adversarial
  test cases were run against the actual scoring functions first,
  predictions checked against real behavior. Two confirmed gaps were
  fixed — `WILDCARD_RESOURCE`'s exact-string check missing
  prefix-wildcarded resource identifiers (`arn:aws:s3:::company-data-*/*`),
  and an unparseable `access_key_1_last_used_date` being silently skipped
  with no finding and no log line. One confirmed gap
  (`_is_broad_scope()`'s scope-string-only check missing a
  managed-identity blast-radius traversal) was deliberately **not**
  fixed — documented in `FPFN_TESTING.md` as a real, harder graph-traversal
  problem rather than patched around.
- **The `remediate_policy()` landmine, reproduced directly, not assumed**
  (Sub-wave 2): scoping the JIT/time-bound remediation work surfaced that
  `cron_runner.py`'s remediation dispatch fell through to
  `remediate_policy()` (AWS-policy-shaped) for anything that wasn't
  `'credential'` — including any future `azure_rbac` finding. Rather than
  assume this was harmless because `azure_rbac` scoring isn't wired into
  the live pipeline, it was reproduced with a real test
  (`test_remediate_policy_would_have_silently_mishandled_azure_rbac_shape`,
  confirming a silent `Changes: []` rather than a crash) and closed with an
  explicit `elif` branch before it could be rediscovered by whoever wires
  that scan step in later.

## Consequences

- **Slower, and the build log entries are long.** Every citation above is
  time a "the diff looks right, and it probably matches MIG's pattern"
  pass wouldn't have spent. Accepted deliberately: in this repo's own
  history, that time is what caught a metric that could never have fired,
  a wrong planning premise, two real detection bugs, and a remediation
  landmine before any of them shipped as the final answer.
- **Verification artifacts belong in the build log alongside the
  change** — the FP/FN predictions and real outcomes, the exact search
  performed and its coverage limits, the fixture files themselves shaped
  like real ARM/Graph responses — not just the final passing test count.
- **Not a correctness guarantee.** This catches a specific, recurring
  failure mode — detection or remediation logic that looks correct but was
  never scored against a known-good/known-bad case, or an assumption
  carried over from the paired repo without being checked against this
  repo's own code — not a substitute for design review, and it doesn't
  cover failure modes that only appear under production load or scale this
  lab doesn't reproduce.
- New work in this repo is expected to hold itself to the same five habits
  and to cite the specific verification performed (command, output,
  section) rather than assert that something was verified — including
  assumptions inherited from MIG, which get checked here, not reused on
  faith.
