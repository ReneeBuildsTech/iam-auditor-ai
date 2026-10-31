# ITDR Wave — Build Log

Dedicated wave build log per CLAUDE.md's convention (separate from MIG's
own `ITDR_WAVE_BUILD_LOG.md` — these are two separate repos with separate
histories). Covers Sub-wave 1 (Foundation) for `iam-auditor-ai`,
mirroring MIG's Foundation pass in kind, adapted in specifics.

Branch: `feature/observability-hardening`.

## Sub-wave 1: Foundation

### Investigation before building (per explicit instruction)
Confirmed rather than assumed, before writing any code:
- **Git status**: clean except one problem — an untracked `CLAUDE.md`
  that was actually MIG's file (wrong repo's content). Replaced with a
  real iam-auditor-ai `CLAUDE.md`.
- **Branch**: this repo and MIG are genuinely separate git repositories
  with separate histories (confirmed via `git remote -v` — distinct
  GitHub repos). `feature/observability-hardening` did not exist here;
  branched fresh from this repo's own `main` (`b5f3f32`), not from
  anything MIG-related.
- **Pipeline shape**: `scheduler/cron_runner.py::main()` is a single
  linear pipeline in one process (`run_scan()`/`--mock` →
  `score_all()`+`score_credentials()` → `explain_policy()` per finding,
  real Bedrock call every time, no mock mode for that stage →
  `remediate_policy()` for policy findings — see below — →
  `generate_report()`), structurally different from MIG's split
  reconcile/remediate processes.
- **Finding vocabulary**: confirmed by reading `scorer/risk_scorer.py`,
  not assumed to mirror MIG's. Two `FindingType`s (`policy`,
  `credential`), 7 rule IDs (`WILDCARD_ACTION`, `WILDCARD_RESOURCE`,
  `PRIVILEGE_ESCALATION_PATH`, `MISSING_MFA_CONDITION`,
  `NOT_ACTION_ALLOW`, `CREDENTIALS_NEVER_USED`,
  `CREDENTIALS_UNUSED_90_DAYS`), each with a `severity` and `score`,
  summed into `RiskScore` + a banded `Severity`. Metric labels use this
  vocabulary, not MIG's.
- **K8s footprint**: confirmed zero — no manifests anywhere in the repo,
  `kubectl get ns iam-auditor` → NotFound, no cluster resources reference
  this project at all.

### `remediate_policy()` is structurally different from MIG's RemediationEngine
`remediator/remediator.py::remediate_policy()` is pure and local — it only
generates a suggested least-privilege replacement policy document and a
list of change descriptions. It never calls AWS. There is no equivalent
here of MIG's "synthetic input still makes real destructive calls" risk.
It's also actually wired into the real pipeline (`cron_runner.py` calls it
for every non-credential finding) — unlike MIG's `RemediationEngine`,
which had zero production call sites.

### cron_runner.py's production trigger — the actual MIG-analog finding, different in kind

**Confirmed:**
- `cron_runner.py` was installed and working via crontab
  (`0 */6 * * *`) as of 2026-06-26, with a verified manual run shipping
  real findings to S3.
- The first scheduled run (~2026-06-21, 06:00 EDT) failed silently — no
  `cron_runner` entry in `/var/log/cron` at all.
- Two suspected causes were identified at the time: a fragile relative
  log-redirect path (cron's working directory is undefined), and a
  possible AWS credential-chain gap (cron doesn't source `~/.bashrc`, so
  env-var-based credentials would be absent from a non-interactive run).
- The relative-path issue was fixed; the credential-chain question was
  left open, with a dedicated troubleshooting session planned to resolve
  it.
- Historical logs (`logs/cron.log`, `logs/scan_*.json`) confirm it ran on
  a real schedule through 2026-07-18.

**Not yet found — search limitation, not confirmed absence:** no record
has been found yet of when or why the crontab line was subsequently
commented out, or of whether the planned credential-debugging session
actually happened. This search was conducted from within a MIG-context
session, and MIG's own build history is itself fragmented across 7-8
separate chat sessions — this reflects incomplete search coverage, not a
confirmed conclusion that no record exists. **No reason for the disabling
is asserted here** — the earlier "possible stopgap during credential
debugging" idea is a hypothesis, not a finding, and is not presented as
likely without a more targeted search of this repo's own session history.

**Current state, live-confirmed:** `crontab -l` shows the line commented
out; no systemd timer exists for this repo either (only MIG's
`mcig-heartbeat.timer`/`mcig-reconcile.timer` are active on this VM).
**Not re-enabled as part of this sub-wave** — per the same "flag it, don't
fix it" discipline applied to MIG's `RemediationEngine` gap. Live
verification of the pipeline (below) was done via manual invocation
instead.

**Closed 2026-09-04 (post-wave):** A `IAMAuditorScanStale` alert during a
cross-repo reconciliation-stall diagnosis (paired with a real, separate
MIG bug — see MIG's own build log for that half) traced straight back to
this exact gap: it was never a second, independent incident, just this
same commented-out crontab line, still commented out, months later —
confirmed by `logs/cron.log`'s last entry sitting at 2026-07-18 with
nothing after it. Fixed by migrating off cron entirely rather than just
re-enabling the line, per the rationale that cron gave zero debugging
signal here (one stale log timestamp, no error, nothing) versus how fast
MIG's `journalctl`-backed systemd timer let this same session pin an
exact root cause for its half of the incident. `scheduler/cron_runner.py`
now runs via `iam-auditor-scan.timer` / `iam-auditor-scan.service`
(systemd `--user`, same `0 */6 * * *`-equivalent cadence, same
`venv/bin/python3` invocation the old crontab line already used
correctly). Live-verified: manual `systemctl --user start
iam-auditor-scan.service` completed with `status=0/SUCCESS`, produced a
real scan report (`logs/scan_6bc5ae97_20260904T180505Z.json`, 7 policies
analyzed), and shipped it to
`s3://org-siem-logs-123456789012/source=iam-auditor/...` — confirmed
present in S3 directly, not just trusted from the run's own log line.
`loginctl show-user $USER -p Linger` confirmed `Linger=yes`, so the
timer survives logout/reboot without depending on an active session. The
old crontab line was removed (not just left commented) with an inline
note pointing here, so it doesn't look like an unexplained oversight to
a future reader. **This gap is no longer standing.**

### Finding: NodePort host→pod source IP re-verified, not assumed from MIG
Re-tested live for this namespace rather than reusing MIG's finding on
the assumption it'd be identical (same node, same CNI, but still tested):
`sudo tcpdump -i any -n "port 9091 or port 30092"` while curl-POSTing to
`http://<node-ip>:30092/...`. Result: `10.42.0.1.<srcport> >
10.42.0.112.9091` — the same cni0 bridge gateway address MIG observed,
confirmed independently for this namespace's own Pushgateway pod.
`k8s/pushgateway/network-policy.yaml`'s ingress rule uses
`ipBlock: 10.42.0.1/32`. Verified working after the policy was live: a
real push through the NodePort succeeded, and Prometheus scraped and
served the pushed value on query.

### Finding: a metric designed, then removed, before it shipped
Initially designed `iam_auditor_critical_alert_errors_total` +an
`IAMAuditorCriticalAlertPublishFailed` alert rule, mirroring MIG's
dead-letter-style tracking. Caught before applying: `reporter.py`'s
`publish_critical_alerts()` has no `try`/`except` around `sns.publish()`
(unlike MIG's `alerting.py::publish_with_deadletter`) — a real failure
there crashes the whole run before any per-alert metric could execute, so
the counter and rule would have been structurally unreachable. Removed
both, kept only the success-side counter
(`iam_auditor_critical_alerts_published_total`), and documented the gap
in `metrics/metrics.py`'s comments and `k8s/prometheus/rules-configmap.yaml`
instead of shipping an alert that could never fire. Adding the missing
`try`/`except` to `reporter.py` would be a real resilience fix, not
observability — out of scope for this sub-wave, consistent with not
touching the crontab line above.

### Verified live: a real (non-mock) `cron_runner.py` run, end to end
Ran the real pipeline (`python scheduler/cron_runner.py`, live AWS IAM +
live Bedrock, `PUSHGATEWAY_URL` pointed at the deployed Pushgateway's
NodePort) — per explicit direction, same standard as MIG's real
reconciliation run:

- Real run: 4 flagged policies/credentials (`GRCPlatformPolicy`: 775,
  `IAMAuditorAIPolicy`: 450, `AWSQuickSightIAMPolicy`: 75,
  `AllowSelfManageMFA`: 75).
- `iam_auditor_scan_runs_total{status="success",job="iam_auditor_scan"}` → `1`
- `iam_auditor_flagged_items_total`: `policy/CRITICAL` → `2`,
  `policy/HIGH` → `2` — sums to 4, matching the run's own logged count.
- `iam_auditor_rule_occurrences_total`: `MISSING_MFA_CONDITION` → `1`,
  `PRIVILEGE_ESCALATION_PATH` → `1`, `WILDCARD_RESOURCE` → `16`.
- `iam_auditor_critical_alerts_published_total` → `2` — both of the two
  RiskScore ≥ 100 findings (`GRCPlatformPolicy`, `IAMAuditorAIPolicy`)
  triggered a **real** SNS publish, and both metrics confirm success (not
  mocked — this is the real `reporter.py::publish_critical_alerts()` path
  actually executing).
- Confirmed the same panel query resolving through **Grafana's own
  datasource proxy**, not just Prometheus directly.

### NetworkPolicy verified both directions
Positive: the real push above succeeded through `pushgateway-netpol`;
Prometheus's scrape shows `up`; Grafana's dashboard proxy successfully
queried Prometheus.

Negative: launched a throwaway pod (`netpol-deny-test`, no matching `app`
label) in the `iam-auditor` namespace and attempted to reach all three
Services. All three failed identically — curl exit code 7:
```
curl: (7) Failed to connect to prometheus.iam-auditor.svc.cluster.local port 9090
curl: (7) Failed to connect to pushgateway.iam-auditor.svc.cluster.local port 9091
curl: (7) Failed to connect to grafana.iam-auditor.svc.cluster.local port 3000
```

### RBAC audit: clean
`k8s/rbac_audit.sh` applied MIG's fix upfront (queries the live
ConfigMap's data via `kubectl get configmap ... -o jsonpath`, not a
`grep` on the source file) rather than rediscovering that same bug. Live
output, all three workloads:
- All three pods run as the `default` ServiceAccount with
  `automountServiceAccountToken: false` explicitly set.
- Structural check confirmed **no** `kube-api-access-*` volume is mounted
  on any of the three pods.
- `kubectl auth can-i --list --as=system:serviceaccount:iam-auditor:default`
  shows only baseline self-review grants — nothing workload-specific,
  nothing elevated.
- Live scrape config confirmed to contain zero `kubernetes_sd_configs`
  occurrences.

### Build friction, recorded plainly
- Package layout doesn't match MIG's `scripts/` convention — this repo
  uses one top-level package per concern (`auditor/`, `scorer/`,
  `explainer/`, `remediator/`, `reporter/`, `scheduler/`, each with an
  empty `__init__.py`). Added `metrics/` following that exact pattern
  (`metrics/__init__.py` + `metrics/metrics.py`) instead of copying MIG's
  `scripts/metrics.py` layout wholesale.
- `requirements.txt` uses `>=` version ranges here, not MIG's exact `==`
  pins — matched this repo's own convention when adding
  `prometheus_client>=0.26.0`.
- `ansible_python_interpreter=/usr/bin/python3` was pinned in
  `ansible/inventory/hosts.ini` from the start this time, avoiding the
  interpreter-auto-discovery failure MIG's build hit on its first
  playbook run.
- `pytest` wasn't installed in this repo's venv either (same gap MIG had
  initially) — installed alongside `prometheus_client`.
- `cron_runner.py` has no `logging.basicConfig()` call anywhere (uses
  `print()` throughout) — `metrics/metrics.py`'s `log.info()`/`log.error()`
  calls are consequently silent by default (Python's default logging
  level is WARNING with no handler configured). Not fixed — noted so a
  future session doesn't mistake "no log line printed" for "the push
  didn't happen"; live Prometheus query is the correct way to verify it,
  and that's what was actually used above.

### Known gaps carried forward (not fixed this sub-wave, on purpose)
1. `cron_runner.py`'s crontab trigger remains commented out (above) —
   functional/scheduling gap, not observability, out of scope.
2. `reporter.py::publish_critical_alerts()` has no dead-letter fallback
   around `sns.publish()` — a real failure crashes the whole run, and
   that failure mode can't be distinguished from any other failure via
   metrics (only the overall `status="failure"` scan-run counter reflects
   it). A real resilience fix, not observability — out of scope.
3. No Alertmanager routing configured — Sub-wave 3 per CLAUDE.md.
4. Grafana is reachable via `kubectl port-forward` only, no ingress this
   sub-wave.

## Sub-wave 2: Detection & findings

### The 4th-finding-type premise, corrected before building

The original ITDR Wave scoping session's "3 finding types" framing (the
4th-type item implied a 3-item scheme in `scorer/risk_scorer.py`) was an
unverified assumption, not grounded in the actual code — confirmed via a
fresh read (`git log` showed the file unchanged since Sub-wave 1) that the
real structure is 7 rule IDs across exactly 2 `FindingType` categories
(`policy`, `credential`), not 3 of anything. No prior "3" to correct to.
Reframed as: add a new `FindingType` category (`azure_rbac`), structurally
parallel to the existing two, not literally item #4 in a 3-item scheme.

### Rule set design, grounded in real sources before proposing

Six rules proposed and approved for `FindingType: 'azure_rbac'`, each
tied to a real, current, cited source (CIS Azure Foundations Benchmark,
Microsoft Defender for Cloud's actual recommendation text, MITRE ATT&CK)
rather than invented in the abstract — full citations in the conversation
that proposed them, summarized in `scorer/risk_scorer.py`'s
`AZURE_ROLE_DEFINITION_RULES`/`AZURE_ROLE_ASSIGNMENT_RULES` comments:

- `ROLE_ASSIGNMENT_ESCALATION_PATH` (CRITICAL/100) — custom role grants
  `Microsoft.Authorization/roleAssignments/write`, the single most-cited
  Azure RBAC escalation primitive
- `CUSTOM_ROLE_WILDCARD_ACTION` (CRITICAL/100) — custom role with
  `actions: ['*']`, cloning Owner's power without Owner's safeguards
- `EXTERNAL_GUEST_PRIVILEGED_ROLE` (CRITICAL/100 — deliberately bumped
  from the WILDCARD_RESOURCE-tier HIGH default originally proposed:
  Owner grants `roleAssignments/write`, so a guest holding Owner already
  has the same escalation mechanism that earns
  `ROLE_ASSIGNMENT_ESCALATION_PATH` its CRITICAL rating, compounded with
  being an external-tenant principal — a stacking of two risk factors
  none of the other CRITICAL rules combine)
- `OVERLY_BROAD_ASSIGNMENT_SCOPE` (HIGH/75) — privileged role at
  subscription/management-group scope, not resource-group/resource scope
- `CUSTOM_ROLE_NOTACTIONS_OVERBROAD` (HIGH/75) — `actions: ['*']` plus a
  narrow `notActions` exclusion
- `STALE_ROLE_ASSIGNMENT_90_DAYS` (MEDIUM/50) — no sign-in activity in
  90+ days; the 90-day threshold isn't arbitrary symmetry with
  `CREDENTIALS_UNUSED_90_DAYS` — it's Microsoft Defender for Cloud's own
  actual current CIEM inactive-identity lookback window

Stopped at one hygiene rule rather than forcing a second to mirror
`credential`'s exact 5+2 split — a second would need Azure AD
app-registration credential data, a third non-RBAC data source, and the
brief was to ground this in RBAC patterns specifically.

### Data-source availability check — zero, and not just a build gap

Checked before writing any scoring logic, per instruction, rather than
assuming a client module already existed: no Azure SDK dependencies in
`requirements.txt`, no Azure client code anywhere in this repo, no Azure
config in `.env`/`.env.example`, `az` CLI not installed on this VM.

The reason is a real access constraint, not an unbuilt feature:
**`multicloud-identity-governance`'s `ADR-006`
(`docs/adr/ADR-006-scope-revision-aws-gcp-first.md`, 2026-07-27)**
documents a genuine 6-day blocked attempt to create a usable Azure/Entra
tenant — an undocumented Microsoft policy requiring a paid Entra ID
P1/P2 license to create an additional tenant on an existing account,
compounded by free-trial fraud-detection gates and a "consumer account
without business presence" gate blocking a direct license-purchase
workaround. There is no reachable Azure tenant anywhere in this
portfolio. Reopening that question was explicitly declined as
re-litigating a settled architectural decision, not new information —
correctly so, since nothing found during this investigation contradicts
`ADR-006`'s reasoning.

Corroborating evidence found in the same pass (not the primary finding,
but consistent with it): MIG's `requirements.txt` lists `msal==1.31.0`
(Microsoft's auth library) that's never imported anywhere in that repo's
code — leftover from the original pre-`ADR-006` tri-cloud plan. Logged in
MIG's own `ITDR_WAVE_BUILD_LOG.md` rather than duplicated here; not
removed this sub-wave (recommended as a separate small cleanup pass, not
bundled into this detection-logic work).

### Built: fixture-based simulation, same posture as MIG's `GCP_SA_KEY_SPRAWL`

`scorer/risk_scorer.py::score_azure_role_definitions()` and
`score_azure_role_assignments()` are pure functions, zero network calls —
same shape as the existing `score_policy()`/`score_credentials()` split,
one function per Azure object type (role definitions vs. role
assignments, the latter also correlating against a Graph-shaped
sign-in-activity fixture for staleness).

Three new fixtures, each shaped like a real ARM/Graph API response, not
simplified stand-ins:
- `fixtures/azure_role_definitions_fixture.json` — 5 entries: the real
  built-in Owner shape (`roleType: BuiltInRole`, `actions: ['*']`) as the
  critical known-good case proving the built-in gate works; a bare-wildcard
  custom role; a wildcard+narrow-`notActions` custom role (stacked
  findings); an escalation-action-only custom role; a narrowly-scoped
  clean custom role
- `fixtures/azure_role_assignments_fixture.json` — 5 entries: guest+Owner
  at subscription scope (stacked findings, a real compounding case, not
  two fixtures artificially combined); member+Contributor at subscription
  scope; member+Reader at resource-group scope (clean); member+Owner at
  resource-group scope with stale sign-in; the same shape with recent
  sign-in (clean — proves staleness doesn't false-positive on active
  access)
- `fixtures/azure_signin_activity_fixture.json` — Graph
  `/users?$select=id,signInActivity` shape, correlated to the two
  relevant principals above by `principalId`

**Explicitly not live-equivalent** — documented as such in
`risk_scorer.py`'s `azure_rbac` section header, cross-referencing `ADR-006`
directly rather than re-explaining the blocker.

### Tests: real output, not asserted from memory

`tests/test_azure_rbac_scorer.py` — 13 new tests, each scoring the actual
fixture files (not just inline-constructed dicts) and turning every
fixture entry's own `_comment` annotation into a real assertion:
`BuiltInRole` gate, each rule individually and stacked, sort order,
staleness with and without the `signin_activity` argument supplied, and a
sanity check that every `azure_rbac` finding's `Severity` matches
`_severity_band(RiskScore)`.

Full suite, real run:
```
$ python -m pytest tests/ -v
...
37 passed in 0.17s
```
(24 from Sub-wave 1 + 13 new.)

### FP/FN testing found two real bugs, fixed both; found one real limitation, documented it

Full detail, real test cases and real outcomes: `FPFN_TESTING.md`. Eight
proposed test cases (known-good/known-bad pairs plus adversarial probes)
were run against the actual scoring functions before any code changed;
all eight predictions matched real behavior.

Two confirmed gaps were fixed:
- `WILDCARD_RESOURCE` used exact-string list membership (`'*' in resource`),
  missing prefix-wildcarded resource identifiers like
  `arn:aws:s3:::company-data-*/*`. Fixed to check the resource identifier
  segment for a wildcard character, carefully preserving the existing
  "wildcard confined to a trailing object-key segment stays clean"
  behavior.
- An unparseable `access_key_1_last_used_date` on an active credential was
  silently skipped — no finding, no log line. Fixed to log a warning
  (deliberately not a new finding type — may just be a data-quality
  anomaly, not a security finding).

Both fixes have regression tests using the exact inputs that surfaced
them. Full suite after both fixes: 39 passed (37 + 2 new regression
tests).

One confirmed gap was **not** fixed, on purpose: `_is_broad_scope()`
checks scope-string shape only, so a `Contributor` grant scoped to a
single resource (e.g. an Azure Automation Account) that itself runs
under a high-privilege managed identity passes as "narrow" even though
the real blast radius is subscription-wide. Same class of gap as the
`RemediationEngine`-no-production-trigger and no-reachable-Azure-tenant
items above — real, worth knowing, and a graph-traversal problem (resolve
scope → resource → managed identity → that identity's own assignments),
not a quick fix. Documented in `FPFN_TESTING.md` rather than patched.

### JIT/time-bound access: `STALE_ROLE_ASSIGNMENT_90_DAYS`, converted to a simulated PIM-eligible remediation

Full design and reasoning: `JIT_REMEDIATION.md`. Summary:

Evaluated all 13 rules across `policy`/`credential`/`azure_rbac` before
picking a candidate — `STALE_ROLE_ASSIGNMENT_90_DAYS` won because Azure
PIM's eligible-vs-active model exists specifically to convert exactly
this condition (standing, rarely-used privileged access) into
activate-on-demand access, not because it was convenient. Rejected
`CREDENTIALS_UNUSED_90_DAYS` (AWS, live-testable today) specifically
because a live remediation for it would mean real, unguarded AWS write
calls — reopening the exact risk class flagged for `RemediationEngine`
in Sub-wave 1, not avoiding it.

`remediate_stale_role_assignment()` (`remediator/remediator.py`) is
deliberately **not** a binary remediated flag (the model MIG's `ledger.py`
uses) — it's a state migration. The `SimulatedApiCalls` it returns are
grounded in the real Azure Resource Manager PIM API
(`Microsoft.Authorization/roleEligibilityScheduleRequests`), not
invented, and every result is explicitly marked simulated, citing
`ADR-006` — same posture as the rest of `azure_rbac`.

Also closed, structurally, a landmine identified while scoping this:
`cron_runner.py`'s remediation dispatch previously fell through to
`remediate_policy()` (AWS-policy-document-shaped) for anything that
wasn't `'credential'` — including any future `azure_rbac` finding.
Reproduced directly, not assumed
(`test_remediate_policy_would_have_silently_mishandled_azure_rbac_shape`):
it doesn't crash, it silently returns `Changes: []`. Never fired in
practice (`azure_rbac` scoring isn't wired into the live pipeline), but
fixed now via an explicit `elif FindingType == 'azure_rbac':` branch
rather than left for whoever wires that scan step in later to
rediscover.

Full suite: 46 passed (39 + 7 new).

## Sub-wave 3: Cross-project layer

Most of this sub-wave's build lives in `multicloud-identity-governance`'s
own `ITDR_WAVE_BUILD_LOG.md` (the shared Alertmanager NetworkPolicy edit,
the iam-auditor-ai Glue table, the correlation query, the session/token panel, and
the okta-aws-siem-pipeline-stopped finding) — this entry covers what changed in this
repo specifically and the investigation findings that fed the shared work.

### Investigation contribution: no historical credential finding has ever fired

Checked exhaustively across every `logs/scan_*.json` this repo has ever
produced, then re-confirmed live via Athena against the newly-created
`iam_auditor_findings` table (`SELECT ... WHERE findingtype = 'credential'`
→ zero rows both times) — `score_credentials()` has never once flagged
anything in this portfolio's real history. Directly explains why the
cross-project correlation panel (built in MIG's Grafana) returns zero
rows: there's never been an iam-auditor-ai credential finding to correlate against in
the first place, independent of whether the identity also exists in
MIG's data. See MIG's build log for the full identity-by-identity
breakdown (why `orphan-drift-user`, `admin-user`, etc. don't produce a
match either).

### Built and verified live: Alertmanager routing

`k8s/prometheus/configmap.yaml` now points at the shared Alertmanager
(`alertmanager.keycloak.svc.cluster.local:9093`), same as MIG's identical
change. `k8s/prometheus/network-policy.yaml` got the matching egress
rule. Required the same live edit to the shared Alertmanager's own
`NetworkPolicy` in the `keycloak` namespace (documented once, in MIG's
build log, not duplicated here — same live resource, one edit covered
both namespaces' ingress entries).

Verified with real propagation: after a `kubectl rollout restart`,
`IAMAuditorScanStale` transitioned from `pending` to `firing` and was
confirmed `active` in the shared Alertmanager's own `/api/v2/alerts`,
alongside MIG's `MIGReconciliationStale` in the same check — both
namespaces' routing proven in one verification pass.

### Not touched this sub-wave

`azure_rbac`'s zero-live-data status (Sub-wave 2) and the fixture-only
scoring functions are unrelated to this sub-wave's cross-project work —
the correlation/session-signal features both build on MIG's
`mcig_governance_findings` and this repo's real `policy`/`credential`
findings, not `azure_rbac`. Nothing changed here.
