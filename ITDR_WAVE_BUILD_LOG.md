# ITDR Wave — Build Log

Dedicated wave build log per CLAUDE.md's convention (separate from MIG's
own `ITDR_WAVE_BUILD_LOG.md` — these are two separate repos with separate
histories). Covers Sub-wave 1 (Foundation) for `iam-auditor-ai` (P4),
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

### Finding: NodePort host→pod source IP re-verified, not assumed from MIG
Re-tested live for this namespace rather than reusing MIG's finding on
the assumption it'd be identical (same node, same CNI, but still tested):
`sudo tcpdump -i any -n "port 9091 or port 30092"` while curl-POSTing to
`http://DENYLIST_ENTRY_24:30092/...`. Result: `10.42.0.1.<srcport> >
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
