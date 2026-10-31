# iam-auditor-ai

## Project overview
AI-augmented AWS IAM policy auditor. Scans customer-managed IAM policies
and the account's credential report, scores findings against a fixed risk
rule set (`scorer/risk_scorer.py`), uses Amazon Bedrock to generate a
plain-English risk summary/attack scenario/remediation steps per finding
(`explainer/bedrock_explainer.py`), produces a suggested least-privilege
replacement policy document (`remediator/remediator.py` — text-generation
only, never applies anything to real AWS), and ships a report locally,
to S3, and via SNS for critical findings (`reporter/reporter.py`).

## History note
This repo's build history is not one continuous record — it spans
multiple separate chat sessions, and no single session has the complete
picture. Concretely hit this friction during the ITDR Wave Sub-wave 1
investigation: confirming why `cron_runner.py`'s crontab entry is
commented out (it was migrated to the `iam-auditor-scan.timer` systemd
user timer, which runs every 6 hours; confirmed on the VM) required
information from outside this session
(see `ITDR_WAVE_BUILD_LOG.md`'s cron history entry, which explicitly
separates confirmed facts from "not yet found — search limitation, not
confirmed absence"). Don't assume a fresh session's own investigation is
exhaustive; check `ITDR_WAVE_BUILD_LOG.md` and this repo's other docs
before concluding something never happened.

## Build & verify commands
- Real run: `source venv/bin/activate && python scheduler/cron_runner.py`
  (live AWS IAM read + live Bedrock calls + conditional S3/SNS — see
  reporter.py for what's gated behind real env var config)
- Mock run: `python scheduler/cron_runner.py --mock` (no AWS IAM
  credentials required; Bedrock/S3/SNS credentials still used)
- Tests: `source venv/bin/activate && python -m pytest tests/ -q`
- Kubernetes: `kubectl apply -f k8s/` — confirm live state with
  `kubectl get` after every apply, don't assume success from a clean exit
  code
- Ansible: `ansible-playbook -i ansible/inventory/hosts.ini ansible/playbooks/provision_iam_auditor_observability.yml -e "grafana_admin_password=..."`
  — idempotent, confirm with a second run reporting `changed=0`

## Verification standard (non-negotiable)
- Nothing is marked "done," "complete," or "verified" without live,
  reproducible command output backing the claim
- Don't summarize a result as successful based on an assumed state — show
  the actual `kubectl get`, `curl`, log line, or metric that proves it
- If a claim can't be verified live, say so explicitly rather than
  presenting it as confirmed

## Current initiative: ITDR Wave — COMPLETE
Platform-wide Observability & Response enhancement spanning this repo and
`multicloud-identity-governance` (MIG). All 5 sub-waves closed; see
`ADR-002-platform-wide-observability.md` (a pointer stub to MIG's
`ADR-010`, which carries the wave's closing narrative) and this repo's own
`ADR-001-verification-methodology.md`. Named gaps were carried forward on
purpose (not hidden) — see ADR-010's Consequences section in MIG's repo —
so "complete" means the scoped work closed, not that every adjacent gap
was fixed.

Branch: `feature/observability-hardening` (merged into `main`)

Sub-wave sequence (all closed, kept here as a historical record):
1. Foundation — Grafana/Prometheus, Ansible-as-code provisioning,
   NetworkPolicy, ServiceAccount/RBAC audit
2. Detection & findings — 4th Azure-RBAC finding type, detection-latency
   metric, tested FP/FN note, JIT/time-bound access
3. Cross-project layer — correlation dashboard, session/token risk signal,
   Alertmanager routing consistency (spans both repos)
4. NHI governance — entitlement engine extended to service
   accounts/workload identities
5. Docs/ADRs — observability ADR, Verification Methodology ADR

## Conventions (match existing portfolio pattern)
- Plain Prometheus rule files, not Operator/CRDs
- NetworkPolicy scoped to named pods only, never namespace-wide
- Postgres/other stateful services pinned by version tag, not `latest`
  or digest
- Every wave gets a `WAVE_BUILD_LOG.md` (this one: `ITDR_WAVE_BUILD_LOG.md`)
  documenting real findings, bugs, and root causes — don't smooth over
  friction in the summary

## Finding vocabulary (do not assume this mirrors MIG's)
Three `FindingType`s: `policy`, `credential` and `azure_rbac`. Rule IDs:
`WILDCARD_ACTION`, `WILDCARD_RESOURCE`, `PRIVILEGE_ESCALATION_PATH`,
`MISSING_MFA_CONDITION`, `NOT_ACTION_ALLOW` (policy-side);
`CREDENTIALS_NEVER_USED`, `CREDENTIALS_UNUSED_90_DAYS` (credential-side);
`ROLE_ASSIGNMENT_ESCALATION_PATH`, `CUSTOM_ROLE_WILDCARD_ACTION`,
`CUSTOM_ROLE_NOTACTIONS_OVERBROAD`, `EXTERNAL_GUEST_PRIVILEGED_ROLE`,
`OVERLY_BROAD_ASSIGNMENT_SCOPE`, `STALE_ROLE_ASSIGNMENT_90_DAYS`
(`azure_rbac`, fixture-only).
Each carries a `severity` (CRITICAL/HIGH/MEDIUM) and numeric `score`,
summed per scanned item into `RiskScore` + a banded `Severity`
(LOW/MEDIUM/HIGH/CRITICAL, `scorer/risk_scorer.py::_severity_band`).

## Related repos
- `multicloud-identity-governance` (MIG) — paired repo for ITDR Wave
  cross-project work
