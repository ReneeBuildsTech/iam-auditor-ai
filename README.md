# IAM Auditor AI (iam-auditor-ai): Policy Risk Scoring & Least-Privilege Remediation

> **Portfolio context:** This project is part of the [ReneeBuilds Identity & Compliance Platform](https://reneebuilds.com).
> Previous: [okta-aws-siem-stage2 — Okta AWS SIEM](https://github.com/ReneeBuildsTech/okta-aws-siem-stage2) · Next: [grc-access-ai — Access Certification Platform](https://github.com/ReneeBuildsTech/grc-access-ai)
> iam-auditor-ai extends the okta-aws-siem-stage2 shared data lake with IAM policy auditing, risk scoring, and least-privilege remediation drafts. Its findings land in the same Athena catalog as okta-aws-siem-stage2's.

---

## Portfolio Summary

Overpermissive IAM policies are a common path to privilege escalation in cloud environments, and they're hard to review by hand at scale. iam-auditor-ai automates that review: a paginated scanner reads the customer-managed IAM policies in my lab AWS account, a weighted rule engine scores each one CRITICAL, HIGH, or MEDIUM, and Amazon Bedrock explains the risk and suggests a fix. CRITICAL findings trigger an SNS alert.

Findings ship to the shared okta-aws-siem-stage2 data lake, where Athena can correlate them across projects, including a join against MIG (Multicloud Identity Governance), a peer project in the same ITDR Wave. The join with MIG has fired no row yet (see Known Limitations). The pipeline is instrumented with Prometheus and Grafana, routes alerts to an Alertmanager shared with MIG, and runs unattended every six hours from a systemd timer.

**Key capabilities:**
- **AI-enriched risk analysis** — Bedrock (Claude Sonnet 4.6) returns structured JSON (`ai_summary`, `ai_attack`, `ai_remediation`, `ai_compliance` internally; exposed as `AI_Summary`/`AI_Attack`/`AI_Remediation`/`AI_Compliance` via the dashboard API) per finding
- **Weighted rule engine** — 13 detection rules across three categories (five policy-level, two credential-level, six Azure RBAC, which are fixture-based; see Known Limitations) with severity bands: CRITICAL (≥100), HIGH (≥75), MEDIUM (≥50), LOW (below 50)
- **Least-privilege remediation drafts** — `remediator.py` generates replacement policy documents, replacing `Action: *` and `Resource: *` with scoped equivalents. Nothing is applied automatically (see Known Limitations)
- **Prompt injection protection** — `_sanitize_input()` guards Bedrock invocation; Bedrock Guardrail blocks PII at inference layer
- **S3 data lake integration** — findings ship to shared okta-aws-siem-stage2 bucket under `source=iam-auditor/` prefix; queryable via Athena
- **Async Flask dashboard** — live progress polling, findings cards, scan history; background thread runs full pipeline
- **Headless scheduled runner** — `cron_runner.py` runs every 6 hours from a systemd user timer; no Flask dependency; safe for unattended execution

---

## Threat Model

**Adversary:** A compromised service account or malicious insider exploiting overpermissive IAM policies, specifically wildcard actions, wildcard resources, or privilege escalation paths, with the goal of moving laterally or escalating to administrative access within the AWS environment.

**Attack vectors addressed:**
- `Action: *` policies enabling lateral movement from any compromised identity
- `Resource: *` scoping enabling access beyond intended boundaries
- `iam:CreatePolicyVersion` / `iam:AttachRolePolicy` chains enabling privilege escalation without root access
- Stale credentials (`CREDENTIALS_UNUSED_90_DAYS`, `CREDENTIALS_NEVER_USED`) as persistent attack surface
- Missing MFA conditions on sensitive IAM statements enabling unauthenticated privilege use

**Detection boundary:** iam-auditor-ai detects policy-level risk in customer-managed IAM policies at scan time (every 6 hours). It generates remediation documents but does not apply them; applying one is a manual step. Real-time detection of IAM API calls isn't part of this repo. okta-aws-siem-stage2 records API-rate anomalies with CloudTrail Insights; its README says what that does and doesn't cover.

**Out of scope:** AWS managed policy auditing, SCPs, resource-based policies, and real-time IAM API monitoring (not built here; see okta-aws-siem-stage2 for CloudTrail Insights). Cross-account IAM posture is a production delta item.

---

## Simulated Environment Scope

> **CDE Boundary Definition** *(PCI DSS Req 12.5.2)*

| Scope Element | Simulated Value | Production Equivalent |
|---|---|---|
| Policy scope | All customer-managed IAM policies in lab account | Policies tagged `Environment=CDE` or attached to CDE-scoped roles |
| Identity scope | Credential report — all IAM users in lab account | CDE-scoped IAM users and service accounts only |
| Scan cadence | Every 6 hours via systemd user timer | Continuous via AWS Config rule + EventBridge trigger |
| Network boundary | RHEL 10 VM — local scanner calling AWS APIs | Lambda in CDE-adjacent VPC with IAM Roles Anywhere |
| IAM boundary | `GRCPlatformPolicy` extended with IAM read + Bedrock + S3 + SNS | Production least-privilege role with permission boundary and SCP guardrail |
| Data lake | Shared `org-siem-logs` S3 bucket — `source=iam-auditor/` prefix | Dedicated audit bucket with S3 Object Lock |

**Scanning:** The scanner runs against the customer-managed IAM policies in my lab AWS account every six hours.

**Mock data:** To exercise the full pipeline without live IAM policies, use the fixture generator:

```bash
# Generate mock IAM policy findings for local pipeline testing
python3 fixtures/generate_mock_policies.py

# Run pipeline against mock fixtures
python3 scheduler/cron_runner.py --mock
```

---

## Operational Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Local Audit Engine                              │
│                  RHEL 10 VM · Python 3.12                           │
│                                                                     │
│  scanner.py ──► risk_scorer.py ──► bedrock_explainer.py             │
│                                           │                         │
│                              remediator.py ──► reporter.py          │
│                                                      │              │
│  cron_runner.py (every 6h) ─────────────────────────┘               │
└─────────────────────────────────┬───────────────────────────────────┘
                                  │
              ┌───────────────────┼───────────────────────┐
              ▼                   ▼                       ▼
      Amazon Bedrock         Amazon S3              Amazon SNS
   claude-sonnet-4-6    org-siem-logs          CRITICAL alerts
   IAMAuditorGuardrail  source=iam-auditor/    shared topic
                              │
              ┌───────────────┘
              ▼
   AWS Glue (iam_audit_logs) ──► Amazon Athena
              okta_siem_db

┌─────────────────────────────────────────────────────────────────────┐
│                  Flask Control Plane                                │
│         http://<your-host-ip>:5000                                  │
│  app.py (async REST API) ──► jobs.db (SQLite job state)             │
│  Browser dashboard — progress bar · findings cards · scan history   │
└─────────────────────────────────────────────────────────────────────┘

Cross-project: iam_audit_logs ◄──── shared okta-aws-siem-stage2 data lake ────► okta_siem_logs
```

```
┌─────────────────────────────────────────────────────────────────────┐
│           ITDR Wave: Observability & Cross-Project Layer            │
│                                                                     │
│  iam-auditor namespace (k3s, rhel10-iam.local)                      │
│  Pushgateway ◄── metrics/metrics.py (best-effort, non-blocking)     │
│       │                                                             │
│       ▼                                                             │
│  Prometheus ──► Grafana (own dashboard)                             │
│       │                                                             │
│       ▼                                                             │
│  shared Alertmanager (keycloak namespace, same cluster)             │
│       ▲                                                             │
│       │  same routing pattern, same cluster                         │
│  Prometheus ◄── MIG's `mig` namespace (peer project)                │
│                                                                     │
│  Cross-project correlation (hosted in MIG's Grafana):               │
│  iam_auditor_findings (this repo, Glue) ⋈ mcig_governance_findings  │
│  (MIG, Glue) — same okta_siem_db catalog, joined via Athena.        │
│  Zero live-fired rows to date — this lab's flagged identities       │
│  don't currently overlap with real IAM users in the shared account, │
│  a documented data-overlap gap, not a defect in either export.      │
└─────────────────────────────────────────────────────────────────────┘
```

> grc-compliance-monitor is on the same shared AWS account but has no verified Athena join against `iam_audit_logs` today. Its own compliance data lives in a local SQLite table (`compliance_findings`), not a Glue table.

Compliance controls: PCI DSS v4.0 Req 7.1 · Req 7.2 · Req 8.4 · Req 10.5 · Req 10.8 · NIST AC-6 · IA-5 · SI-10

---

## Component Breakdown

- **IAM Scanner** (`auditor/scanner.py`) — paginated `ListPolicies` across all customer-managed policies; `GenerateCredentialReport` for user credential hygiene; boto3 with automatic retry on throttle.
- **Risk Scorer** (`scorer/risk_scorer.py`) — weighted rule engine; 13 detection rules across three `FindingType` categories with additive scoring; severity bands CRITICAL (≥100) / HIGH (≥75) / MEDIUM (≥50):
  - Policy rules (`score_policy`/`score_all`): `WILDCARD_ACTION`, `WILDCARD_RESOURCE`, `PRIVILEGE_ESCALATION_PATH`, `MISSING_MFA_CONDITION`, `NOT_ACTION_ALLOW`
  - Credential rules (`score_credentials`, scored separately per IAM user): `CREDENTIALS_NEVER_USED`, `CREDENTIALS_UNUSED_90_DAYS`
  - Azure RBAC rules (`score_azure_role_definitions`/`score_azure_role_assignments`; fixture-based, see Known Limitations): `ROLE_ASSIGNMENT_ESCALATION_PATH`, `CUSTOM_ROLE_WILDCARD_ACTION`, `EXTERNAL_GUEST_PRIVILEGED_ROLE` (all CRITICAL/100), `OVERLY_BROAD_ASSIGNMENT_SCOPE`, `CUSTOM_ROLE_NOTACTIONS_OVERBROAD` (both HIGH/75), `STALE_ROLE_ASSIGNMENT_90_DAYS` (MEDIUM/50)
- **AI Explainer** (`explainer/bedrock_explainer.py`) — invokes `us.anthropic.claude-sonnet-4-6` via cross-region inference profile; `_sanitize_input()` strips injection patterns pre-invocation; `IAMAuditorGuardrail` blocks PII at inference layer; returns structured JSON with `ai_summary`, `ai_attack`, `ai_remediation`, `ai_compliance` (dashboard API exposes these as `AI_Summary`/`AI_Attack`/`AI_Remediation`/`AI_Compliance`).
- **Remediator** (`remediator/remediator.py`) — rule-based (no Bedrock calls); generates least-privilege replacement policy documents:
  - Replaces `Action: *` with scoped read-only equivalents
  - Replaces `Resource: *` with ARN placeholders
  - Flags `NotAction/Allow` statements for mandatory manual review
  - `remediate_stale_role_assignment()` handles `STALE_ROLE_ASSIGNMENT_90_DAYS` differently: it models a state migration (not-eligible to PIM-eligible) using the Azure Resource Manager PIM API shape (`roleEligibilityScheduleRequests`), and every result is marked simulated
  - Live AWS remediation for `CREDENTIALS_UNUSED_90_DAYS` was not built, because it would mean unguarded destructive AWS calls
- **Reporter** (`reporter/reporter.py`) — writes timestamped JSON to `logs/`; ships to S3 under `source=iam-auditor/year=YYYY/month=MM/day=DD/`; publishes SNS alerts for all CRITICAL findings.
- **Flask Dashboard** (`dashboard/app.py`) — async REST API; `/api/scan` (POST) launches background thread; `/api/scan/status/<job_id>` (GET) polls progress; `/api/history` (GET) returns scan history. Browser UI polls every 3 seconds.
- **Scheduled Runner** (`scheduler/cron_runner.py`) — headless pipeline entry point; no Flask dependency; runs every 6 hours from a systemd user timer; safe for concurrent execution via SQLite job locking.
- **Bedrock Guardrail** — `IAMAuditorGuardrail` (PII blocking); applied via `bedrock:GuardrailIdentifier` IAM condition key, and `bedrock_explainer.py` also passes it on the `invoke_model` call when `GUARDRAIL_ID` is set; shared with grc-compliance-monitor.
- **Metrics** (`metrics/metrics.py`) — Prometheus counters/gauges/histograms wrapping `cron_runner.py`'s outcomes, pushed best-effort to a Pushgateway; a metrics-layer outage can never fail the scan pipeline it's describing.

---

## Technology Stack

| Layer | Technology | Justification |
|---|---|---|
| Language | Python 3.12 | Type hint support; boto3 ecosystem; `threading` for the async Flask background thread |
| Web framework | Flask 3.x | Async background thread pattern for long-running scan jobs; polling API avoids request timeout |
| AI / ML | Amazon Bedrock — Claude Sonnet 4.6 | Structured JSON output for `AI_Attack` and `AI_Remediation` fields; consistent format across all platform projects |
| Guardrail | Amazon Bedrock Guardrails (`IAMAuditorGuardrail`) | PII blocking at inference layer; shared with grc-compliance-monitor to avoid duplicate infrastructure |
| Job persistence | SQLite (`db/jobs.db`) | Lightweight job state tracking; scan history without RDS dependency |
| IaC (analytics) | Terraform >= 1.7.0 | Glue table appended to okta-aws-siem-stage2 catalog; keeps analytics layer declarative and drift-detected |
| Analytics | AWS Glue + Athena | Shared catalog from okta-aws-siem-stage2; `iam_audit_logs` table enables cross-project SQL joins |
| Alerting | Amazon SNS (shared `okta-siem-alerts`) | Single operator subscription covers CRITICAL findings across all platform projects |
| Storage | Amazon S3 (shared okta-aws-siem-stage2 data lake) | Hive-partitioned under `source=iam-auditor/`; immediately queryable via existing Athena workgroup |
| Scheduler | systemd user timer (every 6 hours) | Simple, auditable cadence; each run writes a timestamped scan log to `logs/` |
| Observability | Prometheus + Grafana + Pushgateway (k3s) | Metrics pushed from the host-side scheduled pipeline via Pushgateway (no in-cluster workload to scrape directly); Grafana dashboard renders through its own datasource proxy |
| Alerting routing | Shared Alertmanager (`keycloak` namespace, same cluster) | Same routing pattern as MIG's peer project — both repos' Prometheus instances route to one shared Alertmanager instance |
| IaC (observability) | Ansible (`kubernetes.core.k8s`) | Dashboards + alerting rules provisioned as code, not `kubectl apply` / manual ConfigMap edits — see `k8s/README.md` |
| Runtime | RHEL 10 VM (Hyper-V) | Consistent platform across all portfolio projects |

> **Enterprise equivalent:** Commercial CSPM tools such as Prisma Cloud's IAM Security module and CrowdStrike Falcon CSPM cover this ground at much larger scale. iam-auditor-ai implements a small slice of it (policy risk scoring, privilege escalation path detection, and remediation drafts) with open-source tooling and AI-generated attack narratives.

---

## Compliance & Security Controls

| Control | Implementation | File | Framework |
|---|---|---|---|
| IAM policy inventory | Paginated `ListPolicies` — all customer-managed policies | `auditor/scanner.py` | PCI DSS Req 8.2 |
| Wildcard action detection | `WILDCARD_ACTION` rule — score +60 | `scorer/risk_scorer.py` | NIST AC-6 / PCI DSS Req 7.1 |
| Privilege escalation detection | `PRIVILEGE_ESCALATION_PATH` rule — score +80 | `scorer/risk_scorer.py` | NIST AC-6(1) / PCI DSS Req 7.2 |
| MFA condition enforcement | `MISSING_MFA_CONDITION` rule — flags sensitive statements | `scorer/risk_scorer.py` | PCI DSS Req 8.4 / NIST IA-5 |
| Stale credential detection | `CREDENTIALS_UNUSED_90_DAYS` + `CREDENTIALS_NEVER_USED` rules | `scorer/risk_scorer.py` | PCI DSS Req 8.2.6 |
| Custom role escalation-path detection | `ROLE_ASSIGNMENT_ESCALATION_PATH` rule — score +100 (CRITICAL) | `scorer/risk_scorer.py` | NIST AC-6(1) / PCI DSS Req 7.2 |
| Custom role wildcard-action detection | `CUSTOM_ROLE_WILDCARD_ACTION` rule — score +100 (CRITICAL) | `scorer/risk_scorer.py` | NIST AC-6 / PCI DSS Req 7.1 |
| External guest privileged-role detection | `EXTERNAL_GUEST_PRIVILEGED_ROLE` rule — score +100 (CRITICAL) | `scorer/risk_scorer.py` | NIST AC-6 / PCI DSS Req 7.1 |
| Overly broad role-assignment scope detection | `OVERLY_BROAD_ASSIGNMENT_SCOPE` rule — score +75 (HIGH) | `scorer/risk_scorer.py` | NIST AC-6 / PCI DSS Req 7.2 |
| Custom role NotActions overbreadth detection | `CUSTOM_ROLE_NOTACTIONS_OVERBROAD` rule — score +75 (HIGH) | `scorer/risk_scorer.py` | NIST AC-6 / PCI DSS Req 7.1 |
| Stale Azure role assignment detection | `STALE_ROLE_ASSIGNMENT_90_DAYS` rule — score +50 (MEDIUM) | `scorer/risk_scorer.py` | PCI DSS Req 8.2.6 |
| AI-generated remediation | Bedrock structured `AI_Remediation` field per finding | `explainer/bedrock_explainer.py` | NIST CSF RS.RP-1 |
| Prompt injection protection | `_sanitize_input()` strips injection patterns pre-invocation | `explainer/bedrock_explainer.py` | NIST SI-10 |
| PII blocking at inference | `IAMAuditorGuardrail` via `bedrock:GuardrailIdentifier` | `explainer/bedrock_explainer.py` | NIST SI-12 |
| Least-privilege remediation | `remediator.py` generates scoped replacement policy documents | `remediator/remediator.py` | NIST AC-6 |
| Audit log — local | `reporter.py` `save_local()` — timestamped JSON | `reporter/reporter.py` | PCI DSS Req 10.5 |
| Audit log — S3 data lake | `reporter.py` `ship_to_s3()` — Hive-partitioned | `reporter/reporter.py` | PCI DSS Req 10.5 / SOX ITGC |
| CRITICAL alerting | `reporter.py` `publish_critical_alerts()` — SNS per finding | `reporter/reporter.py` | PCI DSS Req 10.8 |
| Scheduled audit | `cron_runner.py` on a systemd user timer, every 6 hours | `scheduler/cron_runner.py` | SOX ITGC / NIST ID.AM-3 |
| Cross-project correlation | Athena `iam_audit_logs` joined against `okta_siem_logs` | Glue catalog / `main.tf` (okta-aws-siem-stage2) | NIST DE.AE-3 |

> The six Azure RBAC rules run against fixtures only (see Known Limitations). They're listed here for completeness, not as live-fired Azure audit coverage.

---

## Regulatory Framework Alignment

| Framework | Control ID | Control Name | Implementation |
|---|---|---|---|
| **PCI DSS v4.0** | Req 7.1–7.2 | Access control / authorization | `WILDCARD_ACTION` and `PRIVILEGE_ESCALATION_PATH` rules detect over-permission on all customer-managed policies |
| | Req 8.2.6 | Inactive account management | `CREDENTIALS_UNUSED_90_DAYS` and `CREDENTIALS_NEVER_USED` rules flag stale credentials for removal |
| | Req 8.4 | MFA enforcement | `MISSING_MFA_CONDITION` rule flags sensitive IAM statements lacking MFA enforcement |
| | Req 10.5 | Audit log protection | Local JSON + S3 Hive-partitioned findings; S3 versioning prevents overwrite |
| | Req 10.8 | Control failure alerts | SNS CRITICAL alert fires within one scan cycle of detection |
| **NIST SP 800-53 r5** | AC-6 | Least Privilege | Rule engine detects wildcard actions and escalation paths; remediator generates scoped replacements |
| | AC-6(1) | Authorize Access to Security Functions | `PRIVILEGE_ESCALATION_PATH` flags `iam:CreatePolicyVersion` and related escalation primitives |
| | IA-5 | Authenticator Management | `MISSING_MFA_CONDITION` enforces MFA on sensitive IAM statements |
| | SI-10 | Information Input Validation | `_sanitize_input()` blocks prompt injection from raw IAM policy content |
| | SI-12 | Information Management | Bedrock Guardrail prevents PII from appearing in AI-generated findings |
| | AU-11 | Audit Record Retention | S3 lifecycle inherited from okta-aws-siem-stage2 — 7-year retention |
| **SOC 2 (TSC)** | CC6.1 | Logical Access | Per-policy risk scores are written to the `iam_audit_logs` Glue table and queryable in Athena; the Flask dashboard shows scan results. The QuickSight dashboard was decommissioned (see Known Limitations) |
| | CC7.2 | Anomaly Detection | AI-enriched findings include Bedrock-generated attack scenario per policy |

> **QSA Evidence Pointer:** Primary audit artifacts for this project:
> - `db/jobs.db` → `scan_findings` table — risk score, severity band, and AI fields per policy
> - `logs/scan_YYYYMMDD_HHMMSS.json` — full timestamped scan output including remediation documents
> - S3 `source=iam-auditor/` prefix — Hive-partitioned findings queryable via Athena
> - SNS delivery log — CRITICAL alert delivery confirmation per finding
> - `remediator/` output — least-privilege replacement policy JSON per CRITICAL finding

---

## Known Limitations & Production Delta

I'd rather list what isn't proven than let a green test count imply it is. The table covers what the scanner doesn't do, what is fixture-only, and what I'd change for production.

| Limitation | Current State | Production Remediation |
|---|---|---|
| Policy application | Remediation documents are advisory; no automated policy replacement | Integrate AWS IAM `CreatePolicyVersion` with human approval gate via Step Functions |
| Policy scope | Customer-managed policies only | Extend to AWS managed policies, inline policies, resource-based policies, and SCPs |
| Scan trigger | Six-hour timer: a policy change can go undetected for up to six hours | Replace the timer with an AWS Config rule triggering on `IAMPolicyChange` events via EventBridge |
| Cross-account | Single lab account | AWS Organizations delegated admin pattern with cross-account IAM role assumption |
| Flask dashboard auth | Unauthenticated on localhost | OIDC-protected dashboard behind Entra ID or Cognito Conditional Access |
| Escalation path detection | Static rule set; known escalation primitives only | Graph-based policy analysis (e.g., Cloudsplaining or IAMLIVE) for dynamic path discovery |
| Rule coverage in live scans | Across 89 live scans, only `WILDCARD_RESOURCE`, `PRIVILEGE_ESCALATION_PATH`, and `MISSING_MFA_CONDITION` have fired. `WILDCARD_ACTION`, `NOT_ACTION_ALLOW`, `CREDENTIALS_NEVER_USED`, and `CREDENTIALS_UNUSED_90_DAYS` are tested with fixtures only. That reflects the 10 policies in my lab account, not a known defect | Run the scanner against an account with a wider range of policies |
| Azure RBAC rules | Fixture-only. No live Azure tenant exists in my portfolio (see MIG's `docs/adr/ADR-006-scope-revision-aws-gcp-first.md`) | Read live role definitions and assignments through the Azure Resource Manager API |
| Cross-project correlation | The join with MIG's findings works, but no row has fired yet because this lab's flagged identities don't overlap with real IAM users in the shared AWS account | Needs overlapping identities in both data sets |
| Guardrail interventions | Any Bedrock Guardrail intervention suppresses the whole AI explanation for that finding, even when the guardrail only masks text (a TODO in `explainer/bedrock_explainer.py`) | Distinguish masking from blocking and keep the explanation when only text was masked |
| Dependencies and CI | `requirements.txt` uses minimum-version pins (`>=`) and there is no CI workflow; the 46 tests run locally | Pin exact versions, audit dependencies, and run the suite on every push |
| QuickSight dashboard | Decommissioned: the account's QuickSight subscription is cancelled (`describe-account-subscription` returned `UNSUBSCRIBED` on 2026-10-31), so the IAM Security Posture dashboard no longer exists. Findings remain queryable in Athena through `iam_audit_logs` | Query `iam_audit_logs` in Athena directly, or use another BI front end |

---

## Ideas I Haven't Built

iam-auditor-ai produces per-policy risk scores, AI-generated attack narratives, and remediation drafts. Three directions this data could go. None of them exists yet:
- A **policy risk classifier** trained on historical scan findings, to predict severity for a new policy before it is attached
- **Cross-domain attack path modeling** through Athena joins: IAM escalation paths (iam-auditor-ai) correlated with Okta auth failures (okta-aws-siem-stage2) on the same identity
- **Labeled training data** for a domain-adapted IAM model: `(policy_document, risk_level, attack_scenario)` triplets from past scans

---

## Prerequisites

- AWS account with IAM, Bedrock, S3, SNS, Glue, Athena access
- Amazon Bedrock model access enabled for `us.anthropic.claude-sonnet-4-6`
- Python 3.12 with pip
- AWS CLI configured (`aws configure`)
- okta-aws-siem-stage2 data lake deployed — shared S3 bucket + Glue catalog required — [ReneeBuildsTech/okta-aws-siem-stage2](https://github.com/ReneeBuildsTech/okta-aws-siem-stage2)
- k3s cluster access — optional, only required for the observability stack (Prometheus/Grafana/Alertmanager), not the core scan pipeline — see `k8s/README.md`
- Ansible with the `kubernetes.core.k8s` collection — provisions the observability stack as code

---

## Deployment

```bash
# 1. Clone
git clone https://github.com/ReneeBuildsTech/iam-auditor-ai.git
cd iam-auditor-ai

# 2. Virtual environment
python3 -m venv venv && source venv/bin/activate

# 3. Dependencies
pip install -r requirements.txt -r requirements-dev.txt   # dev file: pytest, needed for the test suite

# 4. Configure
cp .env.example .env
# Required vars: AWS_REGION, BEDROCK_MODEL_ID, GUARDRAIL_ID, GUARDRAIL_VERSION,
#                S3_DATA_LAKE_BUCKET, SNS_TOPIC_ARN
# AWS credentials are read from the default boto3 credential chain
# (~/.aws/credentials, IAM role, etc.) — not from .env

# 5. Initialize SQLite schema
python3 db/init_db.py

# 6. Start Flask dashboard
python3 dashboard/app.py
# Visit http://localhost:5000

# 7. Or run headless pipeline directly
python3 scheduler/cron_runner.py
```

**Optional — observability stack** (Prometheus/Grafana/Alertmanager; not required for the core pipeline above; full detail in `k8s/README.md`):
```bash
GRAFANA_PW=$(openssl rand -base64 18 | tr -d '/+=')
ansible-playbook -i ansible/inventory/hosts.ini \
  ansible/playbooks/provision_iam_auditor_observability.yml \
  -e "grafana_admin_password=${GRAFANA_PW}"
```

---

## Verification

```bash
# Run the test suite (46 tests)
python -m pytest tests/ -q

# Verify AWS auth and IAM access
aws sts get-caller-identity
aws iam list-policies --scope Local --query "Policies[*].PolicyName" --output table

# Run headless pipeline
python3 scheduler/cron_runner.py

# Verify findings written to SQLite
sqlite3 db/jobs.db \
  "SELECT policy_name, severity, ai_summary FROM scan_findings ORDER BY created_at DESC LIMIT 5;"

# Verify findings shipped to S3
aws s3 ls "s3://${S3_DATA_LAKE_BUCKET}/source=iam-auditor/" --recursive | tail -5   # load .env first: set -a; source .env; set +a

# Verify SNS CRITICAL alert fired — check operator email
# Verify Flask dashboard
curl http://localhost:5000/api/history | python3 -m json.tool
```

---

## Repository Structure

```
iam-auditor-ai/
├── auditor/
│   └── scanner.py                  # IAM policy scanner — ListPolicies + credential report
├── scorer/
│   └── risk_scorer.py              # Weighted rule engine — 13 rules across policy/credential/azure_rbac, 4 severity bands
├── explainer/
│   └── bedrock_explainer.py        # Bedrock AI triage — structured JSON output
├── remediator/
│   └── remediator.py               # Least-privilege policy document generator
├── reporter/
│   └── reporter.py                 # Local JSON + S3 ship + SNS CRITICAL alerts
├── dashboard/
│   ├── app.py                      # Async Flask API + browser UI
│   └── templates/
│       └── index.html              # Dashboard frontend — progress bar + findings cards
├── scheduler/
│   └── cron_runner.py              # Headless 6-hour pipeline runner
├── fixtures/
│   ├── generate_mock_policies.py   # Mock IAM policy findings for local testing
│   ├── mock_scan_result.json       # Mock scan output used by --mock
│   └── azure_*_fixture.json        # Synthetic Azure RBAC fixtures (role assignments, definitions, sign-in activity)
├── tests/
│   ├── test_risk_scorer.py         # Policy and credential scoring (18 tests)
│   ├── test_azure_rbac_scorer.py   # Azure RBAC scoring, fixture-based (13 tests)
│   ├── test_azure_rbac_remediation.py  # Simulated PIM remediation (7 tests)
│   └── test_metrics.py             # Prometheus instrumentation (8 tests)
├── db/
│   ├── init_db.py                  # SQLite schema initializer — idempotent
│   └── jobs.db                     # Job + findings state (gitignored)
├── logs/                           # Local scan JSON output (gitignored)
├── metrics/
│   └── metrics.py                  # Prometheus instrumentation — best-effort, non-blocking
├── k8s/                             # Prometheus/Pushgateway/Grafana manifests + RBAC audit — see k8s/README.md
├── ansible/                         # Provisions k8s/ as code (kubernetes.core.k8s)
├── docs/
│   └── adr/                         # Architecture Decision Records — verification methodology (ADR-001), platform-wide observability (ADR-002, pointer to MIG's ADR-010)
├── .env.example                    # Safe config template — no secrets
├── requirements.txt
├── COMPLIANCE.md                   # Full control-by-control mapping with evidence pointers
├── THREAT_MODEL.md                 # Expanded threat model — maps to PCI DSS Req 12.2
├── CLAUDE.md                       # Project instructions/conventions
├── FPFN_TESTING.md                 # False-positive/false-negative testing notes
├── JIT_REMEDIATION.md              # Notes on the time-bound access remediation model
├── ITDR_WAVE_BUILD_LOG.md          # ITDR Wave build log
├── main.tf / backend.tf            # Glue table for iam_audit_logs (appended to okta-aws-siem-stage2's catalog)
├── iam-auditor-policy.json         # IAM policy template (placeholders only)
├── iam_auditor_ai_architecture.png # Architecture diagram
├── iam_auditor_ai_architecture.svg # SVG source of the architecture diagram
├── requirements-dev.txt            # Dev dependencies (pytest)
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE.md
└── SECURITY.md
```

---

## Related Projects

| Project | Repo | Relationship |
|---|---|---|
| Multicloud Identity Governance (MIG) | [ReneeBuildsTech/multicloud-identity-governance](https://github.com/ReneeBuildsTech/multicloud-identity-governance) | ITDR Wave peer — shared Alertmanager routing (`keycloak` namespace) and a cross-project Athena correlation dashboard (`iam_auditor_findings` ⋈ `mcig_governance_findings`, hosted in MIG's Grafana). No live correlation rows yet; see Known Limitations. |
| okta-aws-siem-stage2 | [ReneeBuildsTech/okta-aws-siem-stage2](https://github.com/ReneeBuildsTech/okta-aws-siem-stage2) | Upstream — provides shared S3 data lake and Glue catalog; iam-auditor-ai appends `iam_audit_logs` Glue table |
| grc-compliance-monitor | [ReneeBuildsTech/grc-compliance-monitor](https://github.com/ReneeBuildsTech/grc-compliance-monitor) | Shares the Bedrock Guardrail (`IAMAuditorGuardrail`) and the same AWS account. No verified Athena join against `iam_audit_logs` exists today |
| grc-access-ai | [ReneeBuildsTech/grc-access-ai](https://github.com/ReneeBuildsTech/grc-access-ai) | Shared SNS topic |

- **Author:** [ReneeBuilds.com](https://reneebuilds.com)
- **License:** [MIT](LICENSE.md)
