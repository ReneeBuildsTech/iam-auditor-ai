# P4 — IAM Auditor AI: Policy Risk Scoring & Least-Privilege Remediation

> **Portfolio context:** This project is part of the [ReneeBuilds Identity & Compliance Platform](https://reneebuilds.com).
> Previous: [P3 — Okta AWS SIEM Stage 2](https://github.com/ReneeBuildsTech/okta-aws-siem-stage2) · Next: [GRC P1 — Access Certification Platform](https://github.com/ReneeBuildsTech/grc-access-ai)
> P4 extends the P3 shared data lake with AI-powered IAM policy auditing, risk scoring, and least-privilege remediation — and feeds findings into the same Athena layer consumed by GRC P2.

---

## Portfolio Summary

Overpermissive IAM policies are the most common path to privilege escalation in cloud environments — and the hardest to detect manually at scale. P4 automates the full detection-to-remediation cycle: a paginated IAM scanner ingests all customer-managed policies, a weighted rule engine scores each for CRITICAL / HIGH / MEDIUM risk, Amazon Bedrock generates structured threat explanations and least-privilege replacement policy documents, and findings ship to the shared P3 S3 data lake for Athena cross-project correlation — including a dedicated join against MIG (Multicloud Identity Governance), a peer project on the same ITDR Wave. CRITICAL findings trigger SNS alerts without human polling. The pipeline itself is instrumented with Prometheus/Grafana metrics, routed to a shared Alertmanager alongside MIG's. A headless cron runner executes the full pipeline every 6 hours unattended.

**Key capabilities:**
- **AI-enriched risk analysis** — Bedrock (Claude Sonnet 4.6) returns structured JSON (`ai_summary`, `ai_attack`, `ai_remediation`, `ai_compliance` internally; exposed as `AI_Summary`/`AI_Attack`/`AI_Remediation`/`AI_Compliance` via the dashboard API) per finding
- **Weighted rule engine** — 13 detection rules across three categories (five policy-level, two credential-level, six Azure RBAC — fixture-based, see below) with severity bands: CRITICAL (≥100), HIGH (≥75), MEDIUM (≥50)
- **Automated least-privilege remediation** — `remediator.py` generates replacement policy documents; replaces `Action: *` and `Resource: *` with scoped equivalents
- **Prompt injection protection** — `_sanitize_input()` guards Bedrock invocation; Bedrock Guardrail blocks PII at inference layer
- **S3 data lake integration** — findings ship to shared P3 bucket under `source=iam-auditor/` prefix; queryable via Athena
- **Async Flask dashboard** — live progress polling, findings cards, scan history; background thread runs full pipeline
- **Headless cron scheduler** — `cron_runner.py` runs every 6 hours; no Flask dependency; safe for unattended execution

---

## Threat Model

**Adversary:** A compromised service account or malicious insider exploiting overpermissive IAM policies — specifically wildcard actions, wildcard resources, or privilege escalation paths — to move laterally or escalate to administrative access within the AWS environment.

**Attack vectors addressed:**
- `Action: *` policies enabling lateral movement from any compromised identity
- `Resource: *` scoping enabling access beyond intended boundaries
- `iam:CreatePolicyVersion` / `iam:AttachRolePolicy` chains enabling privilege escalation without root access
- Stale credentials (`CREDENTIALS_UNUSED_90_DAYS`, `CREDENTIALS_NEVER_USED`) as persistent attack surface
- Missing MFA conditions on sensitive IAM statements enabling unauthenticated privilege use

**Detection boundary:** P4 detects policy-level risk in customer-managed IAM policies at scan time (every 6 hours). It generates remediation documents but does not apply them — policy replacement requires human approval via the Flask dashboard. Real-time detection of IAM API calls is handled by P3 CloudTrail Insights.

**Out of scope:** AWS managed policy auditing, SCPs, resource-based policies, and real-time IAM API monitoring (P3). Cross-account IAM posture is a production delta item.

---

## Simulated Environment Scope

> **CDE Boundary Definition** *(PCI DSS Req 12.5.2)*

| Scope Element | Simulated Value | Production Equivalent |
|---|---|---|
| Policy scope | All customer-managed IAM policies in lab account | Policies tagged `Environment=CDE` or attached to CDE-scoped roles |
| Identity scope | Credential report — all IAM users in lab account | CDE-scoped IAM users and service accounts only |
| Scan cadence | Every 6 hours via crontab | Continuous via AWS Config rule + EventBridge trigger |
| Network boundary | RHEL 10 VM — local scanner calling AWS APIs | Lambda in CDE-adjacent VPC with IAM Roles Anywhere |
| IAM boundary | `GRCPlatformPolicy` extended with IAM read + Bedrock + S3 + SNS | Production least-privilege role with permission boundary and SCP guardrail |
| Data lake | Shared `org-siem-logs` S3 bucket — `source=iam-auditor/` prefix | Dedicated audit bucket with S3 Object Lock |

**Mock data:** The scanner runs against live customer-managed policies in the lab AWS account. To exercise the full pipeline without live IAM policies, use the fixture generator:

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
   AWS Glue (iam_audit_logs) ──► Amazon Athena ──► QuickSight
              okta_siem_db                      IAM Security Posture

┌─────────────────────────────────────────────────────────────────────┐
│                  Flask Control Plane                                │
│         http://<your-host-ip>:5000                                  │
│  app.py (async REST API) ──► jobs.db (SQLite job state)             │
│  Browser dashboard — progress bar · findings cards · scan history   │
└─────────────────────────────────────────────────────────────────────┘

Cross-project: iam_audit_logs ◄──── shared P3 data lake ────► okta_siem_logs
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

> GRC P2 (Compliance Monitor) is on the same shared AWS account but has no verified Athena join against `iam_audit_logs` today — its own compliance data lives in a local SQLite table (`compliance_findings`), which is not a Glue table.

Compliance controls: PCI DSS v4.0 Req 7.1 · Req 7.2 · Req 8.4 · Req 10.5 · Req 10.8 · NIST AC-6 · IA-5 · SI-10

---

## Component Breakdown

- **IAM Scanner** (`auditor/scanner.py`) — paginated `ListPolicies` across all customer-managed policies; `GenerateCredentialReport` for user credential hygiene; boto3 with automatic retry on throttle.
- **Risk Scorer** (`scorer/risk_scorer.py`) — weighted rule engine; 13 detection rules across three `FindingType` categories with additive scoring; severity bands CRITICAL (≥100) / HIGH (≥75) / MEDIUM (≥50). Policy rules (`score_policy`/`score_all`): `WILDCARD_ACTION`, `WILDCARD_RESOURCE`, `PRIVILEGE_ESCALATION_PATH`, `MISSING_MFA_CONDITION`, `NOT_ACTION_ALLOW`. Credential rules (`score_credentials`, scored separately per IAM user): `CREDENTIALS_NEVER_USED`, `CREDENTIALS_UNUSED_90_DAYS`. Azure RBAC rules (`score_azure_role_definitions`/`score_azure_role_assignments` — fixture-based; no live Azure tenant exists in this portfolio, see the paired MIG repo's ADR-006): `ROLE_ASSIGNMENT_ESCALATION_PATH`, `CUSTOM_ROLE_WILDCARD_ACTION`, `EXTERNAL_GUEST_PRIVILEGED_ROLE` (all CRITICAL/100), `OVERLY_BROAD_ASSIGNMENT_SCOPE`, `CUSTOM_ROLE_NOTACTIONS_OVERBROAD` (both HIGH/75), `STALE_ROLE_ASSIGNMENT_90_DAYS` (MEDIUM/50).
- **AI Explainer** (`explainer/bedrock_explainer.py`) — invokes `us.anthropic.claude-sonnet-4-6` via cross-region inference profile; `_sanitize_input()` strips injection patterns pre-invocation; `IAMAuditorGuardrail` blocks PII at inference layer; returns structured JSON with `ai_summary`, `ai_attack`, `ai_remediation`, `ai_compliance` (dashboard API exposes these as `AI_Summary`/`AI_Attack`/`AI_Remediation`/`AI_Compliance`).
- **Remediator** (`remediator/remediator.py`) — generates least-privilege replacement policy documents; replaces `Action: *` with scoped read-only equivalents; replaces `Resource: *` with ARN placeholders; flags `NotAction/Allow` statements for mandatory manual review. `remediate_stale_role_assignment()` handles `STALE_ROLE_ASSIGNMENT_90_DAYS` differently — a state migration (not-eligible → PIM-eligible), grounded in the real Azure Resource Manager PIM API shape (`roleEligibilityScheduleRequests`), every result explicitly marked simulated. Live AWS remediation for `CREDENTIALS_UNUSED_90_DAYS` was deliberately not built here — it would mean real, unguarded destructive AWS calls, the same risk class this project already avoids elsewhere.
- **Reporter** (`reporter/reporter.py`) — writes timestamped JSON to `logs/`; ships to S3 under `source=iam-auditor/year=YYYY/month=MM/day=DD/`; publishes SNS alerts for all CRITICAL findings.
- **Flask Dashboard** (`dashboard/app.py`) — async REST API; `/api/scan` (POST) launches background thread; `/api/scan/status/<job_id>` (GET) polls progress; `/api/history` (GET) returns scan history. Browser UI polls every 3 seconds.
- **Cron Runner** (`scheduler/cron_runner.py`) — headless pipeline entry point; no Flask dependency; runs every 6 hours via crontab; safe for concurrent execution via SQLite job locking.
- **Bedrock Guardrail** — `IAMAuditorGuardrail` (PII blocking); applied via `bedrock:GuardrailIdentifier` IAM condition key; shared with GRC P2.
- **Metrics** (`metrics/metrics.py`) — Prometheus counters/gauges/histograms wrapping `cron_runner.py`'s real outcomes, pushed best-effort to a Pushgateway; a metrics-layer outage can never fail the scan pipeline it's describing.

---

## Technology Stack

| Layer | Technology | Justification |
|---|---|---|
| Language | Python 3.12 | Type hint support; boto3 ecosystem; `concurrent.futures` for async Flask background thread |
| Web framework | Flask 3.x | Async background thread pattern for long-running scan jobs; polling API avoids request timeout |
| AI / ML | Amazon Bedrock — Claude Sonnet 4.6 | Structured JSON output for `AI_Attack` and `AI_Remediation` fields; consistent format across all platform projects |
| Guardrail | Amazon Bedrock Guardrails (`IAMAuditorGuardrail`) | PII blocking at inference layer; shared with GRC P2 to avoid duplicate infrastructure |
| Job persistence | SQLite (`db/jobs.db`) | Lightweight job state tracking; scan history without RDS dependency |
| IaC (analytics) | Terraform >= 1.7.0 | Glue table appended to P3 catalog; keeps analytics layer declarative and drift-detected |
| Analytics | AWS Glue + Athena + QuickSight | Shared catalog from P3; `iam_audit_logs` table enables cross-project SQL joins |
| Alerting | Amazon SNS (shared `okta-siem-alerts`) | Single operator subscription covers CRITICAL findings across all platform projects |
| Storage | Amazon S3 (shared P3 data lake) | Hive-partitioned under `source=iam-auditor/`; immediately queryable via existing Athena workgroup |
| Scheduler | Linux crontab (every 6 hours) | Simple, auditable cadence; cron execution logged to `logs/cron.log` for evidence |
| Observability | Prometheus + Grafana + Pushgateway (k3s) | Metrics pushed from the host-side cron pipeline via Pushgateway (no in-cluster workload to scrape directly); Grafana dashboard renders through its own datasource proxy |
| Alerting routing | Shared Alertmanager (`keycloak` namespace, same cluster) | Same routing pattern as MIG's peer project — both repos' Prometheus instances route to one shared Alertmanager instance |
| IaC (observability) | Ansible (`kubernetes.core.k8s`) | Dashboards + alerting rules provisioned as code, not `kubectl apply` / manual ConfigMap edits — see `k8s/README.md` |
| Runtime | RHEL 10 VM (Hyper-V) | Consistent platform across all portfolio projects |

> **Enterprise equivalent:** This pipeline replicates the IAM analysis capability of Palo Alto Prisma Cloud's IAM Security module or CrowdStrike Falcon CSPM — policy risk scoring, privilege escalation path detection, and least-privilege remediation — built on open-source tooling with AI-generated attack narratives replacing static rule descriptions.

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
| Scheduled continuous audit | `cron_runner.py` + crontab every 6 hours | `scheduler/cron_runner.py` | SOX ITGC / NIST ID.AM-3 |
| Cross-project correlation | Athena `iam_audit_logs` joined against `okta_siem_logs` | Glue catalog / `main.tf` (P3) | NIST DE.AE-3 |

> Azure RBAC rules run against fixtures only — no live Azure tenant exists anywhere in this portfolio (see MIG's `docs/adr/ADR-006-scope-revision-aws-gcp-first.md`). Listed here for completeness of the rule engine's evidence surface, not as claiming live-fired Azure audit coverage.

---

## Regulatory Framework Alignment

| Framework | Control ID | Control Name | Implementation |
|---|---|---|---|
| **PCI DSS v4.0** | Req 7.1–7.2 | Access control / authorization | `WILDCARD_ACTION` and `PRIVILEGE_ESCALATION_PATH` rules detect over-permission on all customer-managed policies |
| | Req 8.2.6 | Inactive account management | `CREDENTIALS_UNUSED_90_DAYS` and `CREDENTIALS_NEVER_USED` rules flag stale credentials for removal |
| | Req 8.4 | MFA enforcement | `MISSING_MFA_CONDITION` rule flags sensitive IAM statements lacking MFA enforcement |
| | Req 10.5 | Audit log protection | Local JSON + S3 Hive-partitioned findings; S3 versioning prevents overwrite |
| | Req 10.8 | Control failure alerts | SNS CRITICAL alert fires within cron window of detection |
| **NIST SP 800-53 r5** | AC-6 | Least Privilege | Rule engine detects wildcard actions and escalation paths; remediator generates scoped replacements |
| | AC-6(1) | Authorize Access to Security Functions | `PRIVILEGE_ESCALATION_PATH` explicitly flags `iam:CreatePolicyVersion` and related escalation primitives |
| | IA-5 | Authenticator Management | `MISSING_MFA_CONDITION` enforces MFA on sensitive IAM statements |
| | SI-10 | Information Input Validation | `_sanitize_input()` blocks prompt injection from raw IAM policy content |
| | SI-12 | Information Management | Bedrock Guardrail prevents PII from appearing in AI-generated findings |
| | AU-11 | Audit Record Retention | S3 lifecycle inherited from P3 — 7-year retention |
| **SOC 2 (TSC)** | CC6.1 | Logical Access | Full policy inventory with risk scoring surfaced in QuickSight IAM Security Posture dashboard |
| | CC7.2 | Anomaly Detection | AI-enriched findings include Bedrock-generated attack scenario per policy |

> **QSA Evidence Pointer:** Primary audit artifacts for this project:
> - `db/jobs.db` → `scan_findings` table — risk score, severity band, and AI fields per policy
> - `logs/scan_YYYYMMDD_HHMMSS.json` — full timestamped scan output including remediation documents
> - S3 `source=iam-auditor/` prefix — Hive-partitioned findings queryable via Athena
> - SNS delivery log — CRITICAL alert delivery confirmation per finding
> - `remediator/` output — least-privilege replacement policy JSON per CRITICAL finding

---

## Known Limitations & Production Delta

| Limitation | Current State | Production Remediation |
|---|---|---|
| Policy application | Remediation documents are advisory — no automated policy replacement | Integrate AWS IAM `CreatePolicyVersion` with human approval gate via Step Functions |
| Policy scope | Customer-managed policies only | Extend to AWS managed policies, inline policies, resource-based policies, and SCPs |
| Scan trigger | 6-hour cron — gap between policy change and detection | Replace cron with AWS Config rule triggering on `IAMPolicyChange` events via EventBridge |
| Cross-account | Single lab account | AWS Organizations delegated admin pattern with cross-account IAM role assumption |
| Flask dashboard auth | Unauthenticated on localhost | OIDC-protected dashboard behind Entra ID or Cognito Conditional Access |
| Escalation path detection | Static rule set — known escalation primitives only | Graph-based policy analysis (e.g., Cloudsplaining or IAMLIVE) for dynamic path discovery |

---

## AI Security Forward-Link

P4 generates per-policy risk scores, AI-generated attack narratives, and structured remediation documents. In a future iteration, these feed an **AI-assisted policy risk prediction layer** that:
- Trains a **policy risk classifier** on historical scan findings — predicting risk severity for new policies before they are attached, shifting detection left into the CI/CD pipeline
- Enables **cross-domain attack path modeling** via Athena joins: IAM escalation paths (P4) correlated with Okta auth failures (P3) and Config drift (GRC P2) on the same identity — a primitive kill-chain graph
- Feeds **Bedrock fine-tuning data** — labeled `(policy_document, risk_level, attack_scenario)` triplets as training input for a domain-adapted IAM security model

*Platform trajectory: GRC Engineering → Cloud Security Engineering → AI Security Engineering*

---

## Prerequisites

- AWS account with IAM, Bedrock, S3, SNS, Glue, Athena, QuickSight access
- Amazon Bedrock model access enabled for `us.anthropic.claude-sonnet-4-6`
- Python 3.12 with pip
- AWS CLI configured (`aws configure`)
- P3 data lake deployed — shared S3 bucket + Glue catalog required — [ReneeBuildsTech/okta-aws-siem-stage2](https://github.com/ReneeBuildsTech/okta-aws-siem-stage2)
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
#                S3_DATA_LAKE_BUCKET, SNS_TOPIC_ARN, QUICKSIGHT_ACCOUNT_ID,
#                QUICKSIGHT_NAMESPACE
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
# Verify AWS auth and IAM access
aws sts get-caller-identity
aws iam list-policies --scope Local --query "Policies[*].PolicyName" --output table

# Run headless pipeline
python3 scheduler/cron_runner.py

# Verify findings written to SQLite
sqlite3 db/jobs.db \
  "SELECT policy_name, severity, ai_summary FROM scan_findings ORDER BY created_at DESC LIMIT 5;"

# Verify findings shipped to S3
aws s3 ls s3://<your-bucket>/source=iam-auditor/ --recursive | tail -5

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
│   └── risk_scorer.py              # Weighted rule engine — 13 rules across policy/credential/azure_rbac, 3 severity bands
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
│   └── generate_mock_policies.py   # Mock IAM policy findings for local testing
├── tests/
│   └── test_risk_scorer.py         # Unit tests asserting CRITICAL on wildcard + escalation rules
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
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE.md
└── SECURITY.md
```

---

## Related Projects

| Project | Repo | Relationship |
|---|---|---|
| Multicloud Identity Governance (MIG) | [ReneeBuildsTech/multicloud-identity-governance](https://github.com/ReneeBuildsTech/multicloud-identity-governance) | Peer project, same ITDR Wave — shared Alertmanager routing (`keycloak` namespace) and a cross-project Athena correlation dashboard (`iam_auditor_findings` ⋈ `mcig_governance_findings`, hosted in MIG's Grafana); zero live-fired correlation rows to date, a documented data-overlap gap in current lab data, not a defect |
| P3 — Okta AWS SIEM Stage 2 | [ReneeBuildsTech/okta-aws-siem-stage2](https://github.com/ReneeBuildsTech/okta-aws-siem-stage2) | Upstream — provides shared S3 data lake and Glue catalog; P4 appends `iam_audit_logs` Glue table |
| GRC P2 — Compliance Monitor | [ReneeBuildsTech/grc-compliance-monitor](https://github.com/ReneeBuildsTech/grc-compliance-monitor) | Independent project on the same shared AWS account — no verified Athena join against `iam_audit_logs` exists today |
| GRC P1 — Access Certification | [ReneeBuildsTech/grc-access-ai](https://github.com/ReneeBuildsTech/grc-access-ai) | Shared SNS topic and Bedrock Guardrail (`IAMAuditorGuardrail`) |

- **Author:** [ReneeBuilds.com](https://reneebuilds.com)
- **License:** [MIT](LICENSE.md)
