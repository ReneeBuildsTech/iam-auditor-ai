# IAM Auditor AI

> **This project is part of a multi-stage security engineering portfolio.**
> Project 3 (Okta AWS SIEM) lives at [ReneeBuildsTech/project-3-okta-siem-stage2](https://github.com/ReneeBuildsTech/project-3-okta-siem-stage2).
> Project 4 extends that data lake with AI-powered IAM policy auditing, risk scoring, and least-privilege remediation.

---

## Portfolio Summary

IAM Auditor AI is a local-first security tool that scans AWS IAM policies, scores them for risk, generates AI-powered threat explanations via Amazon Bedrock, and produces least-privilege remediation recommendations — all surfaced through an async Flask dashboard and shipped into the P3 S3 data lake for cross-project Athena correlation.

- **AI-enriched risk analysis** via Amazon Bedrock (Claude Sonnet 4.6)
- **Automated least-privilege remediation** with policy document generation
- **Async Flask dashboard** with live progress polling and scan history
- **S3 data lake integration** — IAM audit findings land in the shared P3 bucket
- **CRITICAL alerting** via Amazon SNS
- **Cross-project Athena queries** correlating IAM posture with Okta SIEM events
- **QuickSight IAM Security Posture dashboard** with Glue catalog integration
- **Headless cron scheduler** for unattended 6-hour audits

---

## Operational Architecture

![Architecture](iam_auditor_ai_architecture.png)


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
   claude-sonnet-4-6    org-siem-logs-*         CRITICAL alerts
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

---

## Project 4 Components

- **IAM Scanner** (`auditor/scanner.py`) — paginated `ListPolicies` across all customer-managed policies; credential report ingestion via `GenerateCredentialReport`.
- **Risk Scorer** (`scorer/risk_scorer.py`) — weighted rule engine detecting `WILDCARD_ACTION`, `WILDCARD_RESOURCE`, `PRIVILEGE_ESCALATION_PATH`, `MISSING_MFA_CONDITION`, `CREDENTIALS_NEVER_USED`, and `CREDENTIALS_UNUSED_90_DAYS`. Severity bands: CRITICAL (≥100), HIGH (≥75), MEDIUM (≥50).
- **AI Explainer** (`explainer/bedrock_explainer.py`) — invokes `us.anthropic.claude-sonnet-4-6` via cross-region inference profile. Returns structured JSON: `AI_Summary`, `AI_Attack`, `AI_Remediation`, `AI_Compliance`. Input sanitization via `_sanitize_input()` guards against prompt injection.
- **Remediator** (`remediator/remediator.py`) — generates least-privilege replacement policy documents. Replaces `Action: *` with scoped read-only equivalents; replaces `Resource: *` with ARN placeholders; flags `NotAction/Allow` statements for manual review.
- **Reporter** (`reporter/reporter.py`) — writes timestamped JSON to `logs/`; ships to S3 under `source=iam-auditor/year=YYYY/month=MM/day=DD/`; publishes SNS alerts for all CRITICAL findings.
- **Flask Dashboard** (`dashboard/app.py`) — async REST API with `/api/scan` (POST), `/api/scan/status/<job_id>` (GET), `/api/history` (GET). Background thread runs the full pipeline; SQLite tracks job state and findings. Browser UI polls every 3 seconds.
- **Cron Runner** (`scheduler/cron_runner.py`) — headless pipeline runner; no Flask dependency. Runs every 6 hours via crontab.
- **Bedrock Guardrail** — `IAMAuditorGuardrail` (PII blocking); applied at the IAM policy layer via `bedrock:GuardrailIdentifier` condition key.

---

## Technology Stack

| Layer | Technology |
|---|---|
| Language | Python 3.12 |
| Web Framework | Flask 3.x |
| AI / ML | Amazon Bedrock — Claude Sonnet 4.6 (`us.anthropic.claude-sonnet-4-6`) |
| Job Persistence | SQLite (`db/jobs.db`) |
| AWS SDK | boto3, botocore |
| IaC (analytics layer) | Terraform >= 1.7.0 (P3 repo — Glue table appended) |
| Analytics | AWS Glue, Amazon Athena, Amazon QuickSight |
| Alerting | Amazon SNS |
| Storage | Amazon S3 (shared P3 data lake) |
| Scheduler | Linux crontab (every 6 hours) |
| Runtime | RHEL 10 VM (Hyper-V) |
| Config | python-dotenv, `.env` |

---

## Compliance & Security Controls

| Control | Implementation | Framework |
|---|---|---|
| IAM policy inventory | `scanner.py` — paginated `ListPolicies` | PCI DSS Req 8.2 |
| Wildcard action detection | `risk_scorer.py` `WILDCARD_ACTION` rule | NIST SP 800-53 AC-6 / PCI DSS Req 7.1 |
| Privilege escalation detection | `risk_scorer.py` `PRIVILEGE_ESCALATION_PATH` rule | NIST SP 800-53 AC-6(1) / PCI DSS Req 7.2 |
| MFA condition enforcement | `risk_scorer.py` `MISSING_MFA_CONDITION` rule | PCI DSS Req 8.4 / NIST SP 800-53 IA-5 |
| AI-generated remediation | `bedrock_explainer.py` structured output | NIST CSF RS.RP-1 / RS.CO-3 |
| Prompt injection protection | `bedrock_explainer.py` `_sanitize_input()` | NIST SP 800-53 SI-10 |
| Guardrail enforcement | IAM condition key `bedrock:GuardrailIdentifier` | NIST SP 800-53 SI-10 |
| Least-privilege remediation | `remediator.py` policy document generation | NIST SP 800-53 AC-6 |
| Audit log — local | `reporter.py` `save_local()` | PCI DSS Req 10.5 |
| Audit log — S3 data lake | `reporter.py` `ship_to_s3()` | PCI DSS Req 10.5 / SOX ITGC |
| CRITICAL alert notification | `reporter.py` `publish_critical_alerts()` | PCI DSS Req 10.8 |
| Scheduled continuous audit | `cron_runner.py` + crontab | SOX ITGC / NIST CSF ID.AM-3 |
| Job state persistence | SQLite `scan_jobs` + `scan_findings` tables | Reliability / data integrity |
| IAM posture visual reporting | QuickSight IAM Security Posture dashboard | SOX ITGC / executive visibility |
| Cross-project correlation | Athena `iam_audit_logs` + Glue catalog | NIST CSF DE.AE-3 |

---

## Regulatory Framework Alignment

| Framework | Control | Project 4 Mapping |
|---|---|---|
| **NIST SP 800-53 r5** | AC-6 (Least Privilege) | `risk_scorer.py` detects wildcard actions and privilege escalation paths |
| | IA-5 (Authenticator Management) | `MISSING_MFA_CONDITION` rule enforces MFA on sensitive IAM statements |
| | SI-10 (Information Input Validation) | `_sanitize_input()` in explainer blocks prompt injection attempts |
| | AU-11 (Audit Record Retention) | S3 lifecycle inherited from P3 — 7-year retention |
| **PCI DSS v4.0** | Req 7.1–7.2 | Wildcard action and privilege escalation detection on all customer-managed policies |
| | Req 8.4 | MFA condition enforcement flagging |
| | Req 10.5 / 10.8 | Local + S3 audit logs; SNS CRITICAL alerts |
| **SOC 2 (TSC)** | CC6.1 (Logical Access) | Full policy inventory with risk scoring surfaced in QuickSight |
| | CC7.2 (Anomaly Detection) | AI-enriched findings with Bedrock-generated attack scenarios |

---

## Prerequisites

- AWS account with IAM, Bedrock, S3, SNS, Glue, Athena, QuickSight access
- Amazon Bedrock model access enabled for `us.anthropic.claude-sonnet-4-6`
- Python 3.12 with pip
- AWS CLI configured (`aws configure`)
- Project 3 data lake deployed (shared S3 bucket + Glue catalog) — [ReneeBuildsTech/project-3-okta-siem-stage2](https://github.com/ReneeBuildsTech/project-3-okta-siem-stage2)

---

## Deployment

```bash
# 1. Clone the repo
git clone https://github.com/ReneeBuildsTech/project-4-iam-auditor-ai.git
cd project-4-iam-auditor-ai

# 2. Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment
cp .env.example .env
# Edit .env with your AWS account values

# 5. Initialize the SQLite database
python db/init_db.py

# 6. Start the Flask dashboard
python dashboard/app.py
# Visit http://localhost:5000
```

---

## Repository Structure

```
project-4-iam-auditor-ai/
├── auditor/
│   └── scanner.py                  # IAM policy scanner
├── scorer/
│   └── risk_scorer.py              # Weighted risk scoring engine
├── explainer/
│   └── bedrock_explainer.py        # Amazon Bedrock AI triage
├── remediator/
│   └── remediator.py               # Least-privilege policy generator
├── reporter/
│   └── reporter.py                 # S3 + SNS output
├── dashboard/
│   ├── app.py                      # Flask async API + browser UI
│   └── templates/
│       └── index.html              # Dashboard front end
├── scheduler/
│   └── cron_runner.py              # Headless 6-hour cron runner
├── db/
│   ├── init_db.py                  # SQLite schema initializer
│   └── jobs.db                     # Job + findings state (gitignored)
├── logs/                           # Local scan JSON output (gitignored)
├── .env.example                    # Safe config template
├── requirements.txt                # Python dependencies
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE.md
└── SECURITY.md
```

---

## Related

- **Project 3 — Okta AWS SIEM Stage 2:** [ReneeBuildsTech/project-3-okta-siem-stage2](https://github.com/ReneeBuildsTech/project-3-okta-siem-stage2)
- **Author:** [ReneeBuilds.com](https://reneebuilds.com)
- **License:** [MIT](LICENSE.md)
