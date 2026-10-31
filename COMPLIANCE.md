# Compliance Mapping — IAM Auditor AI
## AWS IAM · Amazon Bedrock (with Guardrail) · Kinesis-free S3 Data Lake · SNS

This document maps the compliance controls actually implemented in this repo to their corresponding requirement across industry compliance frameworks. Every row below maps to something that genuinely exists in `auditor/scanner.py`, `scorer/risk_scorer.py`, `explainer/bedrock_explainer.py`, `remediator/remediator.py`, or `reporter/reporter.py` — no aspirational capability is represented here. In particular: this tool **generates** least-privilege remediation documents but never **applies** them — every policy change requires a human to act via the Flask dashboard.

---

## PCI DSS v4.0

| Control ID | Requirement | Implementation Evidence |
|---|---|---|
| Req 7.1 | Access to system components is limited via a defined access control model | `WILDCARD_ACTION` rule (score 100) flags any `Action: "*"` statement in a customer-managed policy |
| Req 7.2 | Access is assigned based on job classification and least privilege | `PRIVILEGE_ESCALATION_PATH` rule (score 100) flags `iam:PassRole` combined with `iam:Create*`/`iam:Attach*` actions — the classic escalation chain |
| Req 8.2.6 | Inactive user accounts are removed or disabled within 90 days | `score_credentials()` flags active access keys unused for 90+ days (`CREDENTIALS_UNUSED_90_DAYS`) or never used at all (`CREDENTIALS_NEVER_USED`) — scored separately per IAM user, not per policy |
| Req 8.4 | Multi-factor authentication is implemented for access to the CDE | `MISSING_MFA_CONDITION` rule flags sensitive actions (`iam:DeleteUser`, `iam:CreateAccessKey`, `s3:DeleteBucket`, etc.) allowed without an `aws:MultiFactorAuthPresent` condition |
| Req 10.5 | Audit log history is retained and available for analysis | `reporter.py` writes every scan's findings both locally (timestamped JSON) and to the shared okta-aws-siem-stage2 S3 data lake, queryable via Athena |
| Req 10.8 | Failures of critical security control systems are detected and alerted | `publish_critical_alerts()` fires an SNS notification for every finding scoring ≥100 (CRITICAL), including the AI-generated summary and attack scenario |

---

## SOX ITGC (IT General Controls)

| Control ID | Requirement | Implementation Evidence |
|---|---|---|
| CC6.1 | Logical access security measures restrict access | `auditor/scanner.py` inventories every customer-managed IAM policy in the account via paginated `list_policies` |
| CC7.2 | The entity monitors system components for anomalies | `cron_runner.py` runs the full scan-score-explain-report pipeline every 6 hours unattended, with no human polling required for CRITICAL alerts |

---

## NIST SP 800-53 Rev 5

| Control ID | Requirement | Implementation Evidence |
|---|---|---|
| AC-2(3) | Disable inactive accounts | `score_credentials()`'s two rules (see PCI DSS Req 8.2.6 above) — implemented as of this pass; previously documented but not actually coded |
| AC-3 | Access Enforcement | `NOT_ACTION_ALLOW` rule flags `NotAction` + `Allow` statements, which grant every action *except* the ones listed — a common source of unintended over-permission |
| AC-6 | Least Privilege | `WILDCARD_ACTION`, `WILDCARD_RESOURCE`, and `PRIVILEGE_ESCALATION_PATH` rules together cover the three most common over-permission patterns; `remediator.py` generates a scoped-down replacement for each |
| IA-5 | Authenticator Management | `MISSING_MFA_CONDITION` rule (see PCI DSS Req 8.4 above) |
| SI-10 | Information Input Validation | `_sanitize_input()` in `bedrock_explainer.py` strips known prompt-injection patterns from policy names and finding text before they reach the Bedrock prompt |
| SI-12 | Information Management and Retention | `IAMAuditorGuardrail` is passed to every `invoke_model()` call via `guardrailIdentifier`/`guardrailVersion`; its sensitive-information policy actively screens the exchange (verified via `trace='ENABLED'` — see CHANGELOG) |

---

## ISO 27001:2022

| Control | Requirement | Implementation Evidence |
|---|---|---|
| A.5.15 | Access control | Full inventory of customer-managed IAM policies scanned every 6 hours; no manual sampling |
| A.8.2 | Privileged access rights | `PRIVILEGE_ESCALATION_PATH` and `WILDCARD_ACTION` rules specifically target privileged/administrative access patterns |
| A.8.16 | Monitoring activities | Scheduled, unattended scanning (`cron_runner.py`) plus SNS alerting on CRITICAL findings — not a point-in-time manual review |
| A.8.24 | Use of cryptography | TLS for all API communication (IAM, Bedrock, S3, SNS) |

---

## HIPAA Security Rule

| Control | Requirement | Implementation Evidence |
|---|---|---|
| § 164.308(a)(1) | Security management process | Scheduled 6-hour scan cadence with CRITICAL-finding alerting provides systematic, automated risk monitoring |
| § 164.312(a)(1) | Access control | `WILDCARD_ACTION`/`WILDCARD_RESOURCE`/`PRIVILEGE_ESCALATION_PATH` rules directly target over-broad access grants |
| § 164.312(b) | Audit controls | Every scan's findings are preserved locally and in the shared S3 data lake with timestamps and job IDs |

---

## Control Summary

| Framework | Controls Mapped |
|---|---|
| PCI DSS v4.0 | 6 |
| SOX ITGC | 2 |
| NIST SP 800-53 r5 | 6 |
| ISO 27001:2022 | 4 |
| HIPAA Security Rule | 3 |
| **Total** | **21** |

---

## What this tool explicitly does not do

Listed here so this document can't be mistaken for a broader capability set than what's actually deployed:

- Does not use PostgreSQL, Active Directory, or Okta group-membership data — findings storage is SQLite (`db/jobs.db`); identity scope is IAM policies and credentials in the AWS account being scanned, nothing external.
- Does not apply generated remediation automatically — `remediator.py` only produces a replacement policy document; a human must act on it via the dashboard.
- Does not audit AWS-managed policies, SCPs, or resource-based policies (see README's "Out of scope").

See [THREAT_MODEL.md](THREAT_MODEL.md) for the underlying risk analysis these controls exist to address, and [SECURITY.md](SECURITY.md) for currently-open gaps (e.g., the Flask dashboard has no authentication).

---

*All controls implemented and verified against Python 3.12, SQLite (`db/jobs.db`), and AWS (us-east-1).*
