# Threat Model — IAM Auditor AI

This document is the expanded threat model referenced from the README's "Threat Model" summary section. It exists to satisfy PCI DSS v4.0 **Req 12.3.1** (targeted risk analysis) with a documented, repeatable analysis — the README section is the summary; this is the underlying analysis.

---

## 1. Scope and assets

**In scope:**

| Asset | Description | Sensitivity |
|---|---|---|
| AWS credentials (default boto3 chain) | Read access to IAM (`list_policies`, `get_policy_version`, credential report), write access to S3/SNS, invoke access to Bedrock | High — this tool's own credentials could themselves become a privilege-escalation target if overpermissive |
| Scanned IAM policy documents | The full JSON of every customer-managed policy in the account | Medium — reveals the account's actual privilege structure, valuable recon data for an attacker |
| `jobs.db` / `scan_findings` table | Every finding this tool has ever generated: risk scores, AI summaries, attack scenarios, remediation steps | High — a complete, prioritized attack-path map of the account's IAM weaknesses in one place |
| Bedrock prompt content | Policy names, statements, and finding descriptions sent to `bedrock-runtime.invoke_model()` | Medium — real policy structure, not credentials |
| SNS CRITICAL alerts | Policy name, risk score, AI summary/attack scenario for every CRITICAL finding | Medium — same content as the findings themselves, routed to whoever is subscribed |
| AI-generated remediation documents | Replacement least-privilege policy JSON produced by `remediator.py` | Medium — not applied automatically, but if later applied blindly could itself introduce a misconfiguration |
| Flask dashboard (local/LAN) | Read-only view into `jobs.db` findings | Medium — same sensitivity as the findings it displays |

**Out of scope** (see README's "Out of scope" line and Known Limitations for the production remediation path):
- AWS managed policy auditing, SCPs, resource-based policies
- Real-time IAM API monitoring (handled by okta-aws-siem-stage2's CloudTrail Insights)
- Cross-account IAM posture
- Automated application of generated remediation — this tool only ever proposes, never applies

---

## 2. Actors

| Actor | Capability |
|---|---|
| **External attacker (no account access)** | No initial access; this tool has no internet-exposed endpoint |
| **Anyone on the local network/host** | Can reach the Flask dashboard (loopback/LAN only, no authentication — see §4) and read every finding this tool has ever generated |
| **Compromised identity already in the AWS account** | Could attempt to read/tamper with this tool's own outputs (S3 findings, SNS topic) if its IAM policy is itself overpermissive — the same class of risk this tool exists to detect in *other* policies |
| **Insider with local filesystem access** | Can read `jobs.db`, `.env` (AWS/Bedrock/Guardrail config), and generated remediation documents |
| **This tool's own IAM role/credentials** | The highest-privilege actor in this threat model from an operational standpoint — it can read every customer-managed policy and credential report in the account. A bug or injection that made this tool *act* on attacker-controlled input (rather than just describe it) would be serious |

---

## 3. Trust boundaries

```
┌─────────────────────────────────── Local host / AWS account ───────────────────────────────────┐
│                                                                                                   │
│   ┌──────────────┐  read-only IAM API   ┌──────────────────┐                                    │
│   │  scanner.py   │──────────────────────▶│  AWS IAM          │                                  │
│   └──────┬───────┘                       └──────────────────┘                                    │
│          │ policies + credential report                                                          │
│          ▼                                                                                        │
│   ┌──────────────┐   deterministic, no I/O   ┌──────────────────┐                                │
│   │ risk_scorer.py│──────────────────────────▶│ scored findings   │                               │
│   └──────┬───────┘                            └──────────────────┘                                │
│          │                                                                                         │
│          ▼                                                                                         │
│   ┌──────────────┐  invoke_model + Guardrail  ┌──────────────────┐                                │
│   │bedrock_       │────────────────────────────▶│ Amazon Bedrock    │                              │
│   │explainer.py   │◀────────────────────────────│ IAMAuditorGuardrail│                             │
│   └──────┬───────┘                             └──────────────────┘                                │
│          │                                                                                          │
│          ▼                                                                                          │
│   ┌──────────────┐                                                                                  │
│   │remediator.py  │── generates only, never applies ──▶ (human review via dashboard)               │
│   └──────┬───────┘                                                                                  │
│          │                                                                                          │
│          ▼                                                                                          │
│   ┌──────────────┐   write    ┌────────────┐   write   ┌─────────────┐                            │
│   │ reporter.py   │───────────▶│ jobs.db     │           │ S3 lake     │◀── shared with other repos │
│   │               │───────────▶│ (SQLite)    │           │ (okta-aws-  │                            │
│   │               │── SNS ────▶│ okta-siem-  │           │ siem-stage2)│                             │
│   │               │   publish  │ alerts topic│           └─────────────┘                             │
│   └──────────────┘            └────────────┘                                                        │
│                                       ▲                                                              │
│                                       │ read-only, no auth                                           │
│                                ┌──────────────┐                                                      │
│                                │ dashboard/    │◀── ANY LAN client                                   │
│                                │ app.py :5000  │                                                      │
│                                └──────────────┘                                                      │
└────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

The **outermost boundary is the AWS account itself** — this tool's read-only IAM scan and write-only S3/SNS/Bedrock calls all stay within the account's own service boundary; nothing is sent to a third party except Bedrock (an AWS service). The **innermost, most consequential boundary is between "describes" and "acts"**: `remediator.py` generates replacement policy JSON but the codebase has no path that calls `iam:PutPolicy`/`iam:CreatePolicyVersion` to actually apply it — every remediation requires a human to read the dashboard and act manually. The **Flask dashboard is a separate, weaker boundary**: like several other portfolio projects, it has no authentication — anyone who can reach the host/LAN gets full read access to every finding this tool has ever produced.

---

## 4. STRIDE analysis

| Component | Spoofing | Tampering | Repudiation | Info Disclosure | DoS | Elevation of Privilege |
|---|---|---|---|---|---|---|
| **IAM Scanner (`scanner.py`)** | N/A — uses the account's own boto3 credential chain, not a separate identity to spoof | Read-only (`list_policies`, `get_policy_version`, `generate_credential_report`) — cannot itself tamper with IAM state | No logging of who triggered a scan beyond the scheduled timer / manual dashboard trigger | Pulls the full text of every customer-managed policy — if this tool's own output (`jobs.db`, S3) leaked, it would hand an attacker a complete map of the account's privilege structure | `ClientError` is caught per-policy (`except ClientError: continue`) — a single throttled/failed policy fetch doesn't abort the whole scan | This tool's own IAM permissions are the ceiling on what it can see — scoped to `IAMAuditorAIPolicy`, confirmed via SECURITY.md as resource/action-scoped |
| **Risk Scorer (`risk_scorer.py`)** | N/A | Pure function, no I/O, no external state to tamper with | N/A | No new disclosure beyond what `scanner.py` already read | N/A | N/A — deterministic scoring logic, no privilege of its own |
| **Bedrock Explainer (`bedrock_explainer.py`)** | `_sanitize_input()` strips known prompt-injection patterns (`ignore previous`, `disregard`, `new instruction`, `system:`) from policy names/findings before they reach the prompt | N/A — Bedrock's response only populates `ai_*` fields, never fed back into a privileged action | N/A | Policy structure is sent to Bedrock (an AWS service in the same account/region) — not a third-party disclosure, but still leaves the process boundary | A Bedrock API failure is caught per-policy in the pipeline (see `cron_runner.py`'s loop) — one failed explanation doesn't abort the scan | `IAMAuditorGuardrail` now actively applies its sensitive-information policy on every call (verified via `trace='ENABLED'` — see CHANGELOG) — mitigates the risk of PII appearing in AI-generated summaries |
| **Remediator (`remediator.py`)** | N/A | Generates JSON only; never calls a mutating IAM API — confirmed via code review, no `iam:Put*`/`iam:Create*` calls anywhere in the codebase | N/A | Remediation documents reveal the "ideal" scoped-down policy — lower sensitivity than the original overpermissive policy it's replacing | N/A | This is the component most worth double-checking as the codebase evolves — if a future change wired `remediator.py`'s output directly into `iam:CreatePolicyVersion`, that would be a meaningful elevation-of-privilege risk for the tool itself. Not present today. |
| **Reporter (`reporter.py`)** | Publishing requires valid AWS credentials scoped by `IAMAuditorAIPolicy` | N/A | SNS delivery and S3 writes are both timestamped and job-ID-tagged, providing an audit trail of every report shipped | SNS alert payload includes policy name, risk score, and full AI summary/attack scenario — anyone subscribed to `okta-siem-alerts` (a topic shared across this portfolio) sees it | N/A | N/A |
| **Flask dashboard (`dashboard/app.py`)** | No authentication — anyone reaching the host is implicitly trusted, same gap pattern as other portfolio projects | Read-only against `jobs.db` — no write/mutate endpoints exposed | No access logging beyond Flask's default dev-server output | Full findings history (including AI-generated attack scenarios) exposed to anyone on the LAN with no access control | No rate limiting on any endpoint | N/A — dashboard itself has no elevated capability beyond reading the DB |

---

## 5. Attack scenario walkthroughs

**Scenario A — Anyone on the LAN opens the Flask dashboard and reads every finding this tool has ever generated.**
No mitigation exists today — same gap as several other portfolio projects (see Known Limitations). This is the most realistic, lowest-effort attack against this tool as currently built.

**Scenario B — Attacker attempts prompt injection via a crafted IAM policy name or statement Sid.**
`_sanitize_input()` strips known injection patterns before the content reaches the Bedrock prompt, and `IAMAuditorGuardrail`'s sensitive-information policy now actively screens the exchange (verified via trace). Even a successful injection can only influence `ai_summary`/`ai_attack`/`ai_remediation` text — it has no path to a privileged AWS action, since `remediator.py` never applies what it generates. **Reasonably mitigated** for this tool's actual blast radius.

**Scenario C — This tool's own IAM credentials are compromised.**
Impact is bounded by `IAMAuditorAIPolicy`'s scoping (SECURITY.md documents resource/action-level scoping). A compromised credential here could read every policy in the account (same recon value as a successful IAM enumeration attack) and write to the shared S3 data lake / SNS topic — but cannot itself modify IAM policy, since no mutating IAM permission is granted. **Bounded by design**, contingent on `IAMAuditorAIPolicy` staying scoped as documented.

**Scenario D — `jobs.db` is read by someone with local filesystem access.**
Same class of risk as Scenario A but via the filesystem instead of the dashboard — gitignored, never committed, but not encrypted at rest locally. Anyone with the access needed to read this file already has meaningful host access.

---

## 6. Residual risks / known gaps

1. **Flask dashboard has no authentication** (Scenario A) — same top-priority gap identified across this portfolio's Flask-based dashboards (pam-sim, grc-access-ai). Not yet addressed here either.
2. **`jobs.db` is not encrypted at rest** — contains the complete, prioritized findings history for the account. Low priority for a single-operator lab, but worth noting since it's a richer target than any individual scanned policy.
3. **No rate limiting on the Flask dashboard or on scan triggering** — a local/LAN actor could trigger repeated scans, running up Bedrock cost.
4. **`remediator.py`'s output is not currently validated against the live policy before being presented** — if IAM state changes between scan and human review, the suggested remediation could be stale. Low risk given the human-in-the-loop design, but worth tracking if this tool ever moves toward semi-automated remediation.

---

## 7. Review cadence

This threat model should be re-reviewed whenever: `remediator.py` gains any code path that calls a mutating IAM API, the Flask dashboard gains authentication (which should update §4's dashboard row), a new Bedrock Guardrail policy is added or removed, or this tool's IAM policy (`IAMAuditorAIPolicy`) is broadened. No fixed calendar cadence is enforced in this lab; production deployments should tie this to the standard annual PCI DSS risk-analysis cycle referenced in Req 12.3.1.
