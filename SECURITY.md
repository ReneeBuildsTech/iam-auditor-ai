# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| 1.x (current) | ✅ Active |

---

## Reporting a Vulnerability

If you discover a security vulnerability in this project, please follow responsible disclosure practices:

1. **Do not open a public GitHub issue** for security vulnerabilities
2. Email the maintainer directly at the address listed on [ReneeBuilds.com](https://reneebuilds.com)
3. Include the following in your report:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact assessment
   - Suggested remediation (if known)

You will receive a response within **72 hours**. If the vulnerability is confirmed, a fix will be prioritized and a patched release issued. You will be credited in the CHANGELOG unless you request otherwise.

---

## Security Controls in This Project

| Control | Implementation |
|---|---|
| No secrets in source control | `.env` gitignored; `.env.example` contains only placeholder values |
| IAM least privilege | `IAMAuditorAIPolicy` scoped to specific resource ARNs and required API actions only |
| Prompt injection protection | `_sanitize_input()` in `bedrock_explainer.py` strips common injection patterns before Bedrock invocation |
| Bedrock Guardrail | `IAMAuditorGuardrail` enforces PII blocking at the IAM policy layer via `bedrock:GuardrailIdentifier` condition key |
| Input validation | All policy documents sanitized before AI processing; findings are read-only IAM API responses |
| Local-first architecture | No internet-exposed endpoints; Flask runs on loopback/LAN only |
| Audit trail | All scan results written to local `logs/` and shipped to S3 with timestamps and job IDs |
| SQLite job state | `jobs.db` gitignored; contains no credentials, only scan metadata and AI-generated findings |

---

## Known Limitations

- **Guardrail on Bedrock `invoke_model` calls (earlier state, superseded)** — as of v1.0.0 (2026-06-20), the `IAMAuditorGuardrail` was applied at the IAM policy layer but had been removed from the `invoke_model` SDK call, because of a bug where it silently returned empty responses on full findings payloads. Input sanitization via `_sanitize_input()` was the compensating control at that point. Since 2026-08-10 (ec9bc63), `explainer/bedrock_explainer.py` passes `guardrailIdentifier` and `guardrailVersion` on that call when `GUARDRAIL_ID` is set (checked at 774cb6c). Any intervention is treated as a full block; the README's Known Limitations covers that.
- **Flask runs without authentication** — the dashboard is intended for single-operator local use on a private LAN. A production deployment should add authentication (e.g., AWS Cognito, API Gateway + IAM) before exposing the endpoint beyond localhost.
- **SQLite is not multi-instance safe** — concurrent Flask workers would cause write contention on `jobs.db`. A production deployment should migrate to RDS PostgreSQL or DynamoDB.
- **Bedrock model differs from original walkthrough** — `us.anthropic.claude-sonnet-4-6` is used instead of `claude-haiku-3-5` due to inference profile availability. Cost per scan is approximately 4× higher but negligible at this scan volume.
