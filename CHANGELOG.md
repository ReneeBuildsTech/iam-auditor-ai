# Changelog

All notable changes to this project will be documented in this file.
This project follows [Semantic Versioning](https://semver.org/).

---

## [Unreleased]

### Added
- Architecture diagram (`iam_auditor_ai_architecture.png`) added to repo root and referenced in README.md
- Bedrock Guardrail (`IAMAuditorGuardrail`) re-enabled on `invoke_model` — the original removal reason (empty text on full findings payloads) traced to the now-already-removed `OutOfScopeTopics` topic policy, not the PII-blocking policy itself; retested against a realistic multi-finding payload and via explicit `trace='ENABLED'` inspection confirming `sensitiveInformationPolicyUnits` is actively applied (100% text coverage) with no truncation or empty-response regression
- `score_credentials()` in `scorer/risk_scorer.py` — the `CREDENTIALS_NEVER_USED` and `CREDENTIALS_UNUSED_90_DAYS` rules were documented since v1.0.0 but never actually implemented; the credential report was fetched by `scanner.py` and silently unused. Implemented for real: scores each IAM user's active access keys, wired into `cron_runner.py` alongside policy findings (credential findings skip `remediate_policy()` — replacing a policy document isn't the right remediation for a stale key — and get a static "rotate or deactivate" suggestion instead)
- `--mock` flag on `cron_runner.py` — documented since v1.0.0 but silently ignored (no argparse existed); now runs the full pipeline against `fixtures/mock_scan_result.json` (auto-generated via `fixtures/generate_mock_policies.py` if missing) instead of live IAM, exercising all 7 detection rules
- `tests/test_risk_scorer.py` — real pytest coverage for every detection rule, severity band boundaries, and `score_all`/`score_credentials` filtering and sorting behavior (18 tests)
- `THREAT_MODEL.md` — expanded threat model referenced from README's Threat Model summary, previously referenced nowhere but never written

### Documentation
- Scrubbed account ID and guardrail ID from `iam-auditor-policy.json` — replaced with placeholder values



---

## [1.0.0] - 2026-06-20

### Added
- IAM Scanner (`auditor/scanner.py`) — paginated `ListPolicies` for all customer-managed policies; credential report ingestion via `GenerateCredentialReport`
- Risk Scorer (`scorer/risk_scorer.py`) — weighted rule engine with five policy-level detection rules: `WILDCARD_ACTION`, `WILDCARD_RESOURCE`, `PRIVILEGE_ESCALATION_PATH`, `MISSING_MFA_CONDITION`, `NOT_ACTION_ALLOW`; severity bands CRITICAL / HIGH / MEDIUM (credential-based rules landed later — see [Unreleased])
- AI Explainer (`explainer/bedrock_explainer.py`) — Amazon Bedrock integration returning structured JSON: `AI_Summary`, `AI_Attack`, `AI_Remediation`, `AI_Compliance`; prompt injection protection via `_sanitize_input()`
- Remediator (`remediator/remediator.py`) — least-privilege policy document generator; replaces `Action: *` with scoped read-only actions; replaces `Resource: *` with ARN placeholders; flags `NotAction/Allow` statements
- Reporter (`reporter/reporter.py`) — local JSON audit log; S3 ship under `source=iam-auditor/year=YYYY/month=MM/day=DD/`; SNS CRITICAL alerts for findings scoring ≥ 100
- Flask Dashboard (`dashboard/app.py`) — async REST API (`/api/scan`, `/api/scan/status/<id>`, `/api/history`); background thread pipeline; SQLite job persistence; browser UI with live progress bar and findings cards
- SQLite schema (`db/init_db.py`) — `scan_jobs` and `scan_findings` tables with full audit trail
- Cron Runner (`scheduler/cron_runner.py`) — headless pipeline runner; registered in crontab at `0 */6 * * *`
- Bedrock Guardrail (`IAMAuditorGuardrail`) — PII blocking; enforced via IAM condition key `bedrock:GuardrailIdentifier`
- `IAMAuditorAIPolicy` — least-privilege IAM policy for all required AWS API calls; v2 with real guardrail ARN
- Glue table (`iam_audit_logs`) — registered in shared okta-aws-siem-stage2 `okta_siem_db` via Terraform append; partition projection on `source`, `year`, `month`, `day`
- Cross-project Athena queries — brute-force correlation query joining `okta_siem_logs` + `iam_audit_logs`; unified timeline query
- QuickSight IAM Security Posture dashboard — Athena dataset `IAM-Audit-Athena`; published and shared with `DENYLIST_ENTRY_27`; daily SPICE refresh at 08:00 UTC
- `.env.example` — safe configuration template with all required keys
- `requirements.txt` — pinned Python dependencies
- `README.md`, `CHANGELOG.md`, `LICENSE.md`, `SECURITY.md`, `CONTRIBUTING.md`

### Fixed
- Bedrock model: walkthrough specified `claude-haiku-3-5` — not available via `us.` inference profile in this account; migrated to `us.anthropic.claude-sonnet-4-6`
- Inference profile prefix: direct model ID rejected by Bedrock — `us.` prefix required for on-demand throughput
- Guardrail topic policy: original `OutOfScopeTopics` DENY rule blocked all IAM security content — removed topic policy, retained PII blocking only
- Guardrail removed from `invoke_model`: guardrail silently returned empty text on full findings payloads — removed from explainer call; `_sanitize_input()` handles prompt injection instead
- `load_dotenv` path: default `load_dotenv()` failed to find `.env` when invoked from `/tmp` — hardcoded to absolute path
- Flask module resolution: `ModuleNotFoundError` on startup — added `sys.path.insert` pointing to project root
- Terraform `columns {}` syntax: single-line HCL blocks rejected by AWS provider — reformatted to multi-line
- Glue table duplicate column: `source` defined in both `storage_descriptor` and `partition_keys` — removed from `storage_descriptor`
- Glue partition template: `source` partition hardcoded as literal in `storage.location.template` — replaced with `$${source}` variable
- QuickSight `AWSQuickSightS3Policy`: missing `s3:PutObject` on Athena results bucket blocked dataset creation — added `PutObject` and `AbortMultipartUpload`
- QuickSight orphaned policies: three auto-generated `service-role/` policies blocking permissions save — deleted and allowed QuickSight to regenerate
- `max_tokens` increased: 1024 → 2048 to prevent Bedrock response truncation on full policy analysis payloads

### Security
- VM network outage during build: static IP left gateway unconfigured in NetworkManager — fixed via `nmcli con mod`; VM moved to correct Hyper-V switch (`Internal-Dev-Switch`, External type)
- Bedrock model cost delta: Sonnet (~4× cost vs Haiku) — negligible at this scan volume
