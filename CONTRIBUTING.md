# Contributing — IAM Auditor AI

This is a portfolio project maintained by a single operator. External contributions are welcome but scope is intentionally narrow.

---

## What's in scope

- Bug fixes in `auditor/scanner.py`, `scorer/risk_scorer.py`, `explainer/bedrock_explainer.py`, `remediator/remediator.py`, or `reporter/reporter.py`
- Additional risk-detection rules for the scoring engine
- Improvements to the Flask dashboard (`dashboard/app.py`)
- Documentation corrections

## What's out of scope

- Changes to AWS account identifiers, ARNs, or region configuration
- Dependency upgrades without accompanying test evidence
- New AWS service integrations not aligned with the existing scan → score → explain → remediate pipeline
- Changes to the SQLite schema (`db/init_db.py`) without a corresponding migration script
- Modifications to `_sanitize_input()` without documented security review

---

## Process

1. Open an issue describing the change before submitting a PR
2. Fork the repo and create a branch from `main`
3. Keep changes minimal and focused — one concern per PR
4. Do not commit `.env`, any `*.db` file, or scan output under `reports/`
5. Open a pull request against `main` with a clear description of what changed and why

---

## Local Setup

```bash
git clone https://github.com/ReneeBuildsTech/iam-auditor-ai.git
cd iam-auditor-ai
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python3 db/init_db.py
```

---

## Code Style

- Python: follow PEP 8; 4-space indentation; descriptive variable names
- No `print` statements in library modules — use `logging`; print only in smoke test scripts and CLI entry points
- All path references must use `os.path.expanduser("~")` — never hardcode usernames or absolute home paths
- New risk-detection rules must include a unit test in `tests/test_risk_scorer.py` asserting the expected severity band
- Any new Bedrock invocation path must pass through `_sanitize_input()` before prompt construction

---

## Author

[ReneeBuilds.com](https://reneebuilds.com) — [GitHub: ReneeBuildsTech](https://github.com/ReneeBuildsTech)
