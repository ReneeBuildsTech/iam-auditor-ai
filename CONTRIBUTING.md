# Contributing

This is a portfolio project maintained by a single operator. External contributions are welcome but scope is intentionally narrow.

---

## What's in scope

- Bug fixes in the scanner, scorer, explainer, remediator, or reporter modules
- Additional risk detection rules for `risk_scorer.py`
- Improvements to the Flask dashboard UI
- Documentation corrections

## What's out of scope

- Changes to the AWS account identifiers, ARNs, or region configuration
- Dependency upgrades without accompanying test evidence
- New AWS service integrations not aligned with the existing pipeline

---

## Process

1. Open an issue describing the change before submitting a PR
2. Fork the repo and create a branch from `main`
3. Keep changes minimal and focused — one concern per PR
4. Do not commit `.env`, `terraform.tfvars`, `jobs.db`, or any file under `logs/`
5. Open a pull request against `main` with a clear description of what changed and why

---

## Local setup

```bash
git clone https://github.com/ReneeBuildsTech/project-4-iam-auditor-ai.git
cd project-4-iam-auditor-ai
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python db/init_db.py
```

---

## Code style

- Python: follow PEP 8; 4-space indentation; descriptive variable names
- No print statements in library modules — use return values; print only in `cron_runner.py` and smoke test scripts
- All new detection rules in `risk_scorer.py` must include a `severity` field and a human-readable `detail` string

---

## Author

[ReneeBuilds.com](https://reneebuilds.com) — [GitHub: ReneeBuildsTech](https://github.com/ReneeBuildsTech)
