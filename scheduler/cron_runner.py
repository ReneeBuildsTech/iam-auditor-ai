#!/usr/bin/env python3
import argparse, sys, os, uuid, json
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)
from auditor.scanner import run_scan
from scorer.risk_scorer import score_all, score_credentials
from explainer.bedrock_explainer import explain_policy
from remediator.remediator import remediate_policy
from reporter.reporter import generate_report
from dotenv import load_dotenv
load_dotenv(os.path.join(REPO_ROOT, '.env'))

MOCK_SCAN_PATH = os.path.join(REPO_ROOT, 'fixtures', 'mock_scan_result.json')


def _load_mock_scan():
    if not os.path.exists(MOCK_SCAN_PATH):
        print(f"Mock fixture not found at {MOCK_SCAN_PATH} — generating it now...")
        from fixtures.generate_mock_policies import generate
        return generate()
    with open(MOCK_SCAN_PATH) as f:
        return json.load(f)


def main():
    parser = argparse.ArgumentParser(description="Run the IAM audit pipeline.")
    parser.add_argument('--mock', action='store_true',
                         help="Run against fixtures/mock_scan_result.json instead of live AWS IAM — "
                              "no AWS IAM credentials required (Bedrock/SNS/S3 credentials are still used).")
    args = parser.parse_args()

    print("Starting scheduled IAM audit scan..." + (" [MOCK MODE]" if args.mock else ""))
    job_id = str(uuid.uuid4())[:8]
    scan = _load_mock_scan() if args.mock else run_scan()
    scored = score_all(scan) + score_credentials(scan.get('credentials', []))
    print(f"Found {len(scored)} flagged policies/credentials")
    enriched = []
    for i, policy in enumerate(scored):
        policy = explain_policy(policy)
        if policy.get('FindingType') == 'credential':
            policy['Remediation'] = {
                'PolicyName': policy['PolicyName'],
                'Changes': ['Rotate or deactivate this access key — see Findings for detail.'],
            }
        else:
            policy['Remediation'] = remediate_policy(policy)
        enriched.append(policy)
        print(f"Analyzed {i+1}/{len(scored)}: {policy['PolicyName']} (score: {policy['RiskScore']})")
    report = generate_report(enriched, job_id)
    print(f"Report saved: {report['local_path']}")
    if report['s3_path']:
        print(f"Shipped to S3: {report['s3_path']}")
    print("Scan complete.")

if __name__ == '__main__':
    main()
