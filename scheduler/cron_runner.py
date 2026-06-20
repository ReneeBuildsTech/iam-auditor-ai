#!/usr/bin/env python3
import sys, os, uuid
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from auditor.scanner import run_scan
from scorer.risk_scorer import score_all
from explainer.bedrock_explainer import explain_policy
from remediator.remediator import remediate_policy
from reporter.reporter import generate_report
from dotenv import load_dotenv
load_dotenv('/home/user/iam-auditor-ai/.env')

def main():
    print("Starting scheduled IAM audit scan...")
    job_id = str(uuid.uuid4())[:8]
    scan = run_scan()
    scored = score_all(scan)
    print(f"Found {len(scored)} flagged policies")
    enriched = []
    for i, policy in enumerate(scored):
        policy = explain_policy(policy)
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
