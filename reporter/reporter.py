import boto3
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
from metrics.metrics import record_critical_alert_published

load_dotenv(REPO_ROOT / '.env')


def _timestamp():
    return datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')


def save_local(findings: list, job_id: str) -> str:
    os.makedirs('logs', exist_ok=True)
    filename = f"logs/scan_{job_id}_{_timestamp()}.json"
    report = {
        'job_id':         job_id,
        'scan_time':      datetime.now(timezone.utc).isoformat(),
        'total_findings': len(findings),
        'findings':       findings
    }
    with open(filename, 'w') as f:
        json.dump(report, f, indent=2, default=str)
    return filename


def ship_to_s3(findings: list, job_id: str) -> str:
    bucket = os.getenv('S3_DATA_LAKE_BUCKET')
    if not bucket or 'YOUR_ACCOUNT_ID' in bucket:
        return None

    s3  = boto3.client('s3', region_name=os.getenv('AWS_REGION'))
    now = datetime.now(timezone.utc)
    key = (
        f"source=iam-auditor/"
        f"year={now.year}/month={now.strftime('%m')}/day={now.strftime('%d')}/"
        f"scan_{job_id}_{_timestamp()}.json"
    )
    payload = {
        'job_id':    job_id,
        'scan_time': now.isoformat(),
        'source':    'iam-auditor',
        'findings':  findings
    }
    s3.put_object(
        Bucket      = bucket,
        Key         = key,
        Body        = json.dumps(payload, default=str),
        ContentType = 'application/json'
    )
    return f"s3://{bucket}/{key}"


def publish_critical_alerts(findings: list) -> None:
    sns_arn = os.getenv('SNS_TOPIC_ARN')
    if not sns_arn or 'YOUR_ACCOUNT_ID' in sns_arn:
        return

    critical = [f for f in findings if f.get('RiskScore', 0) >= 100]
    if not critical:
        return

    sns = boto3.client('sns', region_name=os.getenv('AWS_REGION'))
    for finding in critical:
        message = (
            f"=== IAM AUDIT ALERT: CRITICAL FINDING ===\n"
            f"Policy: {finding['PolicyName']}\n"
            f"Risk Score: {finding['RiskScore']}\n"
            f"AI Summary: {finding.get('ai_summary', 'N/A')}\n"
            f"Attack Scenario: {finding.get('ai_attack', 'N/A')}\n"
            f"Remediation: {json.dumps(finding.get('ai_remediation', []), indent=2)}\n"
        )
        sns.publish(
            TopicArn = sns_arn,
            Subject  = f"[IAM AUDIT] CRITICAL — {finding['PolicyName']}",
            Message  = message
        )
        # Metrics are observability, not part of this function's contract —
        # a bug here must never affect whether the alert itself was sent.
        # No try/except around sns.publish() itself above (pre-existing,
        # not added by this instrumentation) — see metrics/metrics.py's
        # comment on CRITICAL_ALERTS_PUBLISHED for why the failure side of
        # this isn't separately trackable.
        try:
            record_critical_alert_published()
        except Exception as metrics_err:
            print(f"Metrics recording failed (non-fatal): {metrics_err}")


def generate_report(findings: list, job_id: str) -> dict:
    local_path = save_local(findings, job_id)
    s3_path    = ship_to_s3(findings, job_id)
    publish_critical_alerts(findings)
    return {
        'local_path': local_path,
        's3_path':    s3_path,
        'total':      len(findings)
    }
