import boto3
import json
from datetime import datetime, timezone
from botocore.exceptions import ClientError


def get_iam_client():
    return boto3.client('iam')


def get_all_policies(iam):
    policies = []
    paginator = iam.get_paginator('list_policies')
    for page in paginator.paginate(Scope='Local'):
        for policy in page['Policies']:
            try:
                version = iam.get_policy_version(
                    PolicyArn=policy['Arn'],
                    VersionId=policy['DefaultVersionId']
                )
                policies.append({
                    'PolicyName': policy['PolicyName'],
                    'PolicyArn':  policy['Arn'],
                    'Document':   version['PolicyVersion']['Document'],
                    'CreateDate': policy['CreateDate'].isoformat()
                })
            except ClientError:
                continue
    return policies


def get_credential_report(iam):
    try:
        iam.generate_credential_report()
        import time; time.sleep(3)
        response = iam.get_credential_report()
        import csv, io
        reader = csv.DictReader(io.StringIO(response['Content'].decode('utf-8')))
        return list(reader)
    except ClientError:
        return []


def run_scan():
    iam = get_iam_client()
    return {
        'policies':    get_all_policies(iam),
        'credentials': get_credential_report(iam),
        'scan_time':   datetime.now(timezone.utc).isoformat()
    }
