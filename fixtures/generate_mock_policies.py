#!/usr/bin/env python3
"""
generate_mock_policies.py
--------------------------
Writes fixtures/mock_scan_result.json — a synthetic scan result matching
auditor.scanner.run_scan()'s return shape, used by `cron_runner.py --mock`
to exercise the full pipeline without live AWS IAM access.

Deliberately covers every risk rule in scorer/risk_scorer.py at least once:
WILDCARD_ACTION, WILDCARD_RESOURCE, PRIVILEGE_ESCALATION_PATH,
MISSING_MFA_CONDITION, NOT_ACTION_ALLOW — plus one clean policy that should
produce zero findings, to confirm score_all() correctly filters it out.
"""
import json
import os
from datetime import datetime, timezone

OUTPUT_PATH = os.path.join(os.path.dirname(__file__), 'mock_scan_result.json')


def _policy(name, statements):
    return {
        'PolicyName': name,
        'PolicyArn': f'arn:aws:iam::123456789012:policy/{name}',
        'Document': {'Version': '2012-10-17', 'Statement': statements},
        'CreateDate': datetime.now(timezone.utc).isoformat(),
    }


MOCK_POLICIES = [
    _policy('MockFullAdminPolicy', [
        {'Sid': 'FullAdmin', 'Effect': 'Allow', 'Action': '*', 'Resource': '*'}
    ]),
    _policy('MockWildcardResourcePolicy', [
        {'Sid': 'S3Broad', 'Effect': 'Allow', 'Action': ['s3:GetObject', 's3:PutObject'], 'Resource': '*'}
    ]),
    _policy('MockPrivilegeEscalationPolicy', [
        {
            'Sid': 'EscalationPath', 'Effect': 'Allow',
            'Action': ['iam:PassRole', 'iam:CreateRole', 'iam:AttachRolePolicy'],
            'Resource': '*',
        }
    ]),
    _policy('MockMissingMfaPolicy', [
        {
            'Sid': 'SensitiveNoMfa', 'Effect': 'Allow',
            'Action': ['iam:CreateUser', 'iam:AttachRolePolicy'],
            'Resource': '*',
        }
    ]),
    _policy('MockNotActionPolicy', [
        {
            'Sid': 'NotActionAllow', 'Effect': 'Allow',
            'NotAction': ['iam:DeleteUser'],
            'Resource': '*',
        }
    ]),
    _policy('MockCleanScopedPolicy', [
        {
            'Sid': 'ScopedReadOnly', 'Effect': 'Allow',
            'Action': ['s3:GetObject'],
            'Resource': 'arn:aws:s3:::example-bucket/*',
            'Condition': {'Bool': {'aws:MultiFactorAuthPresent': 'true'}},
        }
    ]),
]

MOCK_CREDENTIALS = [
    {
        'user': 'mock-svc-account',
        'arn': 'arn:aws:iam::123456789012:user/mock-svc-account',
        'password_enabled': 'false',
        'access_key_1_active': 'true',
        'access_key_1_last_used_date': '2025-01-01T00:00:00+00:00',
    },
    {
        'user': 'mock-unused-key-account',
        'arn': 'arn:aws:iam::123456789012:user/mock-unused-key-account',
        'password_enabled': 'false',
        'access_key_1_active': 'true',
        'access_key_1_last_used_date': 'N/A',
    },
    {
        'user': 'mock-active-account',
        'arn': 'arn:aws:iam::123456789012:user/mock-active-account',
        'password_enabled': 'true',
        'access_key_1_active': 'false',
    },
]


def generate():
    result = {
        'policies': MOCK_POLICIES,
        'credentials': MOCK_CREDENTIALS,
        'scan_time': datetime.now(timezone.utc).isoformat(),
    }
    with open(OUTPUT_PATH, 'w') as f:
        json.dump(result, f, indent=2)
    print(f'Wrote {len(MOCK_POLICIES)} mock policies to {OUTPUT_PATH}')
    return result


if __name__ == '__main__':
    generate()
