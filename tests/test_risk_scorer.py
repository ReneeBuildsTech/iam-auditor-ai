"""
Unit tests for scorer/risk_scorer.py — the deterministic, side-effect-free
core of the pipeline (no AWS calls), so it's the natural place for real
unit coverage rather than integration tests requiring live credentials.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scorer.risk_scorer import score_policy, score_all, score_credentials, _severity_band


def _policy(name, statements):
    return {
        'PolicyName': name,
        'PolicyArn': f'arn:aws:iam::123456789012:policy/{name}',
        'Document': {'Version': '2012-10-17', 'Statement': statements},
    }


def test_wildcard_action_flagged_critical():
    policy = _policy('FullAdmin', [
        {'Effect': 'Allow', 'Action': '*', 'Resource': '*'}
    ])
    result = score_policy(policy)
    rule_ids = [f['id'] for f in result['Findings']]
    assert 'WILDCARD_ACTION' in rule_ids
    assert result['RiskScore'] >= 100
    assert result['Severity'] == 'CRITICAL'


def test_wildcard_resource_without_wildcard_action_flagged_high():
    policy = _policy('S3Broad', [
        {'Effect': 'Allow', 'Action': ['s3:GetObject'], 'Resource': '*'}
    ])
    result = score_policy(policy)
    rule_ids = [f['id'] for f in result['Findings']]
    assert 'WILDCARD_RESOURCE' in rule_ids
    assert 'WILDCARD_ACTION' not in rule_ids


def test_privilege_escalation_requires_passrole_and_create():
    # PassRole alone is not escalation without a Create/Attach action
    policy = _policy('PassRoleOnly', [
        {'Effect': 'Allow', 'Action': ['iam:PassRole'], 'Resource': '*'}
    ])
    result = score_policy(policy)
    rule_ids = [f['id'] for f in result['Findings']]
    assert 'PRIVILEGE_ESCALATION_PATH' not in rule_ids

    # PassRole + CreateRole together is the real escalation path
    policy = _policy('EscalationPath', [
        {'Effect': 'Allow', 'Action': ['iam:PassRole', 'iam:CreateRole'], 'Resource': '*'}
    ])
    result = score_policy(policy)
    rule_ids = [f['id'] for f in result['Findings']]
    assert 'PRIVILEGE_ESCALATION_PATH' in rule_ids


def test_sensitive_action_without_mfa_condition_flagged():
    policy = _policy('SensitiveNoMfa', [
        {'Effect': 'Allow', 'Action': ['iam:CreateUser'], 'Resource': '*'}
    ])
    result = score_policy(policy)
    rule_ids = [f['id'] for f in result['Findings']]
    assert 'MISSING_MFA_CONDITION' in rule_ids


def test_sensitive_action_with_mfa_condition_not_flagged():
    policy = _policy('SensitiveWithMfa', [
        {
            'Effect': 'Allow', 'Action': ['iam:CreateUser'], 'Resource': '*',
            'Condition': {'Bool': {'aws:MultiFactorAuthPresent': 'true'}},
        }
    ])
    result = score_policy(policy)
    rule_ids = [f['id'] for f in result['Findings']]
    assert 'MISSING_MFA_CONDITION' not in rule_ids


def test_not_action_allow_flagged():
    policy = _policy('NotActionAllow', [
        {'Effect': 'Allow', 'NotAction': ['iam:DeleteUser'], 'Resource': '*'}
    ])
    result = score_policy(policy)
    rule_ids = [f['id'] for f in result['Findings']]
    assert 'NOT_ACTION_ALLOW' in rule_ids


def test_deny_effect_statements_not_scored():
    policy = _policy('DenyAll', [
        {'Effect': 'Deny', 'Action': '*', 'Resource': '*'}
    ])
    result = score_policy(policy)
    assert result['Findings'] == []
    assert result['RiskScore'] == 0
    assert result['Severity'] == 'LOW'


def test_clean_scoped_policy_produces_no_findings():
    policy = _policy('CleanScoped', [
        {
            'Effect': 'Allow', 'Action': ['s3:GetObject'],
            'Resource': 'arn:aws:s3:::example-bucket/*',
        }
    ])
    result = score_policy(policy)
    assert result['Findings'] == []
    assert result['RiskScore'] == 0


def test_score_all_filters_out_unflagged_policies():
    scan_result = {
        'policies': [
            _policy('Risky', [{'Effect': 'Allow', 'Action': '*', 'Resource': '*'}]),
            _policy('Clean', [{'Effect': 'Allow', 'Action': ['s3:GetObject'], 'Resource': 'arn:aws:s3:::b/*'}]),
        ]
    }
    scored = score_all(scan_result)
    names = [s['PolicyName'] for s in scored]
    assert 'Risky' in names
    assert 'Clean' not in names


def test_score_all_sorts_by_risk_score_descending():
    scan_result = {
        'policies': [
            _policy('LowerRisk', [{'Effect': 'Allow', 'Action': ['s3:GetObject'], 'Resource': '*'}]),
            _policy('HigherRisk', [{'Effect': 'Allow', 'Action': '*', 'Resource': '*'}]),
        ]
    }
    scored = score_all(scan_result)
    assert scored[0]['PolicyName'] == 'HigherRisk'
    assert scored[0]['RiskScore'] >= scored[1]['RiskScore']


def test_severity_band_boundaries():
    assert _severity_band(100) == 'CRITICAL'
    assert _severity_band(99) == 'HIGH'
    assert _severity_band(75) == 'HIGH'
    assert _severity_band(74) == 'MEDIUM'
    assert _severity_band(50) == 'MEDIUM'
    assert _severity_band(49) == 'LOW'
    assert _severity_band(0) == 'LOW'


def test_score_credentials_flags_never_used_active_key():
    creds = [{
        'user': 'never-used-user', 'arn': 'arn:aws:iam::123456789012:user/never-used-user',
        'access_key_1_active': 'true', 'access_key_1_last_used_date': 'N/A',
    }]
    scored = score_credentials(creds)
    assert len(scored) == 1
    assert scored[0]['FindingType'] == 'credential'
    assert [f['id'] for f in scored[0]['Findings']] == ['CREDENTIALS_NEVER_USED']


def test_score_credentials_flags_stale_key():
    from datetime import datetime, timezone, timedelta
    stale_date = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
    creds = [{
        'user': 'stale-user', 'arn': 'arn:aws:iam::123456789012:user/stale-user',
        'access_key_1_active': 'true', 'access_key_1_last_used_date': stale_date,
    }]
    scored = score_credentials(creds)
    assert len(scored) == 1
    assert [f['id'] for f in scored[0]['Findings']] == ['CREDENTIALS_UNUSED_90_DAYS']


def test_score_credentials_ignores_inactive_keys():
    creds = [{
        'user': 'inactive-user', 'arn': 'arn:aws:iam::123456789012:user/inactive-user',
        'access_key_1_active': 'false',
    }]
    assert score_credentials(creds) == []


def test_score_credentials_ignores_recently_used_key():
    from datetime import datetime, timezone, timedelta
    recent_date = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
    creds = [{
        'user': 'active-user', 'arn': 'arn:aws:iam::123456789012:user/active-user',
        'access_key_1_active': 'true', 'access_key_1_last_used_date': recent_date,
    }]
    assert score_credentials(creds) == []


def test_statement_dict_not_list_is_normalized():
    # AWS allows a single Statement object instead of a list — must not crash
    policy = _policy('SingleStatement', {'Effect': 'Allow', 'Action': '*', 'Resource': '*'})
    policy['Document']['Statement'] = {'Effect': 'Allow', 'Action': '*', 'Resource': '*'}
    result = score_policy(policy)
    rule_ids = [f['id'] for f in result['Findings']]
    assert 'WILDCARD_ACTION' in rule_ids
