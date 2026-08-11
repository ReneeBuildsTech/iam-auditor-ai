from datetime import datetime, timezone


RISK_RULES = [
    {
        'id':       'WILDCARD_ACTION',
        'severity': 'CRITICAL',
        'score':    100,
        'control':  'PCI DSS Req 7.1 / NIST SP 800-53 AC-6',
        'detail':   'Action: * allows full admin access on matched resources'
    },
    {
        'id':       'WILDCARD_RESOURCE',
        'severity': 'HIGH',
        'score':    75,
        'control':  'NIST SP 800-53 AC-6 / CIS AWS 1.16',
        'detail':   'Resource: * grants access to all resources of matched service'
    },
    {
        'id':       'PRIVILEGE_ESCALATION_PATH',
        'severity': 'CRITICAL',
        'score':    100,
        'control':  'NIST SP 800-53 AC-6(1) / PCI DSS Req 7.2',
        'detail':   'iam:PassRole + iam:Create*/Attach* combo enables privilege escalation'
    },
    {
        'id':       'MISSING_MFA_CONDITION',
        'severity': 'HIGH',
        'score':    75,
        'control':  'PCI DSS Req 8.4 / NIST SP 800-53 IA-5',
        'detail':   'Sensitive actions allowed without aws:MultiFactorAuthPresent condition'
    },
    {
        'id':       'NOT_ACTION_ALLOW',
        'severity': 'HIGH',
        'score':    75,
        'control':  'NIST SP 800-53 AC-3 / CIS AWS',
        'detail':   'NotAction with Allow effect grants all actions except listed — often overly permissive'
    },
]

CREDENTIAL_RISK_RULES = {
    'CREDENTIALS_NEVER_USED': {
        'id':       'CREDENTIALS_NEVER_USED',
        'severity': 'MEDIUM',
        'score':    50,
        'control':  'PCI DSS Req 8.2.6 / NIST SP 800-53 AC-2(3)',
    },
    'CREDENTIALS_UNUSED_90_DAYS': {
        'id':       'CREDENTIALS_UNUSED_90_DAYS',
        'severity': 'MEDIUM',
        'score':    50,
        'control':  'PCI DSS Req 8.2.6 / NIST SP 800-53 AC-2(3)',
    },
}

SENSITIVE_ACTIONS = {
    'iam:DeleteUser', 'iam:CreateUser', 'iam:AttachRolePolicy',
    'iam:CreateAccessKey', 's3:DeleteBucket', 'ec2:TerminateInstances'
}

ESCALATION_CREATE = {
    'iam:CreateRole', 'iam:CreateUser', 'iam:AttachRolePolicy',
    'iam:AttachUserPolicy', 'iam:PutRolePolicy', 'iam:PutUserPolicy'
}


def _has_privilege_escalation(actions):
    actions_set = set(a.lower() for a in actions)
    has_passrole = 'iam:passrole' in actions_set or '*' in actions_set
    has_create   = any(a.lower() in {x.lower() for x in ESCALATION_CREATE}
                       for a in actions) or '*' in actions_set
    return has_passrole and has_create


def score_policy(policy):
    findings = []
    doc      = policy.get('Document', {})
    stmts    = doc.get('Statement', [])
    if isinstance(stmts, dict):
        stmts = [stmts]

    for stmt in stmts:
        effect   = stmt.get('Effect', '')
        actions  = stmt.get('Action', [])
        resource = stmt.get('Resource', [])
        condition = stmt.get('Condition', {})

        if isinstance(actions, str):  actions  = [actions]
        if isinstance(resource, str): resource = [resource]

        if effect != 'Allow':
            continue

        if '*' in actions:
            findings.append({**RISK_RULES[0], 'statement': stmt})

        elif '*' in resource and '*' not in actions:
            findings.append({**RISK_RULES[1], 'statement': stmt})

        if _has_privilege_escalation(actions):
            findings.append({**RISK_RULES[2], 'statement': stmt})

        sensitive_used = SENSITIVE_ACTIONS.intersection(set(actions))
        if sensitive_used and 'aws:MultiFactorAuthPresent' not in str(condition):
            f = {**RISK_RULES[3]}
            f['detail'] = f"Actions {list(sensitive_used)} lack MFA condition"
            findings.append(f)

        if 'NotAction' in stmt and effect == 'Allow':
            findings.append({**RISK_RULES[4], 'statement': stmt})

    risk_score = sum(f['score'] for f in findings)

    return {
        'PolicyName':  policy['PolicyName'],
        'PolicyArn':   policy.get('PolicyArn', ''),
        'RiskScore':   risk_score,
        'Severity':    _severity_band(risk_score),
        'Findings':    findings,
        'Document':    doc,
        'FindingType': 'policy',
    }


def _severity_band(risk_score: int) -> str:
    if risk_score >= 100:
        return 'CRITICAL'
    if risk_score >= 75:
        return 'HIGH'
    if risk_score >= 50:
        return 'MEDIUM'
    return 'LOW'


def score_all(scan_result):
    scored  = [score_policy(p) for p in scan_result.get('policies', [])]
    flagged = [s for s in scored if s['Findings']]
    return sorted(flagged, key=lambda x: x['RiskScore'], reverse=True)


def score_credentials(credentials: list) -> list:
    """
    Flags IAM users with active access keys that are stale (unused 90+ days)
    or have never been used. Returns findings in the same shape score_policy()
    returns, so they can flow through the same explain/report pipeline --
    Document is intentionally empty (no policy document to remediate).
    """
    now = datetime.now(timezone.utc)
    scored = []

    for row in credentials:
        username = row.get('user', 'unknown')
        findings = []

        for key_num in ('1', '2'):
            if row.get(f'access_key_{key_num}_active', 'false').lower() != 'true':
                continue

            last_used = row.get(f'access_key_{key_num}_last_used_date', 'N/A')
            if last_used in ('N/A', 'no_information', ''):
                f = {**CREDENTIAL_RISK_RULES['CREDENTIALS_NEVER_USED']}
                f['detail'] = f'Access key {key_num} for {username} has never been used'
                findings.append(f)
                continue

            try:
                last_used_dt = datetime.fromisoformat(last_used.replace('Z', '+00:00'))
            except (ValueError, TypeError):
                continue

            days_unused = (now - last_used_dt).days
            if days_unused >= 90:
                f = {**CREDENTIAL_RISK_RULES['CREDENTIALS_UNUSED_90_DAYS']}
                f['detail'] = f'Access key {key_num} for {username} last used {days_unused} days ago'
                findings.append(f)

        if not findings:
            continue

        risk_score = sum(f['score'] for f in findings)
        scored.append({
            'PolicyName':  f'IAM User: {username} (credential hygiene)',
            'PolicyArn':   row.get('arn', ''),
            'RiskScore':   risk_score,
            'Severity':    _severity_band(risk_score),
            'Findings':    findings,
            'Document':    {},
            'FindingType': 'credential',
        })

    return sorted(scored, key=lambda x: x['RiskScore'], reverse=True)
