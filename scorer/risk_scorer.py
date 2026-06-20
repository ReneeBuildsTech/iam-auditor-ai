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

    return {
        'PolicyName': policy['PolicyName'],
        'PolicyArn':  policy.get('PolicyArn', ''),
        'RiskScore':  sum(f['score'] for f in findings),
        'Findings':   findings,
        'Document':   doc
    }


def score_all(scan_result):
    scored  = [score_policy(p) for p in scan_result.get('policies', [])]
    flagged = [s for s in scored if s['Findings']]
    return sorted(flagged, key=lambda x: x['RiskScore'], reverse=True)
