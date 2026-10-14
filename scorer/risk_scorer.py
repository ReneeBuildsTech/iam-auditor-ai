import logging
from datetime import datetime, timezone

log = logging.getLogger(__name__)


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

# --- azure_rbac (ITDR Wave Sub-wave 2) ---------------------------------
#
# FIXTURE-BASED SIMULATION, not live-equivalent — same posture as
# multicloud-identity-governance's GCP_SA_KEY_SPRAWL finding, and for the
# same class of reason: ADR-006 in that repo documents a genuine 6-day
# blocked attempt to create a usable Azure/Entra tenant (undocumented
# Microsoft licensing/fraud-detection/business-presence gates), so there
# is no reachable Azure tenant anywhere in this portfolio to build a live
# client against. This was a deliberate decision, not a shortcut — re-
# litigating tenant access was explicitly declined when this was scoped.
# score_azure_role_definitions()/score_azure_role_assignments() are pure
# functions with zero network calls, scored against
# fixtures/azure_role_definitions_fixture.json,
# fixtures/azure_role_assignments_fixture.json, and
# fixtures/azure_signin_activity_fixture.json — all three shaped like real
# ARM/Graph API responses, not simplified stand-ins.
AZURE_ROLE_DEFINITION_RULES = [
    {
        'id':       'ROLE_ASSIGNMENT_ESCALATION_PATH',
        'severity': 'CRITICAL',
        'score':    100,
        'control':  'NIST SP 800-53 AC-6(1) / MITRE ATT&CK T1548 (Cloud Privilege Escalation)',
        'detail':   'Custom role grants Microsoft.Authorization/roleAssignments/write — holder can assign any role, including Owner, to any principal at any scope they control'
    },
    {
        'id':       'CUSTOM_ROLE_WILDCARD_ACTION',
        'severity': 'CRITICAL',
        'score':    100,
        'control':  'CIS Azure Foundations Benchmark 1.22 / NIST SP 800-53 AC-6',
        'detail':   "Custom role definition includes actions: ['*'] — clones built-in Owner's power without Owner's audit visibility/safeguards"
    },
    {
        'id':       'CUSTOM_ROLE_NOTACTIONS_OVERBROAD',
        'severity': 'HIGH',
        'score':    75,
        'control':  'Microsoft custom role best practices / NIST SP 800-53 AC-3',
        'detail':   "Custom role combines actions: ['*'] with a narrow notActions exclusion — grants nearly everything except a short list"
    },
]

AZURE_ROLE_ASSIGNMENT_RULES = {
    'EXTERNAL_GUEST_PRIVILEGED_ROLE': {
        'id':       'EXTERNAL_GUEST_PRIVILEGED_ROLE',
        # Deliberate judgment call, not the WILDCARD_RESOURCE-tier default
        # (HIGH) an AWS-style direct analog would suggest: Owner grants
        # Microsoft.Authorization/roleAssignments/write, so a guest holding
        # Owner already possesses the same escalation mechanism that earns
        # ROLE_ASSIGNMENT_ESCALATION_PATH its CRITICAL rating — combined
        # with being an external-tenant principal, this compounds two risk
        # factors none of the other CRITICAL rules stack.
        'severity': 'CRITICAL',
        'score':    100,
        'control':  'Microsoft Defender for Cloud — external accounts with owner permissions / NIST SP 800-53 AC-2(3)',
        'detail':   'Guest (external-tenant) principal holds a role that can disable the security policies/alerts that would otherwise flag this'
    },
    'OVERLY_BROAD_ASSIGNMENT_SCOPE': {
        'id':       'OVERLY_BROAD_ASSIGNMENT_SCOPE',
        'severity': 'HIGH',
        'score':    75,
        'control':  'CIS Azure Foundations Benchmark 1.23 / NIST SP 800-53 AC-6',
        'detail':   'Privileged role assigned at subscription or management-group scope rather than resource-group/resource scope'
    },
    'STALE_ROLE_ASSIGNMENT_90_DAYS': {
        'id':       'STALE_ROLE_ASSIGNMENT_90_DAYS',
        'severity': 'MEDIUM',
        'score':    50,
        # 90 days isn't an arbitrary choice mirroring CREDENTIALS_UNUSED_90_DAYS
        # for symmetry alone — it's Microsoft Defender for Cloud's own actual
        # current CIEM inactive-identity lookback window.
        'control':  'PCI DSS Req 8.2.6 / NIST SP 800-53 AC-2(3)',
    },
}

# Built-in roles that grant Microsoft.Authorization/roleAssignments/write —
# expected to have it (that's the role's whole purpose); the real risk is
# WHO holds these roles (score_azure_role_assignments()'s job), not that
# the built-in definitions exist. Custom roles quietly granting the same
# power are the actual finding (ROLE_ASSIGNMENT_ESCALATION_PATH, gated to
# roleType == 'CustomRole' below).
PRIVILEGED_ROLES_FOR_SCOPE_CHECK = {'Owner', 'Contributor', 'User Access Administrator'}
PRIVILEGED_ROLES_FOR_GUEST_CHECK = {'Owner', 'User Access Administrator'}
ESCALATION_ACTIONS = {
    'microsoft.authorization/roleassignments/write',
    'microsoft.authorization/*',
}


def score_azure_role_definitions(role_definitions: list[dict]) -> list[dict]:
    """
    Scores Azure RBAC role *definitions* — mirrors score_policy()'s shape
    (one document in, findings out), but only ever evaluates
    roleType == 'CustomRole'. Built-in roles (including Owner, which
    legitimately has actions: ['*']) are never flagged here — a built-in
    having its documented permissions isn't a misconfiguration; a custom
    role secretly cloning them is.
    """
    scored = []
    for role in role_definitions:
        if role.get('roleType') != 'CustomRole':
            continue

        findings = []
        permissions = role.get('permissions') or [{}]
        perm = permissions[0]
        actions = [a.lower() for a in perm.get('actions', [])]
        not_actions = perm.get('notActions', [])

        if any(a in ESCALATION_ACTIONS for a in actions):
            findings.append({**AZURE_ROLE_DEFINITION_RULES[0]})

        if '*' in actions:
            findings.append({**AZURE_ROLE_DEFINITION_RULES[1]})
            if not_actions:
                findings.append({**AZURE_ROLE_DEFINITION_RULES[2]})

        if not findings:
            continue

        risk_score = sum(f['score'] for f in findings)
        scored.append({
            'PolicyName':  role.get('roleName', 'unknown'),
            'PolicyArn':   role.get('id', ''),
            'RiskScore':   risk_score,
            'Severity':    _severity_band(risk_score),
            'Findings':    findings,
            'Document':    role,
            'FindingType': 'azure_rbac',
        })

    return sorted(scored, key=lambda x: x['RiskScore'], reverse=True)


def _is_broad_scope(scope: str) -> bool:
    """Subscription- or management-group-level, not resource-group/resource-scoped."""
    if scope.startswith('/providers/Microsoft.Management/managementGroups/'):
        return True
    if scope.startswith('/subscriptions/') and 'resourceGroups' not in scope:
        return True
    return False


def _build_signin_lookup(signin_activity: dict) -> dict:
    """
    signin_activity is shaped like a real Microsoft Graph response
    (GET /users?$select=id,signInActivity — see
    fixtures/azure_signin_activity_fixture.json), not pre-normalized —
    same posture as score_credentials() taking the raw-ish credential
    report CSV rows directly rather than a cleaned-up shape.
    """
    lookup = {}
    for user in signin_activity.get('value', []):
        activity = user.get('signInActivity') or {}
        last_signin = activity.get('lastSignInDateTime')
        if last_signin:
            lookup[user['id']] = last_signin
    return lookup


def score_azure_role_assignments(role_assignments: list[dict], signin_activity: dict = None) -> list[dict]:
    """
    Scores Azure RBAC role *assignments* — mirrors score_credentials()'s
    shape (a list of source-system rows in, findings out). signin_activity
    is optional (defaults to no staleness data) so callers that only care
    about the guest/scope rules don't need to supply it.
    """
    signin_lookup = _build_signin_lookup(signin_activity or {})
    scored = []

    for assignment in role_assignments:
        findings = []
        role_name = assignment.get('roleName', '')
        scope = assignment.get('scope', '')
        principal_id = assignment.get('principalId', '')

        if role_name in PRIVILEGED_ROLES_FOR_GUEST_CHECK and assignment.get('principalUserType') == 'Guest':
            findings.append({**AZURE_ROLE_ASSIGNMENT_RULES['EXTERNAL_GUEST_PRIVILEGED_ROLE']})

        if role_name in PRIVILEGED_ROLES_FOR_SCOPE_CHECK and _is_broad_scope(scope):
            findings.append({**AZURE_ROLE_ASSIGNMENT_RULES['OVERLY_BROAD_ASSIGNMENT_SCOPE']})

        last_signin = signin_lookup.get(principal_id)
        if last_signin:
            last_signin_dt = datetime.fromisoformat(last_signin.replace('Z', '+00:00'))
            days_unused = (datetime.now(timezone.utc) - last_signin_dt).days
            if days_unused >= 90:
                f = {**AZURE_ROLE_ASSIGNMENT_RULES['STALE_ROLE_ASSIGNMENT_90_DAYS']}
                f['detail'] = f'Principal {principal_id} ({role_name}) has no sign-in activity in {days_unused} days'
                findings.append(f)

        if not findings:
            continue

        risk_score = sum(f['score'] for f in findings)
        scored.append({
            'PolicyName':  f'{role_name} @ {scope}',
            'PolicyArn':   assignment.get('id', ''),
            'RiskScore':   risk_score,
            'Severity':    _severity_band(risk_score),
            'Findings':    findings,
            'Document':    assignment,
            'FindingType': 'azure_rbac',
        })

    return sorted(scored, key=lambda x: x['RiskScore'], reverse=True)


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


def _resource_has_broad_wildcard(resource: list) -> bool:
    """
    True if any resource ARN's identifier segment (everything before the
    first '/') contains a wildcard character.

    Fixes a real gap (ITDR Wave Sub-wave 2 FP/FN testing): the previous
    check was `'*' in resource`, exact list-element membership — it only
    matched a resource entry that was the bare string '*', so
    'arn:aws:s3:::company-data-*/*' (a prefix-wildcarded bucket name,
    matching an open-ended set of buckets) silently passed as clean.

    Deliberately does NOT flag a wildcard confined to the trailing path/
    object-key segment of an otherwise fully-named resource —
    'arn:aws:s3:::example-bucket/*' (all objects in one specific, named
    bucket) is a common, narrow, legitimate pattern and must stay
    unflagged; splitting on the first '/' is what keeps that case clean
    while still catching a wildcard in the bucket-name/resource-id
    segment itself.
    """
    for r in resource:
        identifier_segment = r.split('/', 1)[0]
        if '*' in identifier_segment or '?' in identifier_segment:
            return True
    return False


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

        elif _resource_has_broad_wildcard(resource) and '*' not in actions:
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
                # Fixes a real gap (ITDR Wave Sub-wave 2 FP/FN testing): an
                # unparseable last_used_date on an ACTIVE key was silently
                # skipped entirely — no finding, no log line, nothing. An
                # active key with an unparseable usage date is an unknown
                # state worth surfacing, not silence. Logs rather than
                # inventing a new finding type/severity for what may just
                # be a rare credential-report data-quality anomaly — a
                # deliberately minimal fix, not new scoring semantics.
                log.warning(
                    f"Unparseable access_key_{key_num}_last_used_date "
                    f"{last_used!r} for user {username} — cannot evaluate "
                    f"staleness for this key"
                )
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
