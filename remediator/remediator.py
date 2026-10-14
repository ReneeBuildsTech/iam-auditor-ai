import json
import copy
import uuid
from datetime import datetime, timezone


def remediate_policy(scored_policy: dict) -> dict:
    """Generate a least-privilege replacement for a flagged policy document."""
    original = scored_policy.get('Document', {})
    remediated = copy.deepcopy(original)
    changes = []

    stmts = remediated.get('Statement', [])
    if isinstance(stmts, dict):
        stmts = [stmts]

    clean_stmts = []
    for stmt in stmts:
        actions  = stmt.get('Action', [])
        resource = stmt.get('Resource', [])
        if isinstance(actions, str):  actions  = [actions]
        if isinstance(resource, str): resource = [resource]

        if '*' in actions:
            stmt['Action'] = ['iam:ListUsers', 'iam:ListRoles', 'iam:GetPolicy']
            changes.append('Replaced Action:* with read-only IAM actions — review and scope to actual requirements')

        if '*' in resource and '*' not in actions:
            stmt['Resource'] = [f"arn:aws:iam::ACCOUNT_ID:policy/{scored_policy['PolicyName']}-scoped"]
            changes.append('Replaced Resource:* with scoped ARN placeholder — replace ACCOUNT_ID and refine')

        if 'NotAction' in stmt and stmt.get('Effect') == 'Allow':
            changes.append(f'Removed NotAction/Allow statement — manual review required: {stmt}')
            continue

        clean_stmts.append(stmt)

    remediated['Statement'] = clean_stmts

    return {
        'PolicyName':         scored_policy['PolicyName'],
        'OriginalDocument':   original,
        'RemediatedDocument': remediated,
        'Changes':            changes
    }


# --- azure_rbac remediation (ITDR Wave Sub-wave 2, JIT/time-bound access) --
#
# Deliberately never falls through to remediate_policy() above — that
# function is built entirely around AWS IAM policy-document shapes
# (Document.Statement, Action/Resource/NotAction). An azure_rbac scored
# item's Document is a raw Azure role assignment/definition dict with no
# 'Statement' key at all: remediate_policy() would silently accept it
# (`.get('Statement', [])` defaults to an empty list, no crash) and
# return a Changes: [] result implying "nothing to fix" even for a
# CRITICAL finding — wrong, and silently wrong, not a loud failure. See
# ITDR_WAVE_BUILD_LOG.md's Sub-wave 2 entry for the confirmed reproduction.
#
# scheduler/cron_runner.py routes FindingType == 'azure_rbac' to
# remediate_azure_rbac() below, never to remediate_policy(), even though
# the azure_rbac scan step itself isn't wired into the live pipeline yet
# (fixture-only, no reachable Azure tenant — ADR-006). The routing branch
# exists now so the fallthrough risk is closed structurally, not left as
# a documented-but-still-live landmine for whenever that scan step is
# wired in.

def remediate_stale_role_assignment(scored_assignment: dict) -> dict:
    """
    Generates the SIMULATED Azure PIM API call sequence that would convert
    a stale standing role assignment (STALE_ROLE_ASSIGNMENT_90_DAYS) into
    a PIM-eligible one. No live Azure tenant is reachable from this
    portfolio (ADR-006 in multicloud-identity-governance) — this describes
    the real API calls a live implementation would make, grounded in
    Azure's actual Resource Manager PIM API
    (Microsoft.Authorization/roleEligibilityScheduleRequests), not
    invented. No real API call is made here.

    Deliberately NOT a binary remediated=True/False flag — the model used
    elsewhere (e.g. multicloud-identity-governance's ledger.py
    `remediated` column). This is a state MIGRATION, not a fix-and-done
    action: the underlying access still exists afterward, just converted
    from always-active to activate-on-demand. It doesn't need a flag to
    be recognized as resolved on a future scan, either — a converted
    assignment is no longer a *standing* assignment
    (Microsoft.Authorization/roleAssignments) at all, so
    score_azure_role_assignments() (which only ever scans that
    collection) would simply stop seeing it, structurally, the same way a
    deleted AWS access key stops appearing in a credential report. No
    remediated-flag bookkeeping required for this finding type.
    """
    assignment = scored_assignment.get('Document', {})
    principal_id = assignment.get('principalId', 'unknown')
    role_name = assignment.get('roleName', 'unknown')
    role_definition_id = assignment.get('roleDefinitionId', '')
    scope = assignment.get('scope', '')
    assignment_id = assignment.get('id', '')

    stale_finding = next(
        (f for f in scored_assignment.get('Findings', []) if f['id'] == 'STALE_ROLE_ASSIGNMENT_90_DAYS'),
        {}
    )

    return {
        'PolicyName': scored_assignment.get('PolicyName', 'unknown'),
        'RemediationType': 'simulated_pim_eligible_conversion',
        'Justification': (
            f"{role_name} assignment for principal {principal_id}: "
            f"{stale_finding.get('detail', 'no recent sign-in activity')}. "
            "Converting from a standing (always-active) assignment to a "
            "PIM-eligible one requires self-activation, typically for a "
            "bounded duration, the next time this role is actually needed."
        ),
        'SimulatedApiCalls': [
            {
                'method': 'DELETE',
                'url': f'https://management.azure.com{assignment_id}?api-version=2022-04-01',
                'purpose': 'Remove the standing (always-active) role assignment',
            },
            {
                'method': 'PUT',
                'url': (
                    f'https://management.azure.com{scope}/providers/'
                    f'Microsoft.Authorization/roleEligibilityScheduleRequests/'
                    f'{uuid.uuid4()}?api-version=2020-10-01'
                ),
                'body': {
                    'properties': {
                        'principalId': principal_id,
                        'roleDefinitionId': role_definition_id,
                        'requestType': 'AdminAssign',
                        'scheduleInfo': {
                            'startDateTime': datetime.now(timezone.utc).isoformat(),
                            'expiration': {'type': 'NoExpiration'},
                        },
                        'justification': (
                            'Converted from stale standing assignment '
                            '(ITDR Wave Sub-wave 2 JIT remediation)'
                        ),
                    }
                },
                'purpose': (
                    'Create a PIM eligible-assignment schedule so the '
                    'principal must self-activate (bounded duration, per '
                    'org PIM policy) instead of holding standing access'
                ),
            },
        ],
        'Note': (
            'SIMULATED — no live Azure tenant is reachable from this '
            'portfolio (see ADR-006 in multicloud-identity-governance). '
            'No real API call was made. This describes the exact action a '
            'live implementation would take.'
        ),
    }


def remediate_azure_rbac(scored_item: dict) -> dict:
    """
    Dispatches azure_rbac findings to a remediation function by which
    rule actually fired. Only STALE_ROLE_ASSIGNMENT_90_DAYS has one built
    (ITDR Wave Sub-wave 2's JIT/time-bound access scope) — the other five
    azure_rbac rules (ROLE_ASSIGNMENT_ESCALATION_PATH,
    CUSTOM_ROLE_WILDCARD_ACTION, EXTERNAL_GUEST_PRIVILEGED_ROLE,
    OVERLY_BROAD_ASSIGNMENT_SCOPE, CUSTOM_ROLE_NOTACTIONS_OVERBROAD)
    deliberately get an honest placeholder rather than a fabricated
    remediation nobody asked for — most of them (e.g.
    EXTERNAL_GUEST_PRIVILEGED_ROLE) call for outright removal, not a JIT
    conversion, and building that is future scope, not assumed here.
    """
    rule_ids = {f['id'] for f in scored_item.get('Findings', [])}

    if 'STALE_ROLE_ASSIGNMENT_90_DAYS' in rule_ids:
        return remediate_stale_role_assignment(scored_item)

    return {
        'PolicyName': scored_item.get('PolicyName', 'unknown'),
        'Changes': ['No automated remediation built for this azure_rbac rule yet — manual review required.'],
    }
