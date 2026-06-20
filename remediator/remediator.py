import json
import copy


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
