"""
Unit tests for remediator/remediator.py's azure_rbac remediation path
(ITDR Wave Sub-wave 2, JIT/time-bound access) — same deterministic,
side-effect-free posture as the other scorer/remediator tests (no network
calls, everything here is a simulated Azure PIM API call shape, not a
real one; see remediate_stale_role_assignment()'s own docstring for why).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from remediator.remediator import (
    remediate_policy,
    remediate_azure_rbac,
    remediate_stale_role_assignment,
)


def _stale_assignment(days_unused=150):
    return {
        'PolicyName': 'Owner @ /subscriptions/x/resourceGroups/legacy-rg',
        'PolicyArn': '/subscriptions/x/resourceGroups/legacy-rg/providers/Microsoft.Authorization/roleAssignments/case8',
        'RiskScore': 50,
        'Severity': 'MEDIUM',
        'FindingType': 'azure_rbac',
        'Findings': [{
            'id': 'STALE_ROLE_ASSIGNMENT_90_DAYS',
            'severity': 'MEDIUM',
            'score': 50,
            'detail': f'Principal bbbbbbbb-0000 (Owner) has no sign-in activity in {days_unused} days',
        }],
        'Document': {
            'id': '/subscriptions/x/resourceGroups/legacy-rg/providers/Microsoft.Authorization/roleAssignments/case8',
            'principalId': 'bbbbbbbb-0000-0000-0000-000000000004',
            'principalType': 'User',
            'roleName': 'Owner',
            'roleDefinitionId': '/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635',
            'scope': '/subscriptions/x/resourceGroups/legacy-rg',
        },
    }


def _non_stale_assignment():
    # Only OVERLY_BROAD_ASSIGNMENT_SCOPE fired — no STALE rule.
    item = _stale_assignment()
    item['Findings'] = [{
        'id': 'OVERLY_BROAD_ASSIGNMENT_SCOPE',
        'severity': 'HIGH',
        'score': 75,
        'detail': 'Privileged role assigned at subscription scope',
    }]
    return item


# --- remediate_stale_role_assignment(): the real remediation shape --------

def test_remediate_stale_role_assignment_is_not_a_binary_flag():
    result = remediate_stale_role_assignment(_stale_assignment())
    assert 'remediated' not in result  # deliberately not MIG's binary model
    assert result['RemediationType'] == 'simulated_pim_eligible_conversion'


def test_remediate_stale_role_assignment_simulated_api_calls_grounded_in_real_pim_api():
    result = remediate_stale_role_assignment(_stale_assignment())
    calls = result['SimulatedApiCalls']
    assert len(calls) == 2

    delete_call = calls[0]
    assert delete_call['method'] == 'DELETE'
    assert '/subscriptions/x/resourceGroups/legacy-rg/providers/Microsoft.Authorization/roleAssignments/case8' in delete_call['url']

    put_call = calls[1]
    assert put_call['method'] == 'PUT'
    assert 'roleEligibilityScheduleRequests' in put_call['url']
    assert put_call['body']['properties']['principalId'] == 'bbbbbbbb-0000-0000-0000-000000000004'
    assert put_call['body']['properties']['roleDefinitionId'] == '/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635'
    assert put_call['body']['properties']['requestType'] == 'AdminAssign'


def test_remediate_stale_role_assignment_notes_simulation_not_live():
    result = remediate_stale_role_assignment(_stale_assignment())
    assert 'SIMULATED' in result['Note']
    assert 'ADR-006' in result['Note']


def test_remediate_stale_role_assignment_justification_cites_real_staleness_detail():
    result = remediate_stale_role_assignment(_stale_assignment(days_unused=203))
    assert '203 days' in result['Justification']


# --- remediate_azure_rbac(): dispatch by rule, no fabricated coverage -----

def test_remediate_azure_rbac_dispatches_stale_to_pim_conversion():
    result = remediate_azure_rbac(_stale_assignment())
    assert result['RemediationType'] == 'simulated_pim_eligible_conversion'


def test_remediate_azure_rbac_other_rules_get_honest_placeholder_not_fabricated_fix():
    result = remediate_azure_rbac(_non_stale_assignment())
    assert 'RemediationType' not in result
    assert 'manual review required' in result['Changes'][0].lower()


# --- The landmine, demonstrated concretely, not just asserted -------------

def test_remediate_policy_would_have_silently_mishandled_azure_rbac_shape():
    # This is the bug the routing branch in cron_runner.py exists to avoid
    # ever hitting: remediate_policy() doesn't crash on an azure_rbac
    # Document (no 'Statement' key) — it silently returns Changes: [],
    # implying "nothing to fix" even for a real finding. Proven here
    # directly against remediate_policy(), not inferred.
    stale = _stale_assignment()
    result = remediate_policy(stale)
    assert result['Changes'] == []  # the silent-mishandling behavior
    assert 'RemediatedDocument' in result
    assert result['RemediatedDocument'].get('Statement') == []  # a spurious key that was never in the real Document

    # The dispatcher this project actually uses gives a real answer instead:
    correct_result = remediate_azure_rbac(stale)
    assert correct_result['RemediationType'] == 'simulated_pim_eligible_conversion'
