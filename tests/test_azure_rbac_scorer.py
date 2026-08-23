"""
Unit tests for scorer/risk_scorer.py's azure_rbac category
(score_azure_role_definitions / score_azure_role_assignments) — same
deterministic, side-effect-free posture as test_risk_scorer.py (no network
calls, nothing to mock).

FIXTURE-BASED, not live-equivalent — see risk_scorer.py's azure_rbac
section header and ITDR_WAVE_BUILD_LOG.md for why (ADR-006 in
multicloud-identity-governance: no reachable Azure tenant exists anywhere
in this portfolio). fixtures/azure_role_definitions_fixture.json,
fixtures/azure_role_assignments_fixture.json, and
fixtures/azure_signin_activity_fixture.json are shaped like real ARM/Graph
API responses and each entry is a deliberate known-good or known-bad case
(see each entry's own "_comment" field) — these tests turn those
annotations into real assertions rather than leaving them as comments
nobody verifies.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scorer.risk_scorer import (
    score_azure_role_definitions,
    score_azure_role_assignments,
    _severity_band,
)

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "..", "fixtures")


def _load_fixture(filename):
    with open(os.path.join(FIXTURES_DIR, filename)) as f:
        return json.load(f)


def _findings_by_role_name(scored, role_name):
    matches = [s for s in scored if s["PolicyName"] == role_name]
    assert len(matches) == 1, f"expected exactly one scored item for {role_name!r}, got {len(matches)}"
    return [f["id"] for f in matches[0]["Findings"]]


# --- score_azure_role_definitions(), against the real fixture --------------

def test_builtin_owner_role_is_never_flagged():
    # Known-good: Owner itself has actions: ['*'] but roleType: BuiltInRole
    # must gate it out — this is the single most important negative case,
    # since a false positive here would mean every subscription's built-in
    # Owner role gets flagged, which would be useless noise.
    definitions = _load_fixture("azure_role_definitions_fixture.json")
    scored = score_azure_role_definitions(definitions)
    names = [s["PolicyName"] for s in scored]
    assert "Owner" not in names


def test_custom_role_bare_wildcard_flagged():
    definitions = _load_fixture("azure_role_definitions_fixture.json")
    scored = score_azure_role_definitions(definitions)
    rule_ids = _findings_by_role_name(scored, "ShadowAdmin")
    assert rule_ids == ["CUSTOM_ROLE_WILDCARD_ACTION"]


def test_custom_role_wildcard_with_notactions_flags_both_rules():
    definitions = _load_fixture("azure_role_definitions_fixture.json")
    scored = score_azure_role_definitions(definitions)
    rule_ids = _findings_by_role_name(scored, "AlmostEverythingRole")
    assert set(rule_ids) == {"CUSTOM_ROLE_WILDCARD_ACTION", "CUSTOM_ROLE_NOTACTIONS_OVERBROAD"}
    matches = [s for s in scored if s["PolicyName"] == "AlmostEverythingRole"]
    assert matches[0]["RiskScore"] == 175
    assert matches[0]["Severity"] == "CRITICAL"


def test_custom_role_escalation_action_flagged_without_wildcard_rules():
    definitions = _load_fixture("azure_role_definitions_fixture.json")
    scored = score_azure_role_definitions(definitions)
    rule_ids = _findings_by_role_name(scored, "DeploymentPipelineRole")
    assert rule_ids == ["ROLE_ASSIGNMENT_ESCALATION_PATH"]


def test_custom_role_narrowly_scoped_produces_no_findings():
    definitions = _load_fixture("azure_role_definitions_fixture.json")
    scored = score_azure_role_definitions(definitions)
    names = [s["PolicyName"] for s in scored]
    assert "StorageReaderRole" not in names


def test_score_azure_role_definitions_sorts_by_risk_score_descending():
    definitions = _load_fixture("azure_role_definitions_fixture.json")
    scored = score_azure_role_definitions(definitions)
    assert scored[0]["PolicyName"] == "AlmostEverythingRole"  # 175, highest
    for i in range(len(scored) - 1):
        assert scored[i]["RiskScore"] >= scored[i + 1]["RiskScore"]


# --- score_azure_role_assignments(), against the real fixtures -------------

def test_guest_owner_at_subscription_scope_flags_both_rules():
    assignments = _load_fixture("azure_role_assignments_fixture.json")
    scored = score_azure_role_assignments(assignments)
    matches = [s for s in scored if s["PolicyArn"].endswith("cccccccc-0000-0000-0000-000000000001")]
    assert len(matches) == 1
    rule_ids = [f["id"] for f in matches[0]["Findings"]]
    assert set(rule_ids) == {"EXTERNAL_GUEST_PRIVILEGED_ROLE", "OVERLY_BROAD_ASSIGNMENT_SCOPE"}
    assert matches[0]["RiskScore"] == 175
    assert matches[0]["Severity"] == "CRITICAL"


def test_member_contributor_at_subscription_scope_flags_scope_only():
    assignments = _load_fixture("azure_role_assignments_fixture.json")
    scored = score_azure_role_assignments(assignments)
    matches = [s for s in scored if s["PolicyArn"].endswith("cccccccc-0000-0000-0000-000000000002")]
    assert len(matches) == 1
    rule_ids = [f["id"] for f in matches[0]["Findings"]]
    assert rule_ids == ["OVERLY_BROAD_ASSIGNMENT_SCOPE"]


def test_member_reader_at_resource_group_scope_produces_no_findings():
    assignments = _load_fixture("azure_role_assignments_fixture.json")
    scored = score_azure_role_assignments(assignments)
    matches = [s for s in scored if s["PolicyArn"].endswith("cccccccc-0000-0000-0000-000000000003")]
    assert matches == []


def test_stale_owner_at_resource_group_scope_flags_staleness_only():
    assignments = _load_fixture("azure_role_assignments_fixture.json")
    signin_activity = _load_fixture("azure_signin_activity_fixture.json")
    scored = score_azure_role_assignments(assignments, signin_activity)
    matches = [s for s in scored if s["PolicyArn"].endswith("cccccccc-0000-0000-0000-000000000004")]
    assert len(matches) == 1
    rule_ids = [f["id"] for f in matches[0]["Findings"]]
    assert rule_ids == ["STALE_ROLE_ASSIGNMENT_90_DAYS"]
    assert "days" in matches[0]["Findings"][0]["detail"]


def test_active_owner_at_resource_group_scope_produces_no_findings():
    # Proves the staleness rule doesn't false-positive on active privileged
    # access — same principal/role shape as the stale case above, only the
    # signin-activity fixture entry differs.
    assignments = _load_fixture("azure_role_assignments_fixture.json")
    signin_activity = _load_fixture("azure_signin_activity_fixture.json")
    scored = score_azure_role_assignments(assignments, signin_activity)
    matches = [s for s in scored if s["PolicyArn"].endswith("cccccccc-0000-0000-0000-000000000005")]
    assert matches == []


def test_staleness_rule_not_evaluated_without_signin_activity_argument():
    # signin_activity is optional — callers who only care about the guest/
    # scope rules shouldn't be forced to supply it, and its absence must
    # not raise.
    assignments = _load_fixture("azure_role_assignments_fixture.json")
    scored = score_azure_role_assignments(assignments)
    matches = [s for s in scored if s["PolicyArn"].endswith("cccccccc-0000-0000-0000-000000000004")]
    assert matches == []  # would be flagged if signin_activity were supplied


def test_azure_rbac_findings_share_finding_type_and_severity_scale():
    definitions = _load_fixture("azure_role_definitions_fixture.json")
    assignments = _load_fixture("azure_role_assignments_fixture.json")
    scored = score_azure_role_definitions(definitions) + score_azure_role_assignments(assignments)
    assert scored  # sanity: fixtures actually produced findings
    for item in scored:
        assert item["FindingType"] == "azure_rbac"
        assert item["Severity"] == _severity_band(item["RiskScore"])
