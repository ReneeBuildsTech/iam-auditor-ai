"""
test_metrics.py — Validates metrics/metrics.py: recording functions update
the right series, push_metrics() is genuinely best-effort (no-op when
unconfigured, never raises on a push failure), and reporter.py's
publish_critical_alerts() correctly records a success metric without
requiring a real SNS call.

Counters/Gauges are created once at import time on prometheus_client's
process-global default registry, so tests read deltas (before/after), not
absolute values — other tests in the same process may have already
incremented the same series.
"""

import os
import sys
from unittest.mock import patch, MagicMock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from metrics import metrics


def _counter_value(counter, **labels):
    return counter.labels(**labels)._value.get() if labels else counter._value.get()


def test_record_scan_run_success_updates_all_series():
    before_runs = _counter_value(metrics.SCAN_RUNS, status="success")
    before_flagged = _counter_value(metrics.FLAGGED_ITEMS, finding_type="policy", severity="CRITICAL")
    before_rule = _counter_value(metrics.RULE_OCCURRENCES, rule_id="WILDCARD_ACTION")

    enriched = [
        {
            "FindingType": "policy",
            "Severity": "CRITICAL",
            "Findings": [{"id": "WILDCARD_ACTION"}, {"id": "PRIVILEGE_ESCALATION_PATH"}],
        },
        {
            "FindingType": "credential",
            "Severity": "MEDIUM",
            "Findings": [{"id": "CREDENTIALS_NEVER_USED"}],
        },
    ]
    metrics.record_scan_run("success", 2.5, enriched)

    assert _counter_value(metrics.SCAN_RUNS, status="success") == before_runs + 1
    assert _counter_value(metrics.FLAGGED_ITEMS, finding_type="policy", severity="CRITICAL") == before_flagged + 1
    assert _counter_value(metrics.RULE_OCCURRENCES, rule_id="WILDCARD_ACTION") == before_rule + 1
    assert abs(metrics.SCAN_LAST_SUCCESS._value.get() - _now()) < 5


def test_record_scan_run_failure_does_not_touch_findings_or_gauge():
    metrics.SCAN_LAST_SUCCESS.set(12345.0)
    before_failures = _counter_value(metrics.SCAN_RUNS, status="failure")

    metrics.record_scan_run("failure", 0.5, [])

    assert _counter_value(metrics.SCAN_RUNS, status="failure") == before_failures + 1
    # A failed run must not advance the "last success" staleness signal
    assert metrics.SCAN_LAST_SUCCESS._value.get() == 12345.0


def test_record_critical_alert_published_increments():
    before = _counter_value(metrics.CRITICAL_ALERTS_PUBLISHED)
    metrics.record_critical_alert_published()
    after = _counter_value(metrics.CRITICAL_ALERTS_PUBLISHED)
    assert after == before + 1


def test_push_metrics_is_noop_without_pushgateway_url():
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("PUSHGATEWAY_URL", None)
        with patch("metrics.metrics.push_to_gateway") as mock_push:
            metrics.push_metrics("iam_auditor_scan")
            mock_push.assert_not_called()


def test_push_metrics_calls_push_to_gateway_when_configured():
    with patch.dict(os.environ, {"PUSHGATEWAY_URL": "http://fake-pushgateway:9091"}):
        with patch("metrics.metrics.push_to_gateway") as mock_push:
            metrics.push_metrics("iam_auditor_scan")
            mock_push.assert_called_once()
            _, kwargs = mock_push.call_args
            assert kwargs["job"] == "iam_auditor_scan"


def test_push_metrics_never_raises_on_failure():
    # A metrics outage must never fail the run it's describing.
    with patch.dict(os.environ, {"PUSHGATEWAY_URL": "http://fake-pushgateway:9091"}):
        with patch("metrics.metrics.push_to_gateway", side_effect=Exception("connection refused")):
            metrics.push_metrics("iam_auditor_scan")  # must not raise


# --- reporter.py's publish_critical_alerts(), safely mocked ---------------
#
# publish_critical_alerts() constructs a real boto3 SNS client and calls
# sns.publish() whenever SNS_TOPIC_ARN is a real (non-placeholder) value
# and at least one finding has RiskScore >= 100 — calling it unmocked with
# real env config would send a real SNS message, so this mocks boto3.client
# the same way tests/test_risk_scorer.py-adjacent MIG tests mock AWS calls.

def test_publish_critical_alerts_records_metric_on_success():
    from reporter.reporter import publish_critical_alerts

    before = _counter_value(metrics.CRITICAL_ALERTS_PUBLISHED)
    findings = [{"PolicyName": "TestPolicy", "RiskScore": 100, "ai_summary": "", "ai_attack": "", "ai_remediation": []}]

    with patch.dict(os.environ, {"SNS_TOPIC_ARN": "arn:aws:sns:us-east-1:123456789012:real-topic"}), \
         patch("reporter.reporter.boto3.client") as mock_boto_client:
        mock_sns = MagicMock()
        mock_boto_client.return_value = mock_sns

        publish_critical_alerts(findings)

        mock_sns.publish.assert_called_once()
        after = _counter_value(metrics.CRITICAL_ALERTS_PUBLISHED)
        assert after == before + 1


def test_publish_critical_alerts_skips_when_no_critical_findings():
    from reporter.reporter import publish_critical_alerts

    before = _counter_value(metrics.CRITICAL_ALERTS_PUBLISHED)
    findings = [{"PolicyName": "LowRisk", "RiskScore": 50}]

    with patch.dict(os.environ, {"SNS_TOPIC_ARN": "arn:aws:sns:us-east-1:123456789012:real-topic"}), \
         patch("reporter.reporter.boto3.client") as mock_boto_client:
        mock_sns = MagicMock()
        mock_boto_client.return_value = mock_sns

        publish_critical_alerts(findings)

        mock_sns.publish.assert_not_called()
        assert _counter_value(metrics.CRITICAL_ALERTS_PUBLISHED) == before


def _now():
    import time
    return time.time()
