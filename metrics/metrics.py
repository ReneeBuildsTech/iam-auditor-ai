"""
metrics.py — Prometheus metrics + best-effort Pushgateway push for
iam-auditor-ai's host-side scan pipeline (ITDR Wave, Sub-wave 1).

scheduler/cron_runner.py runs as a fresh process per invocation (currently
triggered manually or, historically, via a 6h cron cadence — see
ITDR_WAVE_BUILD_LOG.md), not a long-running server — there is nothing for
Prometheus to scrape directly. Metrics are recorded on prometheus_client's
default registry during the run, then pushed once at the end via
push_metrics(), same pattern as MIG's scripts/metrics.py.

push_to_gateway() REPLACES a job's metric group wholesale on each push
rather than accumulating it — every metric below reflects only the most
recent run's outcome, not a running total. See
k8s/prometheus/rules-configmap.yaml for how the alerting rules are shaped
around that.

Every push is best-effort and non-blocking by design: a metrics outage
must never fail the scan run it's describing. push_metrics() catches and
logs, never raises. Callers are expected to wrap their own recording calls
the same way (see scheduler/cron_runner.py and reporter/reporter.py).
"""

import logging
import os

from prometheus_client import Counter, Gauge, Histogram, REGISTRY, push_to_gateway

log = logging.getLogger("metrics")

SCAN_RUNS = Counter(
    "iam_auditor_scan_runs_total", "Scan runs this process recorded, by outcome", ["status"]
)
SCAN_DURATION = Histogram(
    "iam_auditor_scan_duration_seconds", "cron_runner.py main() wall-clock duration"
)
SCAN_LAST_SUCCESS = Gauge(
    "iam_auditor_scan_last_success_timestamp_seconds",
    "Unix timestamp of the last successful scan run — the primary staleness "
    "signal, since a Gauge read directly is unaffected by push-replace semantics.",
)
FLAGGED_ITEMS = Counter(
    "iam_auditor_flagged_items_total",
    "Scored policies/credentials flagged this run, by FindingType and Severity band",
    ["finding_type", "severity"],
)
RULE_OCCURRENCES = Counter(
    "iam_auditor_rule_occurrences_total",
    "Individual risk-rule hits this run, by rule id (scorer/risk_scorer.py's "
    "RISK_RULES/CREDENTIAL_RISK_RULES vocabulary) — one scored item can trigger multiple rules",
    ["rule_id"],
)
# No CRITICAL_ALERT_ERRORS counter — deliberately. reporter.py's
# publish_critical_alerts() has no try/except around sns.publish() (unlike
# MIG's alerting.py::publish_with_deadletter), so a real publish failure
# raises straight out of generate_report() and crashes the whole run
# before any per-alert instrumentation here could execute. Adding a
# try/except there to make that failure mode individually observable would
# be a real resilience change to reporter.py, not just metrics wiring — out
# of scope for this sub-wave (see ITDR_WAVE_BUILD_LOG.md). Today, that
# failure mode is only visible as an overall status="failure" scan run, not
# as a distinguishable "the critical alert specifically failed" signal.
CRITICAL_ALERTS_PUBLISHED = Counter(
    "iam_auditor_critical_alerts_published_total",
    "Critical-finding SNS alerts successfully published this run (reporter.py::publish_critical_alerts)",
)


def record_scan_run(status: str, duration_seconds: float, enriched_findings: list[dict]) -> None:
    """
    status: "success" or "failure". enriched_findings is only meaningful
    when status == "success" — a failed run may have aborted before any
    findings existed, so callers should pass [] on failure.
    """
    SCAN_RUNS.labels(status=status).inc()
    SCAN_DURATION.observe(duration_seconds)
    if status != "success":
        return

    SCAN_LAST_SUCCESS.set_to_current_time()
    for item in enriched_findings:
        FLAGGED_ITEMS.labels(
            finding_type=item.get("FindingType", "unknown"),
            severity=item.get("Severity", "unknown"),
        ).inc()
        for finding in item.get("Findings", []):
            RULE_OCCURRENCES.labels(rule_id=finding.get("id", "unknown")).inc()


def record_critical_alert_published() -> None:
    CRITICAL_ALERTS_PUBLISHED.inc()


def push_metrics(job_name: str) -> None:
    """
    Best-effort push to PUSHGATEWAY_URL. No-op if unset (local dev, tests,
    or any environment without a deployed Pushgateway) — callers never need
    to guard this themselves. Never raises: a metrics outage must not fail
    the scan run it's describing.
    """
    gateway = os.environ.get("PUSHGATEWAY_URL")
    if not gateway:
        return
    try:
        push_to_gateway(gateway, job=job_name, registry=REGISTRY)
        log.info(f"Pushed metrics to Pushgateway at {gateway} (job={job_name})")
    except Exception as e:
        log.error(f"Failed to push metrics to Pushgateway (job={job_name}): {e}")
