# ITDR Wave, Sub-wave 1: Grafana + Prometheus Foundation for iam-auditor-ai

Deployed to the `iam-auditor` namespace on the same single-node k3s
cluster (`rhel10-iam.local`) that already hosts `grc-p1`, `keycloak`,
`pam-sim`, and MIG's `mig` namespace. iam-auditor-ai's real workload
(`scheduler/cron_runner.py`) runs as a host-side process on that same VM,
not as an in-cluster pod — so, like MIG, there is nothing here for
Prometheus to scrape directly. A Pushgateway bridges the host process's
metrics in.

## Layout

```
k8s/
├── 00-namespace.yaml          # `iam-auditor` namespace
├── prometheus/
│   ├── configmap.yaml         # scrape config: one static job, iam_auditor_pushgateway
│   ├── rules-configmap.yaml   # plain Prometheus rule file, no Operator/CRDs
│   ├── deployment.yaml        # PVC + Deployment + Service
│   └── network-policy.yaml
├── pushgateway/
│   ├── deployment.yaml        # Deployment + NodePort Service (host bridge, port 30092)
│   └── network-policy.yaml
├── grafana/
│   ├── deployment.yaml        # PVC + Deployment + Service
│   ├── datasources-configmap.yaml
│   ├── dashboard-provider-configmap.yaml
│   ├── dashboard.json         # the actual dashboard, kept as plain JSON —
│   │                          # Ansible wraps it into a ConfigMap at apply time
│   └── network-policy.yaml
└── rbac_audit.sh              # live per-workload RBAC sweep

ansible/
├── inventory/hosts.ini
└── playbooks/provision_iam_auditor_observability.yml
```

## Reproducing this from scratch

```bash
# 1. Grafana admin credentials — generated fresh, never committed, never
#    silently defaulted (the playbook fails loudly if this isn't passed).
GRAFANA_PW=$(openssl rand -base64 18 | tr -d '/+=')

# 2. Apply everything via Ansible (kubernetes.core.k8s module) — same
#    "as code, not kubectl apply / manual ConfigMap edits" objective as MIG.
ansible-playbook -i ansible/inventory/hosts.ini \
  ansible/playbooks/provision_iam_auditor_observability.yml \
  -e "grafana_admin_password=${GRAFANA_PW}"

# Re-running the same command is idempotent — verified live, second run
# reports changed=0 across every task (see ITDR_WAVE_BUILD_LOG.md).

# 3. Point the host-side scan pipeline at the Pushgateway:
export PUSHGATEWAY_URL="http://DENYLIST_ENTRY_24:30092"
```

`ansible_python_interpreter=/usr/bin/python3` is pinned in
`ansible/inventory/hosts.ini` from the start this time — MIG's build hit
a real failure here (interpreter auto-discovery picking up an active
venv with no `kubernetes` Python client installed), so this repo's
inventory pins it upfront rather than rediscovering the same issue.

## Design decisions and why

- **NodePort 30092, not MIG's 30091.** Confirmed free via `kubectl get svc
  -A --field-selector spec.type=NodePort` before picking it — both
  namespaces' Pushgateways share the same cluster.

- **Pushgateway ingress source: `10.42.0.1/32`, re-verified live for this
  namespace, not assumed from MIG's finding.** Same underlying mechanism
  (same node, same CNI, same kube-proxy hairpin-NAT behavior for
  `externalTrafficPolicy: Local` traffic that originates on the node
  calling its own NodePort) — but tested again with `tcpdump` against this
  namespace's own Pushgateway pod rather than assumed identical just
  because it's the same cluster. Confirmed identical result. Full story
  in `ITDR_WAVE_BUILD_LOG.md`.

- **`automountServiceAccountToken: false` on all three pods, no named
  ServiceAccounts** — same reasoning as MIG: none of these three
  workloads call the K8s API (confirmed via `k8s/rbac_audit.sh` against
  live cluster state, not the source file — see that script's own
  cross-reference check).

- **Metric vocabulary matches iam-auditor-ai's actual finding shape, not
  MIG's.** `scorer/risk_scorer.py`'s real vocabulary — `FindingType`
  (`policy`/`credential`), `Severity` band, and 7 distinct rule IDs — was
  confirmed by reading the code before naming any metric, not assumed to
  mirror MIG's `finding_type` strings. See `metrics/metrics.py`.

- **`iam_auditor_critical_alert_errors_total` was designed, then
  removed.** `reporter.py::publish_critical_alerts()` has no `try`/`except`
  around `sns.publish()` (unlike MIG's `alerting.py`), so a real failure
  there crashes the whole run before any per-alert metric could be
  recorded — the counter and its alert rule would have been structurally
  unreachable. Kept only the success-side counter
  (`iam_auditor_critical_alerts_published_total`), and documented the gap
  plainly instead of shipping a metric that could never fire. Fixing
  `reporter.py`'s missing error handling is a real resilience change, not
  observability — out of scope for this sub-wave.

- **Alerting rules loaded and routed to a shared Alertmanager**
  (`keycloak` namespace, same cluster) — built in Sub-wave 3, same pattern
  as MIG. `k8s/prometheus/configmap.yaml`'s `alerting: alertmanagers:`
  block points at it, with a matching egress `NetworkPolicy` rule; the
  shared Alertmanager's own ingress rules were updated to allow this
  namespace alongside MIG's. `IAMAuditorScanStale` was confirmed
  transitioning `pending` → `firing` and showing `active` in that shared
  Alertmanager's own `/api/v2/alerts`, in the same verification pass that
  confirmed MIG's `MIGReconciliationStale`. Full story in
  `ITDR_WAVE_BUILD_LOG.md`.

## Verification

Every claim above has a live command/output backing it in
`ITDR_WAVE_BUILD_LOG.md` — NodePort source-IP re-test, a real (non-mock)
`cron_runner.py` run with metrics landing in Prometheus and rendering
through Grafana's own datasource proxy (including 2 real critical-finding
SNS alerts actually published), NetworkPolicy allow *and* deny paths both
tested, and the RBAC audit's full live output.
