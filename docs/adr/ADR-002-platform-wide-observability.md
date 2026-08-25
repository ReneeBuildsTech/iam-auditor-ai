# ADR-002: Platform-wide observability — see MIG's ADR-010

**Status:** Accepted

## Context

The ITDR Wave's platform-wide observability narrative spans this repo and
`multicloud-identity-governance` (MIG), but the two repos' contributions
aren't symmetric enough to duplicate the full ADR here: MIG owns the
cross-project correlation dashboard, the shared Glue export, and the
Alertmanager NetworkPolicy edit that both namespaces route through. This
repo's own contributions — independent NetworkPolicy verification, the 4th
finding-type category (`azure_rbac`) and its FP/FN testing, the JIT/PIM
remediation design, the `IAMAuditorScanStale` alert's live propagation
check, and the "no historical credential finding has ever fired"
correlation-context investigation — are narrated as part of that same
five-act arc, not a separate one.

## Decision

The full ADR lives in MIG's repo:
`multicloud-identity-governance/docs/adr/ADR-010-platform-wide-observability.md`.
This stub exists so this repo's own `docs/adr/` sequence points to it
rather than silently omitting the wave's second ADR — consistent with
`ADR-001-verification-methodology.md`'s standard of citing real,
specific evidence rather than leaving cross-repo work undocumented on
this side.

## Consequences

Future readers of this repo's ADRs should follow the pointer rather than
expect a duplicated narrative here. If this repo's observability posture
ever diverges enough from MIG's to need its own telling, that's a new ADR
in this sequence (`ADR-003`), not an edit to this stub.
