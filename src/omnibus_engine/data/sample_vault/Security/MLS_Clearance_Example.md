---
title: Bell-LaPadula MLS Clearance Example
kind: concept
domain: processes_workflows
mls_rank: 25
compartments: [secops]
status: healthy
tags: [security, mls, bell-lapadula, secops]
---
# Bell-LaPadula MLS Clearance Example

This note demonstrates Multi-Level Security (MLS) `(rank, compartments)` labeling in Omnibus. Accessing this node requires an active clearance with `rank >= 25` and the `secops` compartment.

## Enforcement Properties

- **Simple Security (No-Read-Up):** Sessions below `rank 25` or missing `secops` cannot read this node through central sync or filtered OpsCryer catalogs.
- **Star Property (No-Write-Down):** High-tier provenance (`personal` or `secops`) cannot flow down into shared lower-tier graphs without explicit M-of-N human declassification.
- Applies directly to sensitive operational procedures such as [[Runbooks/TLS_Rotation]] and automated scrubbing checks in [[Security/Redaction_Proof]].
