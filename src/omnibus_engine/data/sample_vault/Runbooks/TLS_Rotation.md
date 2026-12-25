---
title: TLS Certificate Rotation Runbook
kind: runbook
domain: deployments_k8s
mls_rank: 10
compartments: [secops]
status: healthy
tags: [runbook, tls, secops, mtls]
---
# TLS Certificate Rotation Runbook

Step-by-step zero-downtime mTLS leaf and intermediate CA rotation procedure for [[Architecture/Payments_Service]].

## Prerequisites

1. Verify operator clearance satisfies `mls_rank >= 10` and the `secops` compartment as defined in [[Security/MLS_Clearance_Example]].
2. Confirm no raw credentials or tokens are staged in local scratch notes (see [[Security/Redaction_Proof]]).

## Rotation Steps

1. Stage the successor leaf certificate in the cluster secret manager with a 72-hour overlap window.
2. Trigger a rolling reload on `payments-prod` pods and confirm dual-trust handshake validation.
3. Observe `5xx` error rates and TLS handshake latency for 15 minutes before revoking the retiring certificate.
