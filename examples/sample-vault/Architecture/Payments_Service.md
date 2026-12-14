---
title: Payments Service
kind: service
domain: deployments_k8s
mls_rank: 0
status: healthy
tags: [payments, kubernetes, architecture, tier-0]
aliases: [payments-api, Payments_Service]
---
# Payments Service

The synthetic **Payments Service** handles idempotent checkout authorizations and ledger settlement events across multi-zone Kubernetes clusters with a `99.95%` availability SLO.

## Operational Links

- Certificate lifecycle and mTLS trust bundle rotation follow [[Runbooks/TLS_Rotation]].
- Rollout strategies and non-overridable security baselines are governed by [[Decisions/Precedence_Policy]].

## Runtime Profile

- **Namespace:** `payments-prod` (replicated across `3` availability zones).
- **Ingress:** Mutual TLS enforced at the service mesh gateway; no plaintext east-west hops.
- **Observability:** Golden-signal latency, error-rate, and saturation metrics scraped every `15s`.
