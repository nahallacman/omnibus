<!-- SPDX-License-Identifier: Apache-2.0 -->
# Omnibus — Architecture Decision Records (ADRs)

Repository-committed architectural decisions governing Omnibus, OpsCryer, Meshworks, and the Backstage 2.0 integration stack, paired with canonical upstream specifications (per `.ai/decisions.yaml` `ADR-005`: design rationale lives in versioned repo docs, never solely in Merge Request descriptions).

---

## ADR Summary Matrix

| ID | Decision | Status | Primary Enforcement / Code Path |
|---|---|---|---|
| **[ADR-001](#adr-001-3-tool-separation--zero-copy-immutable-harbor-oci-image-layering)** | 3-Tool Separation & Zero-Copy Immutable Harbor OCI Image Layering | Accepted | `.gitlab-ci.yml`, GitLab multi-repo CI, `Dockerfile` |
| **[ADR-002](#adr-002-zero-backend-backstage-frontend-etag-store--origin-scoped-opscryer_host_snapshot-postmessage-bridge)** | Zero-Backend Backstage Frontend `ETag` Store + Origin-Scoped `OPSCRYER_HOST_SNAPSHOT` `postMessage` Bridge | Accepted | `@internal/backstage-plugin-opscryer`, `OPSCRYER_FRAME_ANCESTORS` |
| **[ADR-003](#adr-003-system-1-zero-llm-deterministic-control-plane--plain-python-stdlib-http-api)** | System 1 Zero-LLM Deterministic Control Plane & Plain Python Stdlib HTTP API | Accepted | `engine/live_api.py`, `omnibus_engine/context_tree.py`, `Dockerfile` |
| **[ADR-004](#adr-004-tier-1-devshm-ramcache--tier-2-atomic-disk-ground-truth--return-to-truth-omnibus-reconcile-gate)** | Tier 1 `/dev/shm` `RamCache` + Tier 2 Atomic Disk Ground Truth + `omnibus reconcile` Gate | Accepted | `engine/store.py`, `engine/reconciler.py` |
| **[ADR-005](#adr-005-multi-scope--mls-data-siloing--gitlab-glab-auth-git-credential-single-point-auth)** | Multi-Scope / MLS Data Siloing & GitLab `glab auth git-credential` Single-Point Auth | Accepted | `bridge/scope_manager.py`, `omnibus_engine/mls_lattice.py`, `omnibus_engine/harness_guard.py` |
| **[ADR-006](#adr-006-inverted-trust-pyramid-bell-lapadula-provenance-linter-vault-ref-only-gate--rfc-3986-url-ban)** | Inverted Trust Pyramid, Bell-LaPadula Provenance Linter, Vault-Ref-Only Gate & RFC-3986 URL Ban | Accepted | `omnibus_engine/boundary_linter.py`, `.pre-commit-config.yaml`, `bridge/company_knowledge_graph.py` |
| **[ADR-007](#adr-007-system-1-zero-llm-wave-watcher-auto-reconcile--human-only-security-prompt-invariant)** | System-1 Zero-LLM Wave Watcher, Auto-Reconcile & Human-Only Security Prompt Invariant | Accepted | `engine/wave_watcher.py`, `omnibus_engine/herdr_client.py`, `engine/reconciler.py` |

---

## ADR-001: 3-Tool Separation & Zero-Copy Immutable Harbor OCI Image Layering

- **Status:** Accepted
- **Context:** Early prototypes vendored loose Python files (`opscryer_browser.py`, triage scripts) directly into Backstage plugin repositories and Omnibus, causing multi-repo drift, duplicate SAST/Grype scans, and merge conflicts whenever upstream `opscryer` or `meshworks` advanced. Simultaneously, GitLab enforces GPG commit signatures (`Commit must be signed`) on all pushed commits while upstream GitHub mirrors must remain 100% free of internal Enterprise `.gitlab-ci.yml` pipelines and corporate hostnames.
- **Decision:**
  1. **Strict 3-Product Repository Boundary:** Maintain three independent product repositories in GitLab: `org/omnibus`, `org/opscryer`, and `org/meshworks`.
  2. **Immutable Harbor OCI Consumption:** Downstream integration repos (`org/backstage/opscryer-plugin`, `platform/cluster-gitops`) consume published, Cosign-signed Harbor OCI images (`registry.example.invalid/org/{omnibus,opscryer}:<pipeline_id>@sha256:<digest>`) or SHA-256-verified release artifacts (`UPSTREAM_MANIFEST.json`) — never ad-hoc copy-pasted `.py` source trees.
  3. **External `ci_config_path` & Topological `git commit-tree -S`:** Standalone upstream-mirrored GitLab projects (e.g., `opscryer`, `meshworks`) set GitLab's project-level `ci_config_path` to an external pipeline definition so zero Enterprise CI YAML files pollute the product tree. Upstream commits are replayed into GitLab via topological `git commit-tree -S <tree_sha>` so every commit carries a verified Enterprise GPG signature while preserving byte-identical Git tree SHA-1s (`git rev-parse HEAD^{tree}`).
- **Consequences:** Zero source duplication across Backstage and Omnibus repos; clean bidirectional upstream syncs verified by `scripts/ci_verify.py` and zero-leak regex gates.

---

## ADR-002: Zero-Backend Backstage Frontend `ETag` Store + Origin-Scoped `OPSCRYER_HOST_SNAPSHOT` `postMessage` Bridge

- **Status:** Accepted
- **Context:** Embedding OpsCryer inside Backstage 2.0 (`/opscryer`) requires live GitLab/Kubernetes/cloud provider context. Forwarding raw user OAuth tokens (`gitlabAuthApiRef` bearer tokens or PATs) into an embedded iframe expands token blast radius across origins, while writing custom Backstage Node.js backend plugins creates brittle TypeScript/backend upgrade coupling across Backstage 2.0 releases.
- **Decision:**
  1. **Frontend Conditional `ETag` Store:** Keep provider polling in the Backstage frontend host shell via Backstage's existing `/api/proxy` routes using HTTP `If-None-Match` / `ETag` headers (`304 Not Modified` on unchanged ticks), requiring zero custom Backstage backend plugins.
  2. **Sanitized `OPSCRYER_HOST_SNAPSHOT` Contract:** Project normalized, credential-free provider status (`data.providers` for `gitlab`, `k8s`, `aws`) into the OpsCryer iframe via `window.postMessage({ type: 'OPSCRYER_HOST_SNAPSHOT', ... }, targetOrigin)` where `targetOrigin` is strictly the parsed origin of `opscryer.browserUrl` (never `"*"`).
  3. **Fail-Closed Framing & Origin Validation:** OpsCryer serves `X-Frame-Options: DENY` by default and only emits `Content-Security-Policy: frame-ancestors 'self' <origins>` when `OPSCRYER_FRAME_ANCESTORS` contains validated `http(s)://host[:port]` origins (rejecting `*` wildcards, paths, credentials, and directive separators). Both sides validate `event.origin` before accepting `postMessage` frames.
- **Consequences:** Zero OAuth tokens or secrets ever cross into the OpsCryer iframe; zero Backstage backend fork maintenance; standalone OpsCryer (`:8088`) and framed Backstage OpsCryer share one immutable container image.

---

## ADR-003: System 1 Zero-LLM Deterministic Control Plane & Plain Python Stdlib HTTP API

- **Status:** Accepted
- **Context:** Invoking LLMs on live HTTP telemetry paths, cluster health probes, or routine CLI status lookups introduces multi-second latency, non-deterministic hallucinations, per-request billing overhead, and FedRAMP/ATO accreditation barriers. Third-party Python web frameworks (`fastapi`, `uvicorn`, `requests`, `pyyaml`) also expand CVE surface (`grype-source`) and break zero-install portability.
- **Decision:**
  1. **Zero-AI Hot Path (`System 1`):** `engine/live_api.py` (`omnibus serve-api` on `:8091`), `bridge/backstage_catalog_exporter.py`, `omnibus_engine/context_tree.py`, and `omnibus_engine/harness_guard.py` execute deterministically with zero LLM/model calls. Every Live API JSON payload explicitly asserts `"ai_invoked": false` and `"ai_models_configured": 0`.
  2. **Python 3.10+ Standard Library Only:** All core `engine/`, `omnibus_engine/`, and `bridge/` runtime code uses Python stdlib (`http.server.ThreadingHTTPServer`, `urllib.request`, `json`, `ssl`, `hashlib`, plus `bridge/yaml_shim.py` and `omnibus_engine/_crypto_compat.py` OpenSSL 3 `libcrypto` bindings).
  3. **Production Cluster Gatekeeper Hardening by Default:** `Dockerfile` runs as non-root UID `1000` (`readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`), writing runtime state strictly under `--runtime-dir` (`/tmp/brain-runtime`) with bounded `<= 3.0s` outbound probe timeouts (`MAX_HTTP_TIMEOUT_SEC`).
- **Consequences:** Sub-millisecond graph lookups (`~0.04 µs` point lookup, `~13.4 µs` `<350`-token slice generation up to `55,500` nodes), zero Python dependency CVEs, and native compliance with Cluster OPA Gatekeeper policies.

---

## ADR-004: Tier 1 `/dev/shm` `RamCache` + Tier 2 Atomic Disk Ground Truth + Return-to-Truth `omnibus reconcile` Gate

- **Status:** Accepted
- **Context:** Concurrent subagents polling workspace state create disk I/O contention and risk partial JSON reads if files are written in-place, while stale caches cause cross-worktree contamination. Furthermore, autonomous coding subagents frequently over-report task completion or accidentally edit files outside their assigned track.
- **Decision:**
  1. **Namespaced Tier 1 `tmpfs` Cache with `mtime` Guard:** `RamCache` (`engine/store.py`) stores hot JSON slices in `/dev/shm/herdr_ramcache/<sha256(data_dir)[:12]>/` (overridable via `OMNIBUS_RAMCACHE_DIR` for hermetic test/subagent isolation) and compares `st_mtime_ns` against backing disk files on every `get()` so external disk updates immediately evict stale cache entries.
  2. **Tier 2 Atomic Persistence:** Every state mutation (`write_json_atomic`) writes UTF-8 LF-normalized JSON to a same-directory `NamedTemporaryFile`, calls `flush()` + `os.fsync()`, and atomically swaps via `os.replace()`, followed by Markdown dossier synchronization (`docs/TASKS.md`, `docs/MRS.md`, `docs/SWARM_RUNS.md`).
  3. **Mandatory `omnibus reconcile` Gate:** Tasks cannot transition to `done` on agent word alone; `omnibus reconcile <task_id>` (`engine/reconciler.py`) inspects `git diff` against the task's `locked_scope` and executes the `--verify` test command, recording both failed attempts (`tried`) and verified completions in `BrainStore`.
- **Consequences:** Zero torn JSON writes, zero cross-worktree `RamCache` collisions, and deterministic verification of scope locks before merge.

---

## ADR-005: Multi-Scope / MLS Data Siloing & GitLab `glab auth git-credential` Single-Point Auth

- **Status:** Accepted
- **Context:** Omnibus aggregates metadata across company (`org-platform`), pillar, department (`dept-platform`, `dept-ops`, `dept-security`), project (`.ai/`), and personal scopes, spanning distinct data sensitivity boundaries (e.g., Production Cluster CI runners rated `Restricted-Standard` vs On-Prem LLM endpoints rated `Restricted-High`). Meanwhile, embedding GitLab PATs (`glpat-*`) into `.git/config` remote URLs leaks credentials into process args, logs, and worktree metadata.
- **Decision:**
  1. **External Tier Repos & Multi-Scope Slicing:** `omnibus_engine/tier_storage.py` isolates `company`, `group`, and `personal` curated Knowledge Graph repositories outside tool source trees (`<OMNIBUS_HOME>/tiers`), while `MultiScopeManager` (`bridge/scope_manager.py`) slices `/api/v1/opscryer/graph?scope=<id>` and `/api/v1/backstage/entities?scope=<id>` strictly to the requested boundary.
  2. **Bell-LaPadula / Biba MLS Lattice & Network Diode:** `omnibus_engine/mls_lattice.py` enforces `(rank, compartments)` dominance, attenuated temporal `AccessLease` grants (`min(user_rank, host_rank, agent_rank)`), and M-of-N human-signed `DeclassificationCapsule` gates for downward promotions. Explicit `network_isolated_from` edges (`sys-k8s_cluster / ci-runners -x-> sys-on_prem_llm`) prevent CI runners from probing isolated enclaves.
  3. **Single-Point `glab auth git-credential` Auth:** All GitLab HTTPS Git remotes use clean credential-free URLs (`https://gitlab.example.com/<group>/<repo>.git`) backed by `/usr/bin/glab auth git-credential`. `GitAndEgressGuard` blocks `git remote add/set-url` and `git -c` overrides carrying embedded URL credentials (`exit 126`), and HTTP redirect handlers strip `Authorization` / `PRIVATE-TOKEN` headers across origin changes.
- **Consequences:** Eliminates hardcoded PAT drift across 100+ workspace clones and enforces auditable scope/classification boundaries across local and server deployments.

---

## ADR-006: Inverted Trust Pyramid, Bell-LaPadula Provenance Linter, Vault-Ref-Only Gate & RFC-3986 URL Ban

- **Status:** Accepted
- **Context:** Autonomous LLM workers sit at the top of an Inverted Trust Pyramid (least trusted, locked to explicit file scopes) above deterministic System-1 verification gates (`omnibus reconcile`, `omnibus boundary-lint`). Without structural provenance checks, developer-local workstation paths, local worktree directories, or embedded RFC-3986 URL credentials can leak downward into shared `company`-scoped graphs or exported Git bundles.
- **Decision:**
  1. **Bell-LaPadula `Scope x Sensitivity` No-Write-Down Linter (`omnibus_engine/boundary_linter.py`):** Classify structural provenance across `company < group < project < personal` write ceilings. Workstation-local paths and session routes fail closed when targeted at `company`, `group`, or `project` artifacts and are routed to gitignored `data/personal-overlay.json`, merged strictly in memory via `load_company_graph_with_personal_overlay()`.
  2. **Vault-Ref-Only Secret Gate:** Raw secret literals fail closed across all scopes (including `personal`); only opaque secret-store URI references (`vault://`, `openbao://`, `gitlab-ci-var://`, `k8s-secret://`) are permitted in graph and config payloads.
  3. **RFC-3986 URL Credential Guard & Pre-Commit Enforcement:** `scan_git_remote_credentials()`, `engine/scanner.py`, `SwarmOrchestrator.dispatch_task()`, and `.pre-commit-config.yaml` / `.pre-commit-hooks.yaml` (`gitleaks`, `boundary-guard`, `git-remote-credential-guard`) reject any HTTP(S) URL carrying embedded `userinfo@` credentials and emit redacted `git remote set-url` remediations.
- **Consequences:** Shared Knowledge Graphs remain 100% portable and credential-free on disk while local workstation overlays merge cleanly in memory.

---

## ADR-007: System-1 Zero-LLM Wave Watcher, Auto-Reconcile & Human-Only Security Prompt Invariant

- **Status:** Accepted
- **Context:** Polling parallel subagent panes with an LLM orchestrator wastes tokens, risks mid-turn keystroke clobbering, and creates a critical safety hazard if an automated watcher or peer agent ever sends keystrokes to approve a blocked security or permission prompt.
- **Decision:**
  1. **System-1 `$0` Wave Watcher (`engine/wave_watcher.py`, `omnibus swarm watch`):** Poll Herdr native `agent_state`, completion sentinels, and worktree commits deterministically in Python (`llm_calls = 0`), automatically running Phase-1 `reconcile_task()` + `boundary-lint` when a worker reaches `idle` with a new commit and delivering deduplicated wakeups (`data/watcher_state.json`) only when the registered orchestrator pane is verified `idle`.
  2. **Structurally Non-Bypassable Human-Only Security Prompts (`omnibus_engine/herdr_client.py`):** `guard_pane_keystroke_target()`, `send_pane_text()`, `send_pane_keys()`, and `evaluate_herdr_command_guard()` unconditionally raise `SecurityPromptGuardError` (with zero override flags or env vars) whenever a target pane belongs to an active worker or reports a `blocked` / permission-prompt state.
  3. **Hard-Emergency-Only Diversion & 4-Section AAR:** `emergency_divert()` is restricted strictly to `secret_exfiltration`, `destructive_out_of_scope`, and `runaway_cost_loop`, stopping/quarantining the worker via `herdr pane close` (never sending keystrokes) and atomically writing a 4-section After-Action Report (`docs/incidents/DIVERSION-<UTC>-<TASK-ID>.md`).
- **Consequences:** Zero LLM token burn during wave monitoring, zero mid-turn prompt collisions, and mathematically guaranteed human-only approval on every security gate.

---

## Canonical External Specifications

Rather than duplicating standard platform documentation inside this repository, refer directly to the upstream specifications enforced by Enterprise CI and cluster admission gates:

| Domain | Canonical Specification / Upstream Docs | Local Usage in Omnibus |
|---|---|---|
| **Backstage Software Catalog** | [Backstage Descriptor Format (`v1alpha1`)](https://backstage.io/docs/features/software-catalog/descriptor-format/) | `catalog-info.yaml` & `bridge/backstage_catalog_exporter.py` (`/api/v1/backstage/entities`). |
| **Backstage TechDocs** | [Backstage TechDocs & `mkdocs-techdocs-core`](https://backstage.io/docs/features/techdocs/) | `mkdocs.yml` (`techdocs-core` + `pymdownx.snippets`) built via `techdocs-cli` CI component. |
| **OpenTofu IaC (`>= 1.10, < 2.0`)** | [OpenTofu Documentation](https://opentofu.org/docs/) | Infrastructure state & CI components (`tofu` binary strictly; never `terraform`). |
| **Kubernetes RBAC & NetworkPolicy** | [Kubernetes RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) · [NetworkPolicies](https://kubernetes.io/docs/concepts/services-networking/network-policies/) | Least-privilege namespace scoping (`0` ClusterRoles in app charts) & pod egress isolation. |
| **Helm v3 Packaging** | [Helm Documentation](https://helm.sh/docs/) | Local `k3d-local` charts & Production Cluster `argocd-vault-plugin-helm` (`helm_args`) deployments. |
| **AI Context as Code (`v2.0`)** | [AICaC v2.0 Specification](https://github.com/eFAILution/AICaC) | Selective `.ai/*.yaml` routing through root `AGENTS.md` (`>= 2.0.0, < 3.0.0`). |
| **NIST SP 800-53 Rev. 5 (`AC-6`)** | [NIST SP 800-53 Rev. 5 Final](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) | `AC-6` Least Privilege (`readonly` verb allowlists in `ClusterBoundaryGuard` & `k8s_core` telemetry). |

---

## Related Documentation

- [Operator Guide](OPERATOR_GUIDE.md) — Daily CLI commands, Herdr orchestration, and GitOps promotion workflow.
- [Troubleshooting Playbook](TROUBLESHOOTING.md) — Symptom → Root Cause → 1-Command Fix table.
- [Harness Security Reference](HARNESS_SECURITY_REFERENCE.md) — Deterministic boundary guard specification.
- [Secure Agent Harness (`awl`) Research](AWL_SECURE_HARNESS_RESEARCH.md) — OS/namespace sandboxing evaluation.
