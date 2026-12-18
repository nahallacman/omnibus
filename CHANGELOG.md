# Changelog

## 2.2.0 (2026-12-18)

### Features

* **workflows:** add vendor-neutral tiered dispatch and portable context/dispatch guards 61609c9
* **workflows:** add vendor-neutral workspace mount profiles and doctor --workspace bda0bbc
* **opsec:** scrub doc leaks and add two-layer ci_verify scanner ab7436d

### Bug Fixes

* **tests:** isolate test_dispatch from user-home ~/.omnibus configs 87c7fb9

## 2.1.1 (2026-12-17)

### Bug Fixes

* **docker:** copy plugin assets for wheel data-files build 93fcf37
* **security:** harden Omnibus plugin, MCP boundaries, UX polish, and 0-token usage CLI 4f39602

### Documentation

* **audit:** add v2.1.0 integration, migration, hook, and venv audit 1308d5b
* **prompt:** sync upstream AI_INTEGRATION_PROMPT tag refs (commit 5e43ea1) 1db1696

<!-- SPDX-License-Identifier: Apache-2.0 -->


All notable changes to **Omnibus (`omnibus-engine`)** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/) and [Conventional Commits](https://www.conventionalcommits.org/).

## [2.0.0] — Initial Public Open-Source Release

### Highlights
- **Clean-Break `src/omnibus_engine/` Architecture:** Single bounded Python `>= 3.11` package (`omnibus-engine`), every production module capped at `<= 700` LOC, single OS adapter boundary (`src/omnibus_engine/platform/adapter.py`), and `100%` SPDX Apache-2.0 headers.
- **Extensible Multi-Source Harvesters (`omnibus sources` / `omnibus_sources`):** Built-in `git_layers` (4-layer Git repos), `obsidian_vault`, `git_repo`, `markdown_docs`, `kubernetes_live`, and `gitlab_direct` connectors plus third-party `omnibus.harvesters` entry-point discovery, zero-secret `token_env` persistence, and measured raw-corpus token savings (`>98%` reduction).
- **System-1 Decision-Tree NL Interpreter (`omnibus kg ask` / `omnibus_ask`):** Deterministic 0-LLM-token natural-language query engine (with optional `meshworks` companion enhancement) powering conversational lookups, relation delving, and MCP Inspector Q&A.
- **Asymmetric KG Write Queue, Shared-Tier MR Staging & Graphify Bridge:** `--queue` candidate staging + higher-tier review (`omnibus kg queue list|approve|reject`), isolated Git worktree MR staging (`--stage-mr` / passive-only `--open-mr`), and `.ai/graphify/` observation/playbook ingestion.
- **Hierarchical Multi-Scope Override Engine & P1 Workflows:** Deterministic `company` < `group` < `personal` < `project .ai/` < `project_local .ai/local/` compilation with `non_overridable` security baselines, MLS-filtered `omnibus skills predump`, `SkillSpector` SARIF scanning & quarantine, `skills watch` drift alerts, Return-to-Truth `reconcile`, `standup`/`log`/`tokens`, and SSRF-hardened outbound `slack` alerts.
- **Bell-LaPadula MLS Lattice, Central Sync & OIDC Device Login:** Dynamic `(rank 0-100, compartments)` dominance checks, writer MLS anti-downgrade & oracle protection, AES-256-GCM HKDF local cache (`rank < 40`, auto-purge on 401/403), RFC 8628 OIDC device flow + silent token rotation, hash-pinned override consent, and M-of-N human declassification capsules.
- **Live Cluster Harvesters & Multi-Replica Store/API:** `SQLiteStore` (WAL) and `PostgresStore` (advisory locks), FastAPI `/healthz`, `/readyz`, `/api/knowledge-graph`, `/api/v1/ask`, `/api/v1/live/graph` with background live poller lifespan, live Kubernetes/Prometheus (DCGM/`nvidia-smi` GPU & firing alerts)/GitLab/Harbor/Backstage/HTTP-probe harvesters, Kubernetes `TokenReview` + OIDC JWKS + constant-time bearer auth, and Backstage `v1alpha1` YAML export.
- **Vendor-Neutral Multi-Host Integrations & Antigravity Plugin (`plugin/`):** Standalone core install (with `meshworks` optional-but-recommended), `omnibus integrate {antigravity,vscode,cursor,claude-code,codex,mcp-json}`, interactive SEP-1865 MCP Inspector (`ui://omnibus/app.html`) with read-only Obsidian Vault Browser, safe `~/.brain` -> `~/.omnibus` workstation migrator (`scripts/migrate_brain_to_omnibus.py`), and 60-second showcase (`scripts/demo_quickstart.py`).
- **Air-Gapped Verification Gate (`scripts/ci_verify.py`):** Offline unit + integration tests under `meshworks.airgap.enforce_airgap_socket_trap()`, subprocess Central Sync MLS/OIDC E2E harness, plugin manifest validation, OPSEC zero-leak scanner, and LF line-ending verification.
