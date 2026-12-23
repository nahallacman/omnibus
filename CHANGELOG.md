<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

All notable changes to **Omnibus (`omnibus-engine`)** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/) and [Conventional Commits](https://www.conventionalcommits.org/).


## [2.2.0](https://github.com/nahallacman/omnibus/compare/v2.1.0...v2.2.0) (2026-12-22)

### Features
- **Multi-Level Writer Adapters, `omnibus_ingest`, & Lean Persistent Curator:** Added unified multi-level writer adapters (`src/omnibus_engine/kg/writer_base.py`, `writer_adapters.py`), `omnibus_ingest` MCP tool (`src/omnibus_engine/mcp/ingest_tools.py`), fingerprint-based continuous sync (`src/omnibus_engine/harvesters/continuous_sync.py`), and optimized `omnibus-curator` for lean persistent ingestion.
- **Tier 2 Plugin Distribution & Zero-Config Bootstrap:** Added wheel-bundled Antigravity plugin assets (`src/omnibus_engine/plugin_bundle/`), cross-OS zero-config bootstrap launchers (`scripts/plugin_dist/launch_python.cjs`, `bootstrap_mcp.py`, `run_hook.py`), root `hooks.json`, strict `scripts/build_plugin_dist.py` validator, OIDC PyPI Trusted Publishing (`.github/workflows/publish-pypi.yml`), and chained build-provenance plugin distribution publishing (`.github/workflows/publish-plugin-dist.yml` via `workflow_call`).
- **System-1 Action Router (`omnibus router`):** Added a hardened deterministic System-1 `Jev` and allowlisted local-LLM action router with fail-closed dispatch guards.
- **Multi-Layer Tier-0 Decision Cascade (`omnibus_decide`):** Deterministic `0A -> 0B -> 0C -> 0D` routing cascade with semantic exemplar cache and MLS clamping (`mls_rank >= 30` clamps strictly to local tiers).
- **Decision-Model Savings & Standup Cost Metrics:** Added decision-model offload counts, avoided cloud tokens, and estimated USD savings to `omnibus standup` and `omnibus_standup`.
- **Fast-Path Token-Savings Hints & Curator Routing:** Added fast-path savings hints, adoption metrics, capability-tiered curator routing (`cheap_frontier` / `high_powered_frontier`), and Stage-0 local-model ingestion (`omnibus kg ingest --from-text`).
- **Private LLM Allowlist & Central OIDC Compatibility:** Added opt-in private LLM host allowlist configuration, public `GET /api/v1/config` discovery, trailing-slash OIDC issuer normalization, live harvested graph inclusion in central slices, and inline authz policy JSON support.
- **Harness-Agnostic Stdio MCP Hot-Reload & Host Reload Adapters:** Added `StdioReloadSupervisor` (`omnibus mcp --watch`), editable install drift detection, and loopback-confined host reload adapters (`omnibus integrate <host> --reload`).
- **Opt-In Strict Security Mode (`OMNIBUS_SECURITY_MODE=standard|secure`):** Added `standard` (default) and opt-in `secure` modes — enforcing MLS write/delete clearance denial by default while allowing high-assurance environments to suppress insertion, removal, and write-queue existence-oracle side channels under `secure`.
- **Two-Layer Public Hygiene Pre-Commit Linter (`omnibus mls hygiene-lint`):** Added pure-stdlib `src/omnibus_engine/security/public_hygiene.py`, `scripts/lint_public_hygiene.py`, and reusable `.pre-commit-hooks.yaml` shipping universal secret/boundary/commit checks plus a pluggable strictly local-only custom rules loader (`~/.omnibus/hygiene-rules.local.json`, `.omnibus-hygiene.local.json`, `OMNIBUS_HYGIENE_RULES_FILE`) that mechanically refuses staging local rules files.
- **Release Automation Polish:** Pinned public GitHub changelog context and SPDX header in `.release-it.json`, hardened `scripts/sync_release_version.py` parity checks, and guarded PyPI/plugin distribution workflows against accidental prerelease tag publication.

### Fixes
- **Unified Runtime Data Directory:** Consolidated default runtime, store, and metrics storage under `~/.omnibus/data`.
- **Local KG Ingest Routing:** Resolved `runbook-for` overlap during deterministic local knowledge-graph ingestion routing.
- **Default Local Classifier Model:** Switched default local classifier model preference to `phi4-mini:3.8b`.

### Security & Hardening
- **MCP & MLS Confinement:** Wired centralized MCP `inputSchema` validation in `src/omnibus_engine/mcp/server.py`, enforced mandatory-clearance tier loading (`load_tier_graph_for_clearance`) with AST allowlist verification, and added per-call random nonce `<untrusted-content>` prompt-injection framing.
- **Harvester Egress & DLP Guards:** Added frozen `ConnectorEgressCapability` tokens across Kubernetes, Prometheus, OCI registry, and GitLab harvesters, hardened symlink/path confinement and DLP redaction, and added Windows process-tree cleanup (`taskkill.exe`) in `launch_python.cjs`.
- **Supply Chain & Governance Docs:** Added `.github/dependabot.yml`, pinned `packaging/build-constraints.txt` (`PIP_CONSTRAINT`), SHA-pinned external refs/actions, scoped OIDC permissions strictly to publish jobs, and expanded `SECURITY.md` and `PRIVACY.md`.

## [2.1.0]

### Features & Security Hardening
- **Release Automation & Dynamic Runtime Version:** Added `.release-it.json` (`@release-it/bumper` + `@release-it/conventional-changelog`), `scripts/sync_release_version.py` `after:bump` hook, `OMNIBUS_VERSION` build/runtime env support in `containers/Dockerfile.api`, and `get_runtime_version()` across `/healthz`, `/api/status`, FastAPI metadata, and OpsCryer integration manifests (preserving wire `schema_version` compatibility).
- **Hybrid Side-Task Delegation Guard Hooks:** Added mechanical side-task delegation enforcer hooks with hardened subagent detection, trigger precision, advisory stop handling, and crash-safe execution.
- **Wave 3 Security Hardening:** Hardened MLS clearance filtering, SSRF redirect header stripping, skill sync integrity, KG stager validation, and single-site platform adapter checks.
- **Standalone CI & Air-Gap Test Resilience:** Switched FastAPI unit tests to a pure-stdlib ASGI 3.0 client (`tests/_asgi_client.py`), guarded optional `meshworks` test paths, permitted loopback sockets in the fallback air-gap trap, and disabled in-cluster K8s `TokenReview` autodetection in non-loopback guard tests.
- **AI Consumption & Integration Prompt (`docs/AI_INTEGRATION_PROMPT.md`):** Documented step-by-step multi-pillar onboarding and verification for `meshworks`, `omnibus-engine`, and `opscryer`.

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
