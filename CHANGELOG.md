<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

All notable changes to **Omnibus (`omnibus-engine`)** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/) and [Conventional Commits](https://www.conventionalcommits.org/).

## [2.0.0] — Initial Public Open-Source Release

### Highlights
- **Clean-Break `src/omnibus_engine/` Architecture:** Single bounded Python `>= 3.11` package (`omnibus-engine`), every production module capped at `<= 700` LOC, single OS adapter boundary (`src/omnibus_engine/platform/adapter.py`), and `100%` SPDX Apache-2.0 headers.
- **Hierarchical Multi-Scope Override Engine:** Deterministic `company` < `group` < `personal` < `project .ai/` < `project_local .ai/local/` compilation with `non_overridable` security baselines and pre-dumped standalone context bundles (`omnibus skills predump`).
- **Bell-LaPadula MLS Lattice & Storage Isolation:** Dynamic `(rank 0-50, compartments)` dominance checks, AES-256-GCM HKDF local envelopes, in-memory-only delivery for `rank >= 40`, hash-pinned override consent, and M-of-N declassification capsules.
- **Zero-AI Personal Obsidian Vault Harvester:** Deterministic local Markdown vault indexing (`omnibus kg harvest-obsidian` + `ExternalGraphRegistry` `kind="obsidian"`), parsing YAML frontmatter, `[[Wikilinks]]`, tags, MLS labels, symlink containment, and automatic secret redaction.
- **Pluggable Multi-Replica Store & Live API:** `SQLiteStore` (WAL) and `PostgresStore` (advisory locks), FastAPI `/healthz`, `/readyz`, `/api/knowledge-graph`, `/api/v1/ask`, `/api/v1/live/graph`, pluggable Kubernetes `TokenReview` + OIDC JWKS + constant-time bearer auth, and Backstage `v1alpha1` YAML export.
- **Antigravity Plugin Bundle (`plugin/`):** Ships `omnibus-curator` subagent, `omnibus-kg` + `omnibus-obsidian` skills, context-hygiene rules, and custom layered-plane SVG logo.
- **Air-Gapped Verification Gate (`scripts/ci_verify.py`):** Offline unit tests under `meshworks.airgap.enforce_airgap_socket_trap()`, plugin manifest validation, OPSEC zero-leak scanner, and LF line-ending verification.
