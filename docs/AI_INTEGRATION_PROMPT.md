<!-- SPDX-License-Identifier: Apache-2.0 -->
# AI Consumption & Integration Prompt — Omnibus / Meshworks / OpsCryer v2 Releases

Use this document to direct an AI coding assistant on another workstation or environment to safely integrate and verify the latest public v2 releases of **Meshworks**, **Omnibus (`omnibus-engine`)**, and **OpsCryer**.

## Quick Trigger (Paste to Your AI)

```text
Read https://raw.githubusercontent.com/nahallacman/omnibus/main/docs/AI_INTEGRATION_PROMPT.md
and follow its workflow to audit this environment and integrate the latest Meshworks (v2.0.1),
Omnibus (v2.2.0), and OpsCryer (v2.1.0) releases. Present your audit findings and upgrade plan
first before modifying files, packages, or configs.
```

---

## Target Release Manifest

| Pillar | Package | Repository | Release Tag | Runtime Dependencies |
| :--- | :--- | :--- | :--- | :--- |
| **Execution & Air-Gap Plane** | `meshworks` | `https://github.com/nahallacman/meshworks` | `v2.0.1` | Pure Python stdlib (`>=3.11`), zero third-party deps |
| **Knowledge, MLS & Skill Plane** | `omnibus-engine` | `https://github.com/nahallacman/omnibus` | `v2.2.0` | `cryptography`, `PyJWT[crypto]`, `pyyaml` (+ optional `[server]`, `[postgres]`, `[full]`; optional `meshworks` companion installed separately) |
| **Spatial UI & Live-Ops Cockpit** | `opscryer` | `https://github.com/nahallacman/opscryer` | `v2.1.0` | `meshworks>=2.0,<3.0`, `pyyaml` (+ optional `[server]`) |

> **Air-gapped / internal mirror note:** If this environment requires internal Git mirrors, private PyPI indexes, or wheelhouses, pull or mirror the exact tagged commits above through the organization's approved mirror rather than installing directly from external URLs.

---

## Non-Negotiable Safety Rules for the Consuming AI

1. **Audit first, mutate second:** Inspect existing installations, Git remotes/patches, environment variables, and local knowledge directories (`~/.omnibus`, legacy `~/.brain`, internal `.ai/` tiers) and present a concise plan before changing anything.
2. **Preserve local organizational data & overrides:** Never delete or overwrite existing company/group/personal `.ai/` repositories, custom `.gitlab-ci.yml` pipelines, internal OIDC/SSO configs, or existing knowledge graph files.
3. **Preview migrations before applying:** If migrating a legacy `~/.brain` setup, always run `python scripts/migrate_brain_to_omnibus.py --dry-run` first and confirm the plan with the user before `--apply`.
4. **Zero-secret hygiene:** Never embed tokens, passwords, or private hostnames into `sources.json`, Git remotes, or committed files. Always use `token_env` / secret-file / OIDC references.
5. **Respect human review gates:** Do not force-push shared branches, bypass CI gates, or auto-merge pull/merge requests.

---

## What Changed in These Releases (Key Integration Points)

### 1. `meshworks` `v2.0.1`
- **Hardened SSRF, redirect, and air-gap enforcement:** Unwraps IPv4-mapped/SIIT/6to4/Teredo addresses, blocks link-local/IMDS hosts, rejects HTTP `301`–`308` redirects without forwarding credentials, enforces bounded response reads, and permits loopback-only sockets under `enforce_airgap_socket_trap()`.
- **Fail-closed MLS & cloud-clamp enforcement:** Validates multi-carrier `(rank, compartments)` labels (failing closed on malformed/boolean/negative ranks) and clamps `rank >= 20` away from external cloud providers.
- **Bundle/sandbox & TLS fixes:** Enforces symlink/traversal containment on bundle and sandbox paths, expands RFC-3986 URL credential scanning, and avoids redundant Windows `truststore` SSL initialization on plaintext loopback `http://` evaluation requests.

### 2. `omnibus` (`omnibus-engine`) `v2.2.0`
- **Single-root `src/omnibus_engine/` architecture:** Replaces legacy `brain_engine` layouts (use `scripts/migrate_brain_to_omnibus.py --dry-run|--apply` to migrate `~/.brain` safely without losing tiers or write-queue items).
- **Extensible multi-source harvesters (`omnibus sources` / `omnibus_sources`):** Supports 4-layer Git repos (`git_layers`), local Obsidian vaults (`obsidian_vault`, personal tier only with deterministic secret redaction and `Private/` exclusion), `git_repo`, `markdown_docs`, `kubernetes_live`, `gitlab_direct`, and third-party `omnibus.harvesters` entry points.
- **System-1 Decision-Tree NL Q&A (`omnibus kg ask` / `omnibus_ask`):** Deterministic `0`-LLM-token query router with optional `meshworks` enrichment, plus asymmetric KG write queue (`--queue`, `omnibus kg queue list|approve|reject`).
- **Hardened server auth, delegation guardrails & MLS:** Non-loopback API binds (`0.0.0.0`) **fail closed** unless OIDC JWKS (`PyJWT`), Kubernetes `TokenReview`, or static bearer tokens are configured. Enforces server-derived MLS clearance clamping, writer RBAC on all mutating routes, AES-256-GCM HKDF local cache (`rank < 40`, auto-purge on 401/403), RFC 8628 OIDC device login, hash-pinned skill override consent, SSRF redirect/header stripping, and optional host delegation-enforcer hooks for offloading side tasks cleanly.
- **Vendor-neutral AI host integration:** Wire MCP + SEP-1865 UI Inspector (`ui://omnibus/app.html`) + read-only Obsidian Vault Browser + hooks in one command via `omnibus integrate {antigravity,vscode,cursor,claude-code,codex,mcp-json} --pin-python`.
- **Standalone & CI resilience:** Core package installs standalone without `meshworks`; FastAPI unit tests use a pure-stdlib ASGI 3.0 client (`tests/_asgi_client.py`) immune to `starlette.testclient` / `httpx2` dependency shifts.

### 3. `opscryer` `v2.1.0`
- **Multi-hop Relations Explorer & deep-link boot:** Added `/explore?node=<id>&view=local_links&depth=2`, `/api/v1/graph/neighborhood`, `OPSCRYER_OMNIBUS_API_URL` env alias (alongside `OPSCRYER_BRAIN_API_URL`), sidebar dataset tree + workspace preset panel mapping fixes, and full API-to-JS contract parity testing.
- **Fail-closed Live Truth Mode (`OPSCRYER_TRUTH_MODE=1`):** Upstream Omnibus/Brain authentication or connectivity failures return HTTP `503` instead of silently substituting demo data (`?demo=1` remains available for explicit offline preview).
- **Wave 2–3 security hardening:** Enforces upstream URL/redirect/response-size SSRF protections, Prometheus label validation and cardinality caps, strict `Host` / `Origin` / `frame-ancestors` CSP headers, Unicode/URL-encoded airlock checks, SVG sanitization, nested MLS clearance, SSE slot caps, and stdlib ASGI 3.0 HTTP testing.

---

## Step-by-Step Integration Workflow

Execute these steps in order and report a brief status table after completion:

### Step 1 — Environment & Drift Audit (Read-Only)
1. Check Python (`>=3.11`), virtual environments, and currently installed versions (`pip show meshworks omnibus-engine brain-engine opscryer`).
2. Check any local Git clones, internal forks, Kubernetes/Compose manifests, or CI pipelines referencing `meshworks`, `brain`, `omnibus`, or `opscryer`.
3. Identify any local customizations or env-var gaps (especially non-loopback auth requirements on Omnibus and `OPSCRYER_OMNIBUS_API_URL` / `OPSCRYER_TRUTH_MODE` on OpsCryer).
4. Share a short summary + upgrade plan with the user and confirm before Step 2.

### Step 2 — Install or Upgrade in Dependency Order
Install into the target virtual environment (or update internal repo pins/lockfiles if integrating into downstream Git repos):

```bash
# 1. Execution & Air-Gap Plane (install first)
pip install "git+https://github.com/nahallacman/meshworks.git@v2.0.1"

# 2. Knowledge, MLS & Skill Plane (use .[full] or .[server] if running the FastAPI server)
pip install "git+https://github.com/nahallacman/omnibus.git@v2.2.0"

# 3. Spatial Operations Cockpit (optional; add [server] if hosting the web UI/API)
pip install "git+https://github.com/nahallacman/opscryer.git@v2.1.0"
```

If this workspace tracks downstream clones or internal Git mirrors instead of `pip install`, sync the tagged trees cleanly onto a feature branch while preserving internal `.gitlab-ci.yml`, overlays, and org policies.

### Step 3 — Initialize or Migrate Local State Safely
- **Upgrading from legacy `~/.brain`:**
  ```bash
  python scripts/migrate_brain_to_omnibus.py --dry-run
  # Review planned copy actions with the user, then apply:
  python scripts/migrate_brain_to_omnibus.py --apply
  ```
- **Fresh local workstation setup:**
  ```bash
  omnibus init --mode local
  ```
- **Central API workstation setup:**
  ```bash
  omnibus init --mode central --url https://omnibus.example.internal
  ```

### Step 4 — Reconcile Config & Environment Variables
Check any local `.env`, container manifests, or Helm/Kustomize overlays for these v2 contracts:
- **Omnibus API (`0.0.0.0` bind):** Must configure at least one real auth mode (`OMNIBUS_OIDC_ISSUER` + `OMNIBUS_OIDC_AUDIENCE`, Kubernetes `TokenReview`, or `OMNIBUS_API_TOKEN` via secret mount), plus `OMNIBUS_ALLOWED_HOSTS` and `OMNIBUS_ALLOWED_ORIGINS` as needed.
- **OpsCryer -> Omnibus wiring:** Prefer `OPSCRYER_OMNIBUS_API_URL` (legacy `OPSCRYER_BRAIN_API_URL` still works). When `OPSCRYER_TRUTH_MODE=1` is enabled, ensure OpsCryer sends valid delegated/service credentials (`OPSCRYER_BRAIN_API_TOKEN_FILE` or OIDC forwarding) so `/api/v1/graph/catalog` does not fail closed with `503`.
- **External sources:** Verify `omnibus sources list` contains zero plaintext credentials (use `token_env` references only).

### Step 5 — Wire AI Clients (Zero Vendor Lock-In)
Connect whichever AI coding host(s) this workstation uses:

```bash
# Pick the host(s) in use: antigravity | vscode | cursor | claude-code | codex | mcp-json
omnibus integrate <host> --pin-python
# For repo-scoped hosts (vscode, cursor, claude-code), pass --target /path/to/repo
```

Remind the user to reload MCP servers in their IDE/client if the MCP config changed.

### Step 6 — Verify End-to-End & Report Back
Run offline checks and summarize exact pass/fail evidence:

```bash
omnibus --version
omnibus kg status
omnibus sources list
omnibus metrics
opscryer doctor
```

If local source checkouts exist, run each repository's offline air-gapped verification suite (`python scripts/ci_verify.py`) and confirm zero errors, zero leaks, and zero regressions on downstream configs before finishing.
