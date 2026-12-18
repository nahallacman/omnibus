<!-- SPDX-License-Identifier: Apache-2.0 -->
# Omnibus — IT & Cyber Security Review Package

**Package:** `omnibus-engine` (`2.0.0`, Apache-2.0) + Antigravity plugin adapter (`plugin/`)  
**Optional Companion:** `meshworks` (`2.0.1`, Apache-2.0, zero third-party runtime dependencies)  
**Target Runtime:** Python `>=3.11` | Local stdio MCP (`omnibus-mcp`) + pure-stdlib lifecycle hooks (`omnibus-hook`)  
**Scope Boundary:** Standalone `omnibus` + optional `meshworks` only (clean-room OSS, zero internal hostnames, zero external orchestrator/dashboard runtime coupling).

---

## 1. Executive Scope & Architecture

### What Omnibus Does

Omnibus is a local-first, governed Knowledge Graph and hierarchical AI skill-override engine exposed over the open **Model Context Protocol (MCP, stdio JSON-RPC 2.0)** and **SEP-1865** self-contained inspector UI. It solves three operational problems without sending raw private repositories or high-classification notes into cloud LLM prompts:

1. **Bounded Multi-Tier Knowledge Graph (`company` → `group` → `personal` → `project .ai/` → `project_local`):** Deterministic zero-LLM indexing of Git repos, Markdown docs, and local Obsidian vaults, returning small bounded slices (`omnibus_ask`, `omnibus_query`, `omnibus_relations`) instead of loading raw multi-tier JSON graphs or full document corpora into context.
2. **Hierarchical Skill Governance (`non_overridable` Locks):** Resolves AI skill precedence across tiers while mechanically preventing project-level or personal overrides from weakening company-locked policies (`omnibus_resolve_overrides`, `omnibus skills compare-scopes`).
3. **Fail-Closed MLS & Lifecycle Hygiene:** Enforces Bell-LaPadula Multi-Level Security (MLS) clearance clamping (`rank < 20` on cloud LLM hosts), automatic secret redaction/DLP on harvest, asymmetric write-queue governance for shared tiers, and pure-stdlib `PreToolUse` hygiene guards (`omnibus-hook`).

### Strict Component Scope

| Component | Review Scope | Runtime Dependencies | Notes |
|---|---|---|---|
| **`omnibus` (`omnibus-engine` + `plugin/`)** | **IN SCOPE** | `cryptography`, `PyJWT[crypto]`, `PyYAML` (+ transitive `cffi`, `pycparser`) | Core CLI (`omnibus`), stdio MCP server (`omnibus-mcp`), lifecycle hooks (`omnibus-hook`), Antigravity adapter (`plugin/`). Zero `brain`, `herdr`, or `opscryer` runtime coupling. |
| **`meshworks` (`2.0.1`)** | **IN SCOPE (Optional Companion)** | **Zero** (`dependencies = []`, Python stdlib only) | Optional air-gap socket trap, DNS-resolved SSRF IP-pinning, and MLS lattice helpers. Cleanly degrades offline when absent. |
| **External Orchestrators / Dashboards (`brain`, `herdr`, `opscryer`)** | **OUT OF SCOPE** | N/A | Not required and not runtime dependencies of `omnibus`. |

### Tooling vs. Data Separation

Omnibus enforces strict separation between **source code repositories** and **generated runtime state**:

- **External Data Directory:** All personal Knowledge Graphs (`curated-graph.json`), source registries (`sources.json`, mode `0600`), write queues, override consent ledgers, generated usage reports, empirical metrics ledgers (`omnibus_metrics.jsonl`, mode `0600`), annotations, and AEAD keystores live strictly outside source repositories under `~/.omnibus/data/` (configurable via `$OMNIBUS_DATA_DIR` or `$OMNIBUS_HOME/data/`).
- **Fail-Closed Repository Write Protection:** Direct KG writes targeting any Git repository outside `$OMNIBUS_HOME` are blocked (`TOOL_REPO_KG_WRITE_BLOCKED` in `src/omnibus_engine/platform/tier_storage.py` and `src/omnibus_engine/mcp/hooks.py`). Shared `group` and `company` tier updates are staged exclusively in isolated temporary Git worktrees via `src/omnibus_engine/kg/mr_stager.py` with `auto_merge: false`, `-c core.hooksPath=/dev/null`, and `GIT_TERMINAL_PROMPT=0`.

### Reviewed Plugin & Entrypoint Surface

| Surface | Key Files | Role |
|---|---|---|
| **Antigravity Adapter (`plugin/`)** | `plugin.json`, `mcp_config.json`, `hooks.template.json`, `agents/omnibus-curator.md`, `rules/AGENTS.md`, `skills/omnibus-{kg,obsidian}/SKILL.md` | Thin host manifest; `omnibus integrate antigravity` installs pinned-Python `mcp_config.json` and `hooks.json` without copying `hooks.template.json`. |
| **MCP & Hook Runtime** | `mcp/server.py`, `mcp/ask_tools.py`, `mcp/queue_tools.py`, `mcp/source_tools.py`, `mcp/hooks.py`, `mcp/delegation_guard.py`, `mcp/app_ui.py`, `mcp/assets/omnibus-app.html` | Bounded stdio JSON-RPC 2.0 server (4 MiB frame cap), pure-stdlib hooks (1 MiB stdin cap, fail-closed on malformed JSON), self-contained SEP-1865 inspector HTML. |
| **Security Primitives** | `security/mls_lattice.py`, `security/boundary_linter.py`, `security/capsules.py`, `security/aead_envelopes.py`, `security/harness_guard.py`, `platform/keystore.py` | Bell-LaPadula lattice + cloud clamp, No-Write-Down linter, unified DLP + RFC-3986 credential scrubber, AES-256-GCM envelopes, K8s/Helm/egress guards, `0600` private storage. |

---

## 2. Zero Call-Home & Network Egress Proof

### Static Zero-Telemetry Assertions

| Check | Result | Verification Source |
|---|---|---|
| Telemetry / analytics / crash-reporting / auto-update SDKs | **0** | `pyproject.toml` (`dependencies` has only `cryptography`, `PyJWT[crypto]`, `pyyaml`) |
| Third-party HTTP client libraries (`requests`, `httpx`, `aiohttp`) | **0** | `pyproject.toml` core dependencies; static grep across `src/` |
| External CDNs, fonts, images, or remote scripts in WebView UI | **0** | `src/omnibus_engine/mcp/assets/omnibus-app.html` — `http://` and `https://` hard-blocked by `scripts/ci_verify.py` |
| Network listening sockets opened by MCP plugin (`omnibus-mcp` / `omnibus-hook`) | **0** | Stdio JSON-RPC 2.0 only (`mcp/server.py`, `mcp/framing.py`) |
| Default bind address for optional ASGI API (`omnibus[server]`) | **`127.0.0.1` only** | `api/app.py` + `api/authz.py` refuses anonymous startup on non-loopback binds |
| Default outbound network calls on install, startup, or local KG/Obsidian usage | **0** | All remote harvesters/clients are opt-in and never invoked unless explicitly configured via CLI |

### Complete Static Egress Inventory (`omnibus` + `meshworks`)

Every network-capable callsite in both repositories uses Python stdlib (`urllib.request`, `http.client`, `socket`) and is gated behind explicit opt-in configuration:

| Module | Callsite(s) | Purpose & Guardrail | Default Active? |
|---|---|---|---|
| `omnibus_engine/harvesters/_http.py` | `guarded_urlopen` (`:89,112`) | Shared opt-in harvester HTTP helper: TLS `>=1.2`, corporate CA (`SSL_CERT_FILE`), no-redirect handler, `GitAndEgressGuard` + SSRF check | Opt-in only |
| `omnibus_engine/harvesters/{gitlab,kubernetes,oci_registry,prometheus,live_loader}.py` | `guarded_urlopen` | Opt-in external source harvesters (`token_env` indirection only; never invoked during local Git/Markdown/Obsidian sync) | Opt-in only |
| `omnibus_engine/harvesters/registry.py` | `HttpProbesHarvester` (`:194`) | Opt-in HTTP probe harvester; uses no-redirect opener + DNS-resolved SSRF check; `include_entry_points=False` by default | Opt-in only |
| `omnibus_engine/api/{auth,central_client,central_sync}.py` | `urlopen` / `guarded_urlopen` | Opt-in Central Server OIDC JWKS discovery, K8s `TokenReview`, and remote enclave sync (`allow_insecure_http` restricted to loopback) | Opt-in only |
| `omnibus_engine/api/{app,central_server}.py` | `uvicorn.run` / TLS socket | Optional HTTP API server (`omnibus[server]`); loopback default, fail-closed authz on non-loopback | Opt-in only |
| `omnibus_engine/kg/external_graphs.py` | `socket.getaddrinfo`, `urlopen` | Opt-in external graph federation with no-redirect + DNS SSRF validation | Opt-in only |
| `omnibus_engine/integrations/{gitlab_client,slack_watcher,herdr_client}.py` | `urlopen` | Opt-in CLI workflow integrations (MR sync, Slack webhook, optional local IPC); never called by `omnibus-mcp` or `omnibus-hook` | Opt-in only |
| `meshworks/providers.py` | `_pinned_create_connection` (`:75-112`) | Opt-in LLM provider HTTP adapter with DNS-resolved IP pinning, `ProxyHandler({})`, and `_NoRedirectHandler` | Opt-in only |
| `meshworks/preflight.py`, `meshworks/security.py` | `socket.getaddrinfo` | Opt-in zone reachability preflight & SSRF IP resolution check | Opt-in only |
| `meshworks/airgap.py` | `enforce_airgap_socket_trap` (`:146-253`) | **Defensive trap** — monkeypatches `socket.getaddrinfo`, `create_connection`, `connect`, `sendto`, `sendmsg` to fail on any non-loopback egress | Active in CI |

### Offline Reproduction Commands (Zero-Egress Verification)

Run in an isolated environment (or with network interface disabled):

```bash
# 1. Full CI gate: LF endings, OPSEC scan, module constraints, plugin hygiene,
#    version parity, and unit tests wrapped inside the air-gap socket trap
PYTHONPATH="" python3 scripts/ci_verify.py

# 2. Live 1-command security & zero-egress self-test
omnibus doctor --security
```

Any non-loopback `socket.connect`, `socket.create_connection`, or `socket.getaddrinfo` call during the unit suite raises `PermissionError("AIRGAP_TRAP_BLOCKED: ...")` immediately.

---

## 3. Security & Compliance Matrix (6 Pillars `[a]`–`[f]`)

### 6-Pillar Compliance Summary

| Pillar | Security Controls Enforced | Primary Code Evidence |
|---|---|---|
| **[a] Transport & Data-Flow Boundary** | Bounded stdio JSON-RPC 2.0 (4 MiB frame cap); zero MCP listening sockets; fail-closed `pre-tool-use` hooks (1 MiB stdin cap, deny on malformed JSON, `Path.resolve()` before checks, `.git` repo detection, `run_command` raw-KG & `harness_guard` enforcement); `OMNIBUS_APP_HTML` restricted to packaged assets; `vault_browser` confined strictly to CLI-registered roots (never `Path.home()`). | `mcp/framing.py`, `mcp/hooks.py`, `mcp/app_ui.py`, `security/harness_guard.py`, `harvesters/vault_browser.py` |
| **[b] Bell-LaPadula MLS & Cloud-Clamp (`< 20`)** | Fail-closed `_filter_by_clearance` (`None` → `SecurityLabel(rank=0)`); `DEFAULT_RANK_BANDS` sets `confidential` (`20–29`) `allow_external_cloud=False` & `require_human_quorum_to_lower=True`; `resolve_mcp_session_clearance(is_cloud_host=True)` clamps cloud hosts strictly `< 20` (`rank=19`); `SessionTaintTracker` prevents read-high/write-down; `central_mode` blocks merging `stream_only` enclave (`>= 40`) nodes into cloud MCP; `merge_personal_overlay` preserves monotonic MLS labels. | `security/mls_lattice.py`, `kg/curator.py`, `kg/central_mode.py`, `security/boundary_linter.py`, `harvesters/vault_browser.py` |
| **[c] Credential & Secret Hygiene** | Recursive dict+list scanning in `register_source` for forbidden secret keys AND value-level DLP + URL userinfo; `sources.json` written `0600` (`write_private_bytes`); expanded `_GIT_CREDENTIAL_URL_RE` catches single-userinfo (`https://token@host`) and non-HTTP DSNs (`postgres://`, `mysql://`, `redis://`, `amqp://`, `mongodb://`); unified DLP patterns across `capsules.py` & `obsidian.py` (AWS `AKIA`/`ASIA`, PGP private blocks, GCP `AIza`, JWT `eyJ`, Vault `hvs.`, PyPI/npm tokens, `Authorization: Basic`, Azure SAS) plus `tags`/`brain_refs` redaction. | `harvesters/sources.py`, `security/boundary_linter.py`, `security/capsules.py`, `harvesters/obsidian.py`, `platform/keystore.py` |
| **[d] Supply-Chain, Lockfile, SBOM & Air-Gap** | Hash-pinned `requirements-lock.txt` (`--require-hashes`) for full core PyPI closure (`cryptography`, `PyJWT`, `PyYAML`, `cffi`, `pycparser`); `include_entry_points=False` by default in `harvesters/registry.py`; `pin_python=True` by default in `omnibus integrate` with `validate_owned_stat` + `shlex.quote`; air-gap socket trap + version-parity check in `scripts/ci_verify.py`; CycloneDX SBOM (`syft`) + `grype --fail-on high` workflow. | `requirements-lock.txt`, `pyproject.toml`, `harvesters/registry.py`, `cli/cmd_integrations.py`, `scripts/ci_verify.py` |
| **[e] Policy #3 Least-Privilege MCP RBAC & Human Gates** | Over MCP: read tools are MLS-clamped (`< 20`); direct writes are restricted to local `personal` tier only; `group`/`company` proposals must use `omnibus_queue(action="enqueue")`; `direct` flag removed from MCP `omnibus_queue` schema and `approve`/`reject`/`clear` rejected over MCP (human CLI required); MCP `omnibus_sources` restricted to read-only `list`/`types`/`status` (human CLI required for `add`/`remove`/`sync`); `mr_stager.py` enforces `auto_merge: false`; `omnibus-curator.md` scoped to read + native `omnibus_*` tools only; untrusted harvested output wrapped in `<omnibus_untrusted_content>` delimiters with URL breakout scrubbing. | `mcp/server.py`, `mcp/queue_tools.py`, `mcp/ask_tools.py`, `kg/mr_stager.py`, `plugin/agents/omnibus-curator.md` |
| **[f] Distribution & STIG Hygiene** | Symlink-safe `atomic_write_text` (`O_CREAT \| O_EXCL \| O_NOFOLLOW`, CSPRNG temp suffix, `0600` option); private `0600` append-only audit/metrics logs (`append_private_line`); non-destructive JSON merge in `omnibus integrate` (never clobbers sibling host servers/hooks); clean `omnibus uninstall <host>`; mandatory `lease_signing_key` in `AEADEnvelopeStore` & `RemoteEnclaveStreamAdapter`; sanitized git subprocess env with `-c core.hooksPath=/dev/null` and `GIT_TERMINAL_PROMPT=0`; CI version parity across all 4 manifests/assets. | `store/factory.py`, `mcp/metrics.py`, `cli/cmd_integrations.py`, `security/aead_envelopes.py`, `kg/mr_stager.py`, `scripts/ci_verify.py` |

### All 12 Audit Findings — Remediation Traceability

| Finding | Severity | Remediation Summary |
|---|---|---|
| **CRIT-01** | Critical | Fail-closed `_filter_by_clearance` (`rank=0` on `None`), `confidential` (`20–29`) `allow_external_cloud=False`, `resolve_mcp_session_clearance` clamps cloud MCP `< 20`, threaded into `query`/`relations`/`ask`/`open_inspector`/`browse_vault`, `stream_only` (`>= 40`) blocked in cloud `central_mode`, `SessionTaintTracker` wired into `GraphCurator`. |
| **CRIT-02** | Critical | Removed `direct` from MCP `omnibus_queue` schema; rejected `approve`/`reject`/`clear` over MCP; blocked direct `group`/`company` mutations in `omnibus_add_node`/`add_edge`/`observe` (directing callers to `enqueue`); restricted MCP `omnibus_sources` to read-only `list`/`types`/`status`; routed shared-tier CLI syncs through `mr_stager`. |
| **HIGH-01** | High | Fail-closed `pre-tool-use` on malformed JSON + 1 MiB stdin cap; `Path.resolve()` before raw-KG/fixture checks; `.git` detection + generalized repo write guard in `tier_storage.py`; `run_command` raw-KG inspection; wired `ClusterBoundaryGuard` + `GitAndEgressGuard` into `hooks.py`; added `helm install`/`upgrade`, `kubectl sec`/`cm`/`configmaps`/`sa`/`serviceaccounts`, and fail-closed egress allowlist mode in `harness_guard.py`. |
| **HIGH-02** | High | Removed `Path.home()` from `vault_browser._allowed_roots()` (CLI-registered vault roots only); stopped MCP `omnibus_harvest_obsidian` from mutating `config.json` roots and removed arbitrary `output` param (locked inside `OMNIBUS_HOME/data/`); confined `omnibus_resolve_overrides(tier_dirs=...)` to registered tiers and active workspace. |
| **HIGH-03** | High | Recursive dict+list secret key + DLP + URL userinfo validation in `register_source`; `0600` `sources.json` via `write_private_bytes`; expanded `_GIT_CREDENTIAL_URL_RE` (`token@host` + non-HTTP DSNs); unified expanded DLP patterns across `capsules.py` & `obsidian.py` + `tags`/`brain_refs` redaction; monotonic MLS join in `merge_personal_overlay`. |
| **HIGH-04** | High | Default `pin_python=True` in `omnibus integrate` with `validate_owned_stat` + `shlex.quote` escaping; portable `python -m omnibus_engine.mcp.hooks` fallback; eliminated bare `PATH` hijack in generated host configs. |
| **HIGH-05** | High | Added hash-pinned `requirements-lock.txt` (`--require-hashes`); disabled `include_entry_points=False` by default in `harvesters/registry.py`; restricted `OMNIBUS_APP_HTML` to packaged assets only; documented CycloneDX SBOM (`syft`) + `grype --fail-on high` supply-chain gates. |
| **MED-01** | Medium | Enforced `_UNSAFE_URL_CHARS_RE` in `_sanitize_primary_url` to block Markdown link injection; wrapped untrusted harvested output in `<omnibus_untrusted_content>` tags; prevented repo-local `.ai/harness.yaml` from weakening company-locked policies. |
| **MED-02** | Medium | Hardened `atomic_write_text` (`O_CREAT \| O_EXCL \| O_NOFOLLOW`, CSPRNG suffix, symlink rejection, `0600`); routed metrics/audit logs through `append_private_line` (`0600`); non-destructive JSON config merge across all hosts; mandatory `lease_signing_key` in `AEADEnvelopeStore` and `RemoteEnclaveStreamAdapter`. |
| **MED-03** | Medium | Passed `-c core.hooksPath=/dev/null`, `GIT_TERMINAL_PROMPT=0`, and `resolve_harness_environment()` to every git subprocess in `mr_stager.py` & `tier_storage.py`; hardened `HttpProbesHarvester` with no-redirect opener + DNS SSRF validation; restricted `allow_insecure_http=True` in `central_mode.py` to loopback only. |
| **LOW-01** | Low | Replaced hardcoded `"2.0.0"` in `api/app.py` with `__version__`; added CI `verify_version_parity()` in `scripts/ci_verify.py` asserting exact parity across `pyproject.toml`, `plugin/plugin.json`, `src/omnibus_engine/__init__.py`, and `omnibus-app.html`; cleaned legacy naming residue. |
| **LOW-02** | Low | Expanded `PreToolUse` hook matchers (`omnibus_.*`, `grep_search`, `find_by_name`, cross-host shell/edit tools); removed arbitrary `write_file`/`run_command` from `plugin/agents/omnibus-curator.md` in favor of read + native `omnibus_*` MCP tools. |

### `delegation_guard` Default-OFF Opt-In Policy

The optional mechanical delegation enforcer (`src/omnibus_engine/mcp/delegation_guard.py`) defaults to **`enabled: False` (`mode: "off"`)**. Teammates receive all KG, MLS, credential, and repository-boundary protections without interrupting normal single-agent engineering workflows. Teams that want multi-agent delegation enforcement can opt in explicitly via `OMNIBUS_HOME/config.json` or `.ai/harness.yaml` (`delegation: {enabled: true, mode: hybrid}`). Subagent transcript detection scans initial transcript entries cleanly so Omnibus's own `SessionStart` banner never causes false positives, and repo-local `.ai/harness.yaml` cannot weaken company-locked policies.

### Honest Client-Hook Security Boundary

As documented in [SECURITY.md](../SECURITY.md), user-installed AI host hooks (`omnibus-hook`) are fast local hygiene guardrails, whereas host runtimes may fail open on hook execution timeout. Hard security confinement is therefore enforced structurally by Omnibus's server-side MCP/API MLS clearance clamping, tool-repo write guards, host native permission policies, and remote Git branch protection — never by a client hook alone.

### Supply-Chain Verification (Lockfile, SBOM & CVE Gate)

```bash
# 1. Deterministic hash-verified dependency install (Python >=3.11)
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements-lock.txt
.venv/bin/pip install --no-deps .

# 2. Generate CycloneDX SBOM & fail on High/Critical CVEs (run in CI or reviewer workstation)
syft dir:.venv -o cyclonedx-json=sbom-omnibus.cdx.json
grype sbom:sbom-omnibus.cdx.json --fail-on high
```

> **Note for POSIX Workstations:** Local keystore encryption uses `0600` private files under `OMNIBUS_HOME` (`file-0600-v1`) on POSIX and DPAPI on Windows. On STIG-hardened Linux workstations, pair `~/.omnibus` with OS full-disk encryption (LUKS) or an encrypted home directory as the compensating control for local key material at rest.

---

## 4. Optional Companion (`meshworks`)

`meshworks` (`2.0.1`, Apache-2.0, Python `>=3.11`) is an optional, clean-room companion library with:

- **Zero Third-Party Runtime Dependencies (`dependencies = []`):** Pure Python standard library under `src/meshworks/` (`<= 600` LOC per module).
- **Zero Listening Sockets:** Library + CLI utilities only; opens no server ports.
- **Concrete Security Primitives Provided to Omnibus:**
  - `meshworks.airgap.enforce_airgap_socket_trap()`: Blocks non-loopback `socket.getaddrinfo`, `create_connection`, `connect`, `sendto`, and `sendmsg` calls during air-gapped verification.
  - `meshworks.security`: Bell-LaPadula cloud-clamp constant (`MLS_EXTERNAL_CLOUD_CLAMP_RANK = 20`), DNS-resolved SSRF IP-pinning & 3xx redirect rejection (`meshworks.providers`), symlink-safe bundle containment, and credential redaction with SHA-256 provenance fingerprints.
- **Clean Offline Degradation:** If `meshworks` is not installed, `omnibus` operates normally (`meshworks_client.has_meshworks() == False`), and `scripts/ci_verify.py` automatically engages its built-in pure-stdlib `_fallback_airgap_socket_trap()`.

---

## 5. 5-Minute Evaluator Try-It Walkthrough

Every step below runs **100% locally and offline** with no external orchestrator or dashboard repositories.

### Step 1 — Clean Hash-Verified Install & Host Integration (~1 min)

```bash
python3 -m venv /tmp/omnibus-eval-venv
/tmp/omnibus-eval-venv/bin/pip install --require-hashes -r requirements-lock.txt
/tmp/omnibus-eval-venv/bin/pip install --no-deps .

# Optional: install pure-stdlib companion meshworks if present locally
# /tmp/omnibus-eval-venv/bin/pip install --no-deps /path/to/meshworks

# Install Antigravity plugin adapter (pins Python executable by default; non-destructive merge)
/tmp/omnibus-eval-venv/bin/omnibus integrate antigravity
```

### Step 2 — 1-Command Security & Air-Gap Self-Test (~30 sec)

```bash
# Proves pinned Python, 0600 private storage, MCP stdio handshake, cloud-clamp < 20,
# blocked MCP shared-tier/direct writes, and air-gap compliance:
/tmp/omnibus-eval-venv/bin/omnibus doctor --security

# Optional full CI gate (version parity + OPSEC + plugin hygiene + air-gapped unit suite):
PYTHONPATH="" /tmp/omnibus-eval-venv/bin/python3 scripts/ci_verify.py
```

### Step 3 — Local Markdown / Obsidian Indexing & Deterministic Queries (~1.5 min)

```bash
# Register and sync a local Markdown directory (or Obsidian vault) into personal tier only
/tmp/omnibus-eval-venv/bin/omnibus sources add \
  --id eval-docs --type markdown_docs --tier personal --path ./docs
/tmp/omnibus-eval-venv/bin/omnibus sources sync --id eval-docs

# Or harvest a local Obsidian vault (auto-excludes .obsidian/.trash/Private/.git and redacts secrets):
# /tmp/omnibus-eval-venv/bin/omnibus kg harvest-obsidian --vault /path/to/vault

# Deterministic zero-LLM lookup (same router backing MCP `omnibus_ask` and `omnibus_query`):
/tmp/omnibus-eval-venv/bin/omnibus kg ask "how does Omnibus enforce MLS cloud clamping"
/tmp/omnibus-eval-venv/bin/omnibus kg query "security" --limit 5
```

### Step 4 — Verify `non_overridable` Policy Lock Enforcement (~1 min)

```bash
# Compare skill override precedence across tiers (company locks cannot be overridden by project/personal):
/tmp/omnibus-eval-venv/bin/omnibus skills compare-scopes \
  --company-dir ./example-repos/company-skills \
  --personal-dir ./example-repos/personal-skills
```

In an active MCP session, `omnibus_resolve_overrides` reports active locks and blocked override attempts, while `omnibus-hook pre-tool-use` mechanically blocks direct reads/edits of raw `curated-graph.json` and `--auto-merge` commands.

### Step 5 — 0-Token Usage & Effectiveness Telemetry (~30 sec)

```bash
# Zero-LLM usage report and empirical effectiveness scorecard (stored strictly in ~/.omnibus/data/):
/tmp/omnibus-eval-venv/bin/omnibus usage report
/tmp/omnibus-eval-venv/bin/omnibus metrics
```

### Step 6 — Clean Removal (~30 sec)

```bash
# Removes Omnibus entries cleanly while preserving unrelated host MCP servers and hooks:
/tmp/omnibus-eval-venv/bin/omnibus uninstall antigravity
rm -rf /tmp/omnibus-eval-venv
```
