<!-- SPDX-License-Identifier: Apache-2.0 -->
# Omnibus (`omnibus-engine`)

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Security](https://img.shields.io/badge/Security-Bell--LaPadula_MLS-7C3AED.svg)](SECURITY.md)
[![Air-Gapped](https://img.shields.io/badge/Verification-Air--Gapped_CI-15803D.svg)](scripts/ci_verify.py)
[![MCP](https://img.shields.io/badge/Protocol-Open_MCP_%2B_SEP--1865-0F766E.svg)](README.md#3-connect-any-ai-client-zero-vendor-lock-in)

**Omnibus** (`omnibus-engine`) is a **governed, clearance-enforced Knowledge, Skill & State Plane** for engineering teams and AI agents. It unifies broad company directives with local group, personal, project `.ai/`, and **Obsidian vault** overrides in a single deterministic engine—while keeping pinned `non_overridable` security baselines and Bell-LaPadula `(rank, compartments)` isolation intact.

Omnibus serves as the **Knowledge & State Pillar** alongside **[Meshworks](https://github.com/nahallacman/meshworks)** (Execution & Air-Gap Plane) and **[OpsCryer](https://github.com/nahallacman/opscryer)** (Spatial Knowledge Graph & Live-Ops Cockpit).

---

## Architecture

```mermaid
flowchart LR
  subgraph Tiers["Layered Precedence (company < group < personal < project .ai/)"]
    CO["Company Directives<br/>(+ non_overridable security floors)"]
    GR["Group / Team Overrides"]
    PE["Personal Layer +<br/>Obsidian Vault Harvester"]
    PR["Repository .ai/ &amp; .ai/local/"]
  end

  subgraph Engine["Omnibus Core Engine (omnibus-engine)"]
    MLS["Bell-LaPadula MLS Lattice<br/>(rank 0-50, compartments)<br/>AEAD Envelopes • M-of-N Capsules"]
    KG["Unified Knowledge Graph &amp;<br/>Zero-AI Harvesters (K8s, Prom, GitLab, Obsidian)"]
    STORE["Multi-Replica State Store<br/>SQLite WAL / PostgreSQL Advisory Locks"]
    API["Live API &amp; Central Sync<br/>OIDC JWKS • K8s TokenReview • FastAPI"]
  end

  subgraph Consumers["Vendor-Neutral Consumers & Open Adapters"]
    HOSTS["Any MCP / Hook Host<br/>VS Code • Cursor • Claude Code • Codex • Antigravity"]
    OC["OpsCryer<br/>Spatial Cockpit (:8088)"]
    MW["Meshworks (&gt;=2.0)<br/>Air-Gap &amp; Model Casting"]
  end

  CO --> MLS
  GR --> MLS
  PE --> KG
  PR --> MLS
  MLS --> KG --> STORE --> API
  API --> HOSTS
  API --> OC
  KG --> MW
```

---

## Why Omnibus Is Different from Generic Chatbot Memory

| Capability | Details |
| :--- | :--- |
| **Hierarchical Override Precedence** | Compiles `company` (`1`) < `group` (`2`) < `personal` (`3`) < `project .ai/` (`4`) < `project_local .ai/local/` (`5`) deterministically—teams and individuals can override company defaults for their specific area while `non_overridable` security baselines stay pinned. |
| **Bell-LaPadula MLS Lattice & Storage Isolation** | Enforces `(rank 0-50, compartments)` dominance across nodes and skills (`src/omnibus_engine/security/mls_lattice.py`). Central sync filters slices server-side, stores ranks `< 40` in AES-256-GCM HKDF envelopes (`cryptography`), and streams ranks `>= 40` in memory only. |
| **Deterministic Natural-Language Router (`omnibus_ask`)** | Runs a **fast deterministic zero-LLM keyword + graph router** (`src/omnibus_engine/kg/system1_nl.py`) compiled directly from your harvested sources, routing natural-language questions (`omnibus_ask`, `omnibus kg ask`, and `omnibus_query`) across blast radius, incident triage, runbooks, ownership, and governance overrides at **`0` LLM tokens**, with fail-closed escalation hints, a pluggable `register_predicate_scorer` hook, and automatic optional `meshworks` triage enrichment. |
| **Extensible Multi-Source Harvesters & Vault Browser** | Unifies **4-layer Git repos** (`company` < `group` < `personal` < `project .ai/`), **Obsidian vaults** (`omnibus kg vaults`, `omnibus_browse_vault`), Markdown docs/ADRs, and ready-to-enable **Kubernetes / GitLab / Backstage** connectors behind one `HarvesterPlugin` contract + Python `omnibus.harvesters` entry points (`omnibus sources add\|sync`), tracking raw-corpus bytes indexed so `omnibus_metrics` measures **bounded MCP query slices vs. loading full raw multi-tier KG JSON or raw skill corpora into context**. |
| **Zero-Lock-In Multi-Host Integration** | Core capabilities run standalone (with **Meshworks optional but recommended** via `pip install "omnibus-engine[meshworks]"`) over **open stdio MCP**, **SEP-1865 MCP App UI**, and **auto-detecting stdlib hooks** (`omnibus-hook --format auto\|generic\|claude-code\|cursor\|antigravity`). Thin adapters wire **VS Code, Cursor, Claude Code, Codex CLI, Antigravity (CLI & GUI), or standalone shells** via `omnibus integrate <host>` (pinning your active Python interpreter by default via `--pin-python` with non-destructive JSON/TOML config merges) and remove cleanly via `omnibus uninstall <host>`. The optional side-task delegation hook (`delegation_guard`) is **OFF by default** (`enabled: false`, `mode: off`) and opt-in via `.ai/harness.yaml` (`delegation:`) or `OMNIBUS_HOME/config.json`. |
| **Multi-Replica Ready & Air-Gap Verified** | Pluggable `SQLiteStore` (WAL) and `PostgresStore` (advisory locks), pluggable `K8s TokenReview` + `OIDC JWKS` + constant-time bearer auth, Backstage `v1alpha1` YAML export, and sub-second air-gapped unit tests (`meshworks.airgap.enforce_airgap_socket_trap()`). |
| **Tool-Repo Data Separation & Least-Privilege MCP** | Fails closed (`TOOL_REPO_KG_WRITE_BLOCKED`) if any mutation targets a code repository—keeping real organizational knowledge outside source repos under `OMNIBUS_HOME` (`~/.omnibus`). MCP reads enforce cloud clearance `< 20`, MCP writes stay local to `personal` or enqueue proposals via `omnibus_queue(action="enqueue")`, and `group`/`company` queue approvals (`omnibus kg queue approve\|reject`) and `omnibus sources add\|sync` run via human CLI. |
| **0-Token Weekly Usage & Complexity CLI** | Pure-stdlib `omnibus usage report` and `omnibus usage annotate` track weekly usage and task complexity at **`0` LLM tokens**, maintaining Tooling vs. Data separation under `~/.omnibus/data/` (or `$OMNIBUS_DATA_DIR`, `$OMNIBUS_HOME/data`, `$XDG_DATA_HOME/omnibus/`). |

---

## Quickstart

### 0. 60-Second Self-Contained Showcase (Zero Mutation to `~/.omnibus`)

Run the end-to-end demo against the bundled synthetic [`examples/sample-vault/`](examples/sample-vault/) inside an isolated temporary `OMNIBUS_HOME`:

```bash
python scripts/demo_quickstart.py
```

In a single command, it bootstraps local tiers, proves legal skill overrides alongside a blocked `non_overridable` company security floor, harvests the sample Obsidian vault, verifies `Private/` exclusion (`0` canary hits) and automatic `[REDACTED_TOKEN]` secret scrubbing, validates all tiers, and runs a 2-hop relation traversal around `Payments Service`. See [docs/DEMO_WALKTHROUGH.md](docs/DEMO_WALKTHROUGH.md) for the full interactive walkthrough.

### 1. Local Standalone Mode (Python `>= 3.11`)

Core Omnibus installs standalone from standard PyPI dependencies alone (`meshworks` is **optional but recommended** via `.[meshworks]` for model casting, triage enrichment, and air-gap benchmark extras):

```bash
# Install Omnibus standalone (or `pip install -e ".[full]"` with recommended Meshworks + API server)
pip install -e .

# Bootstrap isolated local workstation storage under ~/.omnibus
omnibus init --mode local

# Register & sync multiple sources via human CLI (4-layer Git repos + Obsidian; add K8s & GitLab anytime)
omnibus sources types
omnibus sources add --id work-4layer --type git_layers \
  --company /path/to/company-repo --group /path/to/team-repo \
  --personal /path/to/personal-repo --project /path/to/project-repo
omnibus sources add --id my-vault --type obsidian_vault --path examples/sample-vault
omnibus sources sync

# Fast deterministic zero-LLM Ask, bounded queries, 2-hop relations, OpsCryer deep links, and tier validation
omnibus kg status
omnibus kg ask "How do we rotate TLS certs for payments?"
omnibus kg query "payments-api" --limit 8
omnibus kg relations "Payments Service" --depth 2 --open
omnibus kg link "Payments Service" --view local_links --depth 2 --open
omnibus kg validate
omnibus metrics
```

### 2. Discover & Harvest a Local Obsidian Vault (Personal Tier)

```bash
# Auto-discover local Obsidian vaults (Omnibus config, Obsidian app registry, common folders)
omnibus kg vaults

# Zero-AI deterministic harvest (wikilinks -> edges, YAML frontmatter -> MLS/domain metadata)
omnibus kg harvest-obsidian --vault examples/sample-vault

# Optionally persist to a dedicated output file with extra folder exclusions
omnibus kg harvest-obsidian \
  --vault "/path/to/MyObsidianVault" \
  --output "$HOME/.omnibus/data/obsidian-personal-graph.json" \
  --exclude "Journal,Scratch"
```

GUI MCP hosts also expose an interactive **Vault Browser** inside the SEP-1865 Inspector (`omnibus_open_inspector` -> **Obsidian Vault** tab / `omnibus_browse_vault`) with one-click detected vault chips, read-only folder navigation, secret-redacted `.md` note previews, and one-click harvesting.

### 3. Connect Any AI Client (Zero Vendor Lock-In)

All Omnibus capabilities live in the **vendor-neutral core** (`omnibus` CLI, `omnibus-mcp` open stdio MCP server, `omnibus-hook` multi-host policy engine, and `ui://omnibus/app.html` SEP-1865 UI). Generate or install a thin adapter for whichever client you use—`omnibus integrate <host>` pins your active Python interpreter by default (`--pin-python`) to prevent `PATH` hijacking and performs non-destructive JSON/TOML config merges:

```bash
pip install -e .
omnibus init --mode local

# Pick your host (zero vendor lock-in — all share the exact same core):
omnibus integrate vscode        # Writes .vscode/mcp.json
omnibus integrate cursor        # Writes .cursor/mcp.json
omnibus integrate claude-code   # Writes .mcp.json + .claude/settings.local.json (MCP + hooks)
omnibus integrate codex         # Emits Codex CLI [mcp_servers.omnibus] TOML
omnibus integrate mcp-json      # Writes generic mcp.json (Claude Desktop, Windsurf, Zed, etc.)
omnibus integrate antigravity   # Installs thin plugin/ bundle for agy CLI + GUI

# Self-check & security audit (pinned Python, 0600 permissions, MCP handshake,
# cloud-clamp < 20, blocked shared-tier MCP writes, zero-egress air-gap compliance):
omnibus doctor
omnibus doctor --security

# Clean removal (removes only Omnibus entries, preserving sibling MCP servers/hooks):
omnibus uninstall <host>
```

The optional side-task delegation enforcer (`delegation_guard`) is **OFF by default** (`enabled: false`, `mode: off`). Opt in via `.ai/harness.yaml` (`delegation:`) or `OMNIBUS_HOME/config.json`; child subagents are exempt automatically and `"do it inline"` bypasses it for a single turn.

Inspect live latency, bounded query slice counters, overrides resolved, and blocked violations anytime with `omnibus metrics` or `python scripts/benchmark_mcp_and_hooks.py`. See [plugin/README.md](plugin/README.md) for optional Antigravity plugin packaging details.

### 4. Run the Live API Server, Pair with OpsCryer, or Build Container

```bash
# Start the local FastAPI / Uvicorn server on 127.0.0.1:8091
# Set OMNIBUS_INCLUDE_LOCAL_TIERS=1 to merge local company/group/personal tiers (including Obsidian notes) into /api/v1/graph/catalog
OMNIBUS_INCLUDE_LOCAL_TIERS=1 OMNIBUS_API_TOKEN="change-me" \
  uvicorn omnibus_engine.api.app:create_app --factory --host 127.0.0.1 --port 8091

# Point OpsCryer at your live Omnibus API and open a 2-hop focus view directly from CLI:
OPSCRYER_OMNIBUS_API_URL="http://127.0.0.1:8091"
omnibus kg relations "Payments Service" --depth 2 --open

# Or build the hardened non-root UID 1000 container image
docker build -f containers/Dockerfile.api -t omnibus-engine:2.0.0 .
```

### 5. Central Mode with OIDC Clearance Filtering

```bash
# Authenticate via OIDC device flow and pull your clearance-filtered encrypted slice
omnibus init --url https://omnibus.example.org:8443
omnibus central sync
omnibus kg query "runbook"
```

### 6. 0-Token Weekly Usage & Complexity CLI

Track weekly tool usage and annotate task complexity with zero LLM calls (pure stdlib, maintaining Tooling vs. Data separation under `~/.omnibus/data/` by default, or `$OMNIBUS_DATA_DIR`, `$OMNIBUS_HOME/data`, `$XDG_DATA_HOME/omnibus/`):

```bash
omnibus usage report
omnibus usage annotate
```

---

## Reproducible Local Measurements

Reproduce live measurements locally via `python scripts/benchmark_mcp_and_hooks.py` or inspect live session counters with `omnibus metrics`:

| Metric | Local Measurement | What It Demonstrates |
| :--- | :--- | :--- |
| **Bounded Context Slicing** | **Measured via `omnibus metrics`** | Bounded MCP query slices vs. loading full raw multi-tier KG JSON or raw skill corpora into context. |
| **MCP Query Latency (p50)** | **`3.7 ms`** | Persistent stdio JSON-RPC `omnibus_query` lookup across multi-tier graphs (`benchmark_mcp_and_hooks.py`). |
| **Lifecycle Hook Overhead (p50)** | **`~45 ms`** | Stdlib `python -S` `SessionStart` & `PreToolUse` mechanical guardrails across hosts. |

---

## Verification & Quality Gates

```bash
python scripts/ci_verify.py
```

The offline verification gate enforces:
- **Air-gapped unit execution:** All unit tests run inside `meshworks.airgap.enforce_airgap_socket_trap()` (blocking outbound DNS/sockets).
- **Plugin & Public Clean-Room Hygiene:** Validates [`plugin/plugin.json`](plugin/plugin.json) schema, logo asset, agents, skills, rules, and zero private/internal metadata leaks.
- **Architectural invariants:** `<= 700` LOC per production module, 100% `SPDX-License-Identifier: Apache-2.0` headers, strict `LF` line endings, and a single OS-branching boundary (`src/omnibus_engine/platform/adapter.py`).

---

## Ecosystem & Documentation

- **[Meshworks](https://github.com/nahallacman/meshworks)** — Execution, model casting, and air-gap enforcement plane (`meshworks>=2.0`)
- **[OpsCryer](https://github.com/nahallacman/opscryer)** — Zero-build spatial knowledge graph and live-ops cockpit
- [docs/DEMO_WALKTHROUGH.md](docs/DEMO_WALKTHROUGH.md) — 60-second showcase demo, interactive Obsidian Vault Browser, and OpsCryer pairing
- [examples/sample-vault/Home.md](examples/sample-vault/Home.md) — 100% synthetic public sample Obsidian vault
- [plugin/README.md](plugin/README.md) — Antigravity plugin installation and Obsidian pairing
- [SECURITY.md](SECURITY.md) — Threat model, MLS isolation, and vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) — Local workflow, invariants, and commit conventions
- [CHANGELOG.md](CHANGELOG.md) — Release history (`v2.0.0` initial public release)
- [docs/HARVESTER_PLUGINS_AND_ASK_API.md](docs/HARVESTER_PLUGINS_AND_ASK_API.md) — Harvester plugin architecture and `/api/v1/ask`
- [docs/OPERATOR_GUIDE.md](docs/OPERATOR_GUIDE.md) — Operational deployment and central sync guide

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
