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
    MLS["Bell-LaPadula MLS Lattice<br/>(rank 0-100, compartments)<br/>AEAD Envelopes • M-of-N Capsules"]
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
| **Bell-LaPadula MLS Lattice & Storage Isolation** | Enforces `(rank 0-100, compartments)` dominance across nodes and skills (`src/omnibus_engine/security/mls_lattice.py`). Central sync filters slices server-side, stores ranks `< 40` in AES-256-GCM HKDF envelopes (`cryptography`), and streams ranks `>= 40` in memory only. |
| **System-1 Decision Tree Natural-Language Q&A** | Dynamically compiles a calibrated System-1 Decision Tree (`src/omnibus_engine/kg/system1_nl.py`) directly from your harvested sources, routing natural-language questions (`omnibus_ask`, `omnibus kg ask`, and `omnibus_query`) across blast radius, incident triage, runbooks, ownership, and governance overrides with logistic-sigmoid confidence + Shannon entropy `H(p)` at **`0` LLM tokens**, fail-closed System-2 escalation hints, a pluggable `register_predicate_scorer` hook, and automatic optional `meshworks` triage enrichment. |
| **Extensible Multi-Source Harvesters & Vault Browser** | Unifies **4-layer Git repos** (`company` < `group` < `personal` < `project .ai/`), **Obsidian vaults** (`omnibus kg vaults` + interactive Vault Browser), Markdown docs/ADRs, and ready-to-enable **Kubernetes / GitLab / Backstage** connectors behind one `HarvesterPlugin` contract + Python `omnibus.harvesters` entry points (`omnibus sources add\|sync`), tracking exact raw-corpus bytes indexed so `omnibus_metrics` proves up to `99.6%` lookup token reduction on measured corpus benchmarks. |
| **Zero-Lock-In Multi-Host Integration** | Core capabilities run standalone (with **Meshworks optional**, installed from its tagged GitHub release via `pip install "git+https://github.com/nahallacman/meshworks.git@v2.0.1"` rather than PyPI) over **open stdio MCP**, **SEP-1865 MCP App UI**, and **auto-detecting stdlib hooks** (`omnibus-hook --format auto\|generic\|claude-code\|cursor\|antigravity`). Thin adapters wire **VS Code, Cursor, Claude Code, Codex CLI, Antigravity (CLI & GUI), or standalone shells** in one command (`omnibus integrate <host>`). |
| **Multi-Replica Ready & Air-Gap Verified** | Pluggable `SQLiteStore` (WAL) and `PostgresStore` (advisory locks), pluggable `K8s TokenReview` + `OIDC JWKS` + constant-time bearer auth, Backstage `v1alpha1` YAML export, and sub-second air-gapped unit tests (`meshworks.airgap.enforce_airgap_socket_trap()`). |
| **Tool-Repo Data Separation** | Fails closed (`TOOL_REPO_KG_WRITE_BLOCKED`) if any mutation targets a code repository—keeping real organizational knowledge outside source repos under `OMNIBUS_HOME` (`~/.omnibus`). |

---

## Quickstart

### 0. 60-Second Self-Contained Showcase (Zero Mutation to `~/.omnibus`)

Run the end-to-end colleague demo against synthetic 4-layer Git repos plus the bundled [`examples/sample-vault/`](examples/sample-vault/) inside an isolated temporary `OMNIBUS_HOME`:

```bash
# Crisp executive terminal summary table for live demos
python scripts/demo_quickstart.py --pretty

# Or emit the full machine-readable JSON proof
python scripts/demo_quickstart.py
```

In under a second, the showcase proves:
- **Multi-Source Zero-AI Harvest:** Combines synthetic **4-layer Git repos** (`company`, `group`, `personal`, `project`) with the bundled **Obsidian / Markdown vault** (`examples/sample-vault/`).
- **Empirical Token Reduction (up to `99.6%` on measured corpus benchmarks):** In the compact 60-second synthetic showcase, naive full-corpus load (`~16.7k` tokens) drops to a bounded single-lookup `omnibus_query` MCP response (`~620` tokens, `~96%` reduction); the larger reproducible multi-tier benchmark (`scripts/benchmark_mcp_and_hooks.py`) measures up to **`99.6%`** context reduction.
- **`4/4` System-1 `0`-LLM-Token Natural-Language Q&A + Fail-Closed Escalation:** Answers runbook how-to, 2-hop blast radius, `503` incident triage, and skill-override governance questions at `0` LLM tokens with calibrated confidence/entropy, and returns `escalate_to_system2: true` on out-of-scope prompts.
- **Governance, DLP & Graph Proofs:** Verifies legal tier overrides alongside a blocked `non_overridable` company floor, `Private/` exclusion (`0` canary hits), automatic `[REDACTED_TOKEN]` secret scrubbing, tier validation, and 2-hop relation traversal around `Payments Service`.

See [docs/DEMO_WALKTHROUGH.md](docs/DEMO_WALKTHROUGH.md) for the full interactive walkthrough.

### 1. Local Standalone Mode (Python `>= 3.11`)

Core Omnibus installs standalone from standard PyPI dependencies alone (`pip install -e .` for CLI/MCP/hooks, or `pip install -e ".[server]"` to add FastAPI/Uvicorn). **Meshworks** is an optional companion distributed via tagged GitHub releases rather than PyPI (intentionally omitted from PyPI extras to prevent dependency confusion); install it via `pip install "git+https://github.com/nahallacman/meshworks.git@v2.0.1"` for model casting, System-1 triage enrichment, and air-gap benchmark extras:

```bash
# Install standalone CLI, MCP server, hooks, and local harvesters
pip install -e .
# Optional: add FastAPI/Uvicorn API server -> pip install -e ".[server]"
# Optional: add Meshworks from tagged GitHub release (not PyPI)
# pip install "git+https://github.com/nahallacman/meshworks.git@v2.0.1"

# Bootstrap isolated local workstation storage under ~/.omnibus
omnibus init --mode local

# Register & sync sources (try examples/sample-vault immediately; add 4-layer Git repos, K8s & GitLab anytime)
omnibus sources types
omnibus sources add --id my-vault --type obsidian_vault --path examples/sample-vault
# Optional: add your 4-layer Git repositories alongside Obsidian
# omnibus sources add --id work-4layer --type git_layers \
#   --company /path/to/company-repo --group /path/to/team-repo \
#   --personal /path/to/personal-repo --project /path/to/project-repo
omnibus sources sync

# System-1 natural-language Ask, bounded queries, 2-hop relations, OpsCryer deep links, and tier validation
omnibus kg status
omnibus kg ask "How do we rotate TLS certs for payments?"
omnibus kg query "Payments Service" --limit 8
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

All Omnibus capabilities live in the **vendor-neutral core** (`omnibus` CLI, `omnibus-mcp` open stdio MCP server, `omnibus-hook` multi-host policy engine, and `ui://omnibus/app.html` SEP-1865 UI). Generate or install a thin adapter for whichever client you use:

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
```

For zero-preinstall Antigravity installs (Tier 2), the standalone plugin distribution uses Antigravity's bundled `agy-node` cross-OS launcher (`scripts/launch_python.cjs`) to self-install a version-pinned virtual environment inside `$PLUGIN_DATA/venv` automatically (probing Python `>= 3.11` and skipping Windows Store stubs). Public Tier 2 hooks stay narrowly scoped to file read/write tools only (`run_command` stripped from both `PreToolUse` and `PostToolUse`), and optional delegation or auto-merge governance guards remain **disabled by default** unless explicitly opted in via `.ai/harness.yaml` or `OMNIBUS_GOVERNANCE_MODE=strict` (see [PRIVACY.md](PRIVACY.md) and [SECURITY.md](SECURITY.md)).

Inspect real measured latency, context tokens saved, overrides resolved, and blocked violations anytime with `omnibus metrics` or `python scripts/benchmark_mcp_and_hooks.py`. See [plugin/README.md](plugin/README.md) for optional Antigravity plugin packaging details.

### 4. Run the Live API Server, Pair with OpsCryer, or Build Container

Install server extras first (`pip install -e ".[server]"`), then launch the hardened FastAPI/Uvicorn factory (`--factory` is required):

**POSIX (Linux / macOS — Bash):**

```bash
pip install -e ".[server]"

# Set OMNIBUS_INCLUDE_LOCAL_TIERS=1 to merge local company/group/personal tiers (including Obsidian notes) into /api/v1/graph/catalog
export OMNIBUS_INCLUDE_LOCAL_TIERS=1
export OMNIBUS_API_TOKEN="change-me"
uvicorn omnibus_engine.api.app:create_app --factory --host 127.0.0.1 --port 8091
```

**Windows (PowerShell):**

```powershell
pip install -e ".[server]"
$env:OMNIBUS_INCLUDE_LOCAL_TIERS = "1"
$env:OMNIBUS_API_TOKEN = "change-me"
uvicorn omnibus_engine.api.app:create_app --factory --host 127.0.0.1 --port 8091
```

**Pairing with OpsCryer & Container Build:**

- **`OPSCRYER_OMNIBUS_API_URL`** is read by **OpsCryer** so OpsCryer fetches `/api/v1/graph/catalog` from Omnibus (`http://127.0.0.1:8091`).
- **`OMNIBUS_OPSCRYER_URL`** is read by **`omnibus kg relations` / `omnibus kg link`** to build clickable OpsCryer deep links (defaults to `http://127.0.0.1:8088`).

```bash
# In your OpsCryer terminal:
export OPSCRYER_OMNIBUS_API_URL="http://127.0.0.1:8091"

# In your Omnibus terminal (optional override if OpsCryer is not on http://127.0.0.1:8088):
export OMNIBUS_OPSCRYER_URL="http://127.0.0.1:8088"
omnibus kg relations "Payments Service" --depth 2 --open

# Or build the hardened non-root UID 1000 read-only container image
docker build -f containers/Dockerfile.api -t omnibus-engine:local .
```

### 5. Central Mode with OIDC Clearance Filtering

```bash
# Authenticate via OIDC device flow and pull your clearance-filtered encrypted slice
omnibus init --url https://omnibus.example.org:8443
omnibus central sync
omnibus kg query "runbook"
```

---

## Measured Benchmark Metrics

Reproduce live measurements locally via `python scripts/benchmark_mcp_and_hooks.py` or inspect live session counters with `omnibus metrics`:

| Metric | Measured Performance | What It Proves |
| :--- | :--- | :--- |
| **Context Reduction** | **Up to `99.6%`** | Bounded MCP queries vs. reading full raw multi-tier KG JSON files into agent context ([benchmark script](scripts/benchmark_mcp_and_hooks.py)). |
| **MCP Query Latency (p50)** | **`3.7 ms`** | Persistent stdio JSON-RPC `omnibus_query` lookup across multi-tier graphs. |
| **Lifecycle Hook Overhead (p50)** | **`~45 ms`** | Stdlib `python -S` `SessionStart` & `PreToolUse` mechanical guardrails across hosts. |

---

## Verification & Quality Gates

```bash
python scripts/ci_verify.py
```

The offline verification gate enforces:
- **Air-gapped unit execution:** All unit tests run inside `meshworks.airgap.enforce_airgap_socket_trap()` (blocking outbound DNS/sockets).
- **Plugin & Public Clean-Room Hygiene:** Validates [`plugin/plugin.json`](plugin/plugin.json) schema, logo asset, agents, skills, concise `<150`-word always-on rules, MCP tool `annotations` and jargon-free schemas across all 15 `omnibus_*` tools, SEP-1865 `omnibus-app.html` framing/theme/resize and air-gap CSP guards, [`PRIVACY.md`](PRIVACY.md), [`SECURITY.md`](SECURITY.md), [`NOTICE.md`](NOTICE.md) third-party license disclosures, and zero private/internal metadata leaks.
- **Architectural invariants:** `<= 700` LOC per production module, 100% `SPDX-License-Identifier: Apache-2.0` headers, strict `LF` line endings, and a single OS-branching boundary (`src/omnibus_engine/platform/adapter.py`).

---

## Ecosystem & Documentation

- **[Meshworks](https://github.com/nahallacman/meshworks)** — Execution, model casting, and air-gap enforcement plane (optional companion installed from tagged GitHub release, not PyPI)
- **[OpsCryer](https://github.com/nahallacman/opscryer)** — Zero-build spatial knowledge graph and live-ops cockpit
- [docs/DEMO_WALKTHROUGH.md](docs/DEMO_WALKTHROUGH.md) — 60-second showcase demo, interactive Obsidian Vault Browser, and OpsCryer pairing
- [examples/sample-vault/Home.md](examples/sample-vault/Home.md) — 100% synthetic public sample Obsidian vault
- [plugin/README.md](plugin/README.md) — Antigravity plugin installation and Obsidian pairing
- [docs/PLUGIN_PUBLISHING_ROADMAP.md](docs/PLUGIN_PUBLISHING_ROADMAP.md) — Tier 1 -> Tier 2 -> Tier 3 Antigravity plugin packaging and Marketplace roadmap
- [PRIVACY.md](PRIVACY.md) — Local-first data handling, zero phone-home proof, and opt-in governance transparency
- [SECURITY.md](SECURITY.md) — Threat model, MLS isolation, and vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) — Local workflow, invariants, and commit conventions
- [CHANGELOG.md](CHANGELOG.md) — Release history
- [docs/HARVESTER_PLUGINS_AND_ASK_API.md](docs/HARVESTER_PLUGINS_AND_ASK_API.md) — Harvester plugin architecture and `/api/v1/ask`
- [docs/OPERATOR_GUIDE.md](docs/OPERATOR_GUIDE.md) — Operational deployment and central sync guide

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
