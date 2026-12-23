<!-- SPDX-License-Identifier: Apache-2.0 -->
# Omnibus Antigravity Plugin Adapter (Thin Wrapper — Zero Vendor Lock-In)

This plugin distribution is a **thin packaging adapter** for Antigravity (`agy` CLI, Antigravity App, and Antigravity IDE) built on top of Omnibus's **100% vendor-neutral core** (`omnibus` CLI, `omnibus-mcp` open stdio MCP server, `omnibus-hook` multi-host policy runner, and `ui://omnibus/app.html` SEP-1865 UI).

Using another editor or agent? Every feature works identically with zero Antigravity dependency:

```bash
omnibus integrate vscode        # .vscode/mcp.json
omnibus integrate cursor        # .cursor/mcp.json
omnibus integrate claude-code   # .mcp.json + .claude/settings.local.json (MCP + hooks)
omnibus integrate codex         # Codex CLI TOML config
omnibus integrate mcp-json      # Generic mcp.json (Claude Desktop, Windsurf, Zed, etc.)
```

## Quick Install (Tier 2: Zero-Preinstall Standalone Distribution)

Install the standalone Tier 2 Antigravity plugin directly from the companion distribution repository:

```bash
agy plugin install https://github.com/nahallacman/omnibus-plugin
```

Verify inside Antigravity CLI (`agy`):

```bash
agy plugin list
# Inside an agy session:
/mcp
```

In standalone Tier 2 distributions, Omnibus ships active root `mcp_config.json` and `hooks.json` manifests and self-installs an isolated version-pinned virtual environment inside `$PLUGIN_DATA/venv` automatically via Antigravity's bundled `agy-node` cross-OS launcher (`scripts/launch_python.cjs` -> `scripts/bootstrap_mcp.py` / `scripts/run_hook.py`). The launcher probes Python `>= 3.11`, skips Windows Store stubs, and honors `OMNIBUS_OFFLINE=1`, `OMNIBUS_WHEELHOUSE`, `PIP_INDEX_URL`, and corporate CA bundles (`SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE`).

### Privacy, Narrow Hook Scope & Opt-In Governance

Public Tier 2 lifecycle hooks stay narrowly scoped to file read/write tools only (`run_command` is stripped from both `PreToolUse` and `PostToolUse`), and optional side-task delegation or auto-merge governance guards remain **disabled by default** unless explicitly opted in via workspace `.ai/harness.yaml` or `OMNIBUS_GOVERNANCE_MODE=strict`. Omnibus runs strictly local-first with zero telemetry or phone-home requests—see `PRIVACY.md` and `SECURITY.md` (included at the distribution root and in the [main repository](https://github.com/nahallacman/omnibus)) for full data-handling, redaction, and threat-model disclosures.

## Alternative Install (Tier 1: PyPI Wheel, Team & Air-Gap Environments)

Core Omnibus installs standalone using standard PyPI packages only (**Meshworks** is an optional companion installed from its tagged GitHub release via `pip install "git+https://github.com/nahallacman/meshworks.git@v2.0.1"` rather than PyPI, preventing PyPI dependency confusion). Built wheels and sdists bundle the full Antigravity plugin payload inside `omnibus_engine/plugin_bundle/`, so installation works identically from PyPI wheels, `pipx`, `uvx`, and air-gapped wheelhouses:

```bash
# Install standalone wheel from PyPI (or your internal mirror / wheelhouse)
pip install omnibus-engine
# Optional companion (tagged GitHub release, not PyPI): Meshworks execution/triage/air-gap extras
# pip install "git+https://github.com/nahallacman/meshworks.git@v2.0.1"

omnibus init --mode local
omnibus integrate antigravity --pin-python
```

`omnibus integrate antigravity --pin-python` copies the clean plugin bundle (excluding Python package metadata) into `~/.gemini/config/plugins/omnibus/`, writes active root `hooks.json` and `mcp_config.json`, and pins your active Python interpreter so both `omnibus-mcp` and ultra-fast `python -S` stdlib lifecycle hooks (`~45 ms` p50) run reliably even when virtualenvs are not on your global `PATH`.

For team/organization rollout via a shared `.agents/plugins/marketplace.json` catalog, start from [`marketplace.template.json`](https://github.com/nahallacman/omnibus/blob/main/plugin/marketplace.template.json) (replace `<ORG_GIT_HOST>` with your internal Git host or point `source.url` at `https://github.com/nahallacman/omnibus.git`). See the [Plugin Publishing Roadmap](https://github.com/nahallacman/omnibus/blob/main/docs/PLUGIN_PUBLISHING_ROADMAP.md) for the full Tier 1 -> Tier 2 (PyPI OIDC + zero-preinstall bootstrap) -> Tier 3 (Official Antigravity Marketplace) distribution blueprint.

## Connect Multiple Sources & Save Lookup Tokens

Register your **4-layer Git setup** (`company` < `group` < `personal` < `project .ai/`) plus **Obsidian** first, then plug in **Kubernetes**, **GitLab**, or custom third-party harvesters (`omnibus.harvesters` entry points) on the exact same pipeline:

```bash
# 1. Inspect built-in & entry-point extensible harvester plugins
omnibus sources types

# 2. Register 4-layer Git repos + local Obsidian vault (zero plaintext secrets)
omnibus sources add --id work-4layer --type git_layers \
  --company /path/to/company-repo --group /path/to/team-repo \
  --personal /path/to/personal-repo --project /path/to/project-repo
omnibus sources add --id my-vault --type obsidian_vault --path /path/to/MyObsidianVault

# 3. Run deterministic Zero-AI harvest across all registered sources
omnibus sources sync
```

## Explore Local Vaults & Interactive Inspector

Discover local Obsidian vaults, harvest notes into your personal tier, and traverse multi-hop dependencies:

```bash
omnibus kg vaults
omnibus kg harvest-obsidian --vault /path/to/MyObsidianVault
omnibus kg relations "Payments Service" --depth 2 --open
omnibus kg link "Payments Service" --view local_links --depth 2 --open
```

Inside Antigravity GUI (or any SEP-1865 MCP App host), invoke **`omnibus_open_inspector`** to use:

- **Precedence & Overrides:** Live tier override winners (`company < group < personal < project .ai/ < project_local`) and pinned `non_overridable` security locks.
- **Sources:** Manage and sync extensible multi-source harvesters (`git_layers`, `obsidian_vault`, `git_repo`, `markdown_docs`, plus ready-to-enable `kubernetes_live` and `gitlab_direct` connectors) and inspect raw indexed corpus size.
- **Knowledge Graph:** Multi-tier search, inline 2-hop relation delving (`omnibus_relations`), clickable source/control-plane links, and OpsCryer deep links (pair OpsCryer with `OPSCRYER_OMNIBUS_API_URL` + `OMNIBUS_INCLUDE_LOCAL_TIERS=1`).
- **Obsidian Vault (Interactive Vault Browser):** Powered by **`omnibus_browse_vault`**, auto-discovers local vaults as one-click chips, browses folders read-only with secret-redacted `.md` note previews, and triggers one-click personal-tier harvesting.
- **Empirical Proof:** Live scorecard from **`omnibus_metrics`** tracking tokens saved vs. both raw KG JSON and raw multi-source company docs.

## Measure Real Impact (Any Host)

Inspect live session latency, lookup tokens saved, mechanical hook blocks, overrides resolved, and Obsidian notes indexed anytime with:

```bash
omnibus metrics
```

Measured baseline highlights across hosts: **up to `99.6%`** lookup token reduction on measured corpus benchmarks ([reproducible benchmark methodology](https://github.com/nahallacman/omnibus/blob/main/scripts/benchmark_mcp_and_hooks.py)), **`3.7 ms`** p50 MCP query latency, and **`~45 ms`** p50 `python -S` stdlib lifecycle hooks. Or invoke **`omnibus_metrics`** directly from any MCP host. For the full interactive walkthrough and synthetic sample vault showcase, see the [Demo Walkthrough](https://github.com/nahallacman/omnibus/blob/main/docs/DEMO_WALKTHROUGH.md) and [sample vault](https://github.com/nahallacman/omnibus/tree/main/examples/sample-vault) in the main repository.
