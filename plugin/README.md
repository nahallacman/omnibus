<!-- SPDX-License-Identifier: Apache-2.0 -->
# Omnibus Antigravity Plugin Adapter (Thin Wrapper — Zero Vendor Lock-In)

This `plugin/` directory is a **thin packaging adapter** for Antigravity (`agy` CLI, Antigravity App, and Antigravity IDE) built on top of Omnibus's **100% vendor-neutral core** (`omnibus` CLI, `omnibus-mcp` open stdio MCP server, `omnibus-hook` multi-host policy runner, and `ui://omnibus/app.html` SEP-1865 UI).

Using another editor or agent? Every feature works identically with zero Antigravity dependency:

```bash
omnibus integrate vscode        # .vscode/mcp.json
omnibus integrate cursor        # .cursor/mcp.json
omnibus integrate claude-code   # .mcp.json + .claude/settings.local.json (MCP + hooks)
omnibus integrate codex         # Codex CLI TOML config
omnibus integrate mcp-json      # Generic mcp.json (Claude Desktop, Windsurf, Zed, etc.)
```

## Install the Antigravity Adapter (CLI + GUI)

Core Omnibus installs standalone using standard PyPI packages only (`meshworks` is **optional but recommended** for model casting, System 1 triage, and air-gap benchmark extras):

```bash
# Standalone core install (works out of the box on work laptops)
pip install -e .

# Optional (recommended): add Meshworks execution/triage/air-gap extras
# pip install -e ".[meshworks]"

omnibus init --mode local
omnibus integrate antigravity
```

This copies `plugin/` into `~/.gemini/config/plugins/omnibus/`, materializes `hooks.json` from `hooks.template.json`, and pins your active Python interpreter automatically if `omnibus-mcp` is not on your global `PATH`.

Verify inside Antigravity CLI (`agy`):

```bash
agy plugin list
# Inside an agy session:
/mcp
```

## Connect Multiple Sources & Save Lookup Tokens

Register your **4-layer Git setup** (`company` < `group` < `personal` < `project .ai/`) plus **Obsidian** first, then plug in **Kubernetes**, **GitLab**, or custom third-party harvesters (`omnibus.harvesters` entry points) on the exact same pipeline:

```bash
# 1. Inspect built-in & entry-point extensible harvester plugins
omnibus sources types

# 2. Register 4-layer Git repos + Obsidian vault (zero plaintext secrets)
omnibus sources add --id work-4layer --type git_layers \
  --company /path/to/company-repo --group /path/to/team-repo \
  --personal /path/to/personal-repo --project /path/to/project-repo
omnibus sources add --id my-vault --type obsidian_vault --path examples/sample-vault

# 3. Run deterministic Zero-AI harvest across all registered sources
omnibus sources sync
```

## Try the 60-Second Multi-Source Showcase & Interactive Inspector

Run the isolated showcase demo (zero mutation to `~/.omnibus`) to see 4-layer Git repos + Obsidian combined with measured raw-corpus token savings:

```bash
# Isolated 60-second end-to-end showcase
python scripts/demo_quickstart.py

# Or discover & harvest into your real personal tier
omnibus kg vaults
omnibus kg harvest-obsidian --vault examples/sample-vault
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

```bash
omnibus metrics
python scripts/benchmark_mcp_and_hooks.py
```

Measured baseline highlights across hosts: **`99.6%`** context reduction vs. raw KG reads, **`3.7 ms`** p50 MCP query latency, and **`~45 ms`** p50 `python -S` stdlib lifecycle hooks. Or invoke **`omnibus_metrics`** directly from any MCP host to inspect live session latency, context tokens saved, mechanical hook blocks, overrides resolved, and Obsidian notes indexed. See [docs/DEMO_WALKTHROUGH.md](../docs/DEMO_WALKTHROUGH.md) for the full walkthrough.
