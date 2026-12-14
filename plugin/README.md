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

```bash
pip install -e .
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

## Try the 60-Second Sample Vault & Interactive Vault Browser

Run the isolated showcase demo (zero mutation to `~/.omnibus`) or harvest the bundled synthetic vault directly:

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
- **Knowledge Graph:** Multi-tier search, inline 2-hop relation delving (`omnibus_relations`), and clickable OpsCryer deep links (pair OpsCryer with `OPSCRYER_OMNIBUS_API_URL` + `OMNIBUS_INCLUDE_LOCAL_TIERS=1`).
- **Obsidian Vault (Interactive Vault Browser):** Powered by **`omnibus_browse_vault`**, auto-discovers local vaults as one-click chips, browses folders read-only with secret-redacted `.md` note previews, and triggers one-click personal-tier harvesting.
- **Empirical Proof:** Live scorecard from **`omnibus_metrics`**.

## Measure Real Impact (Any Host)

```bash
omnibus metrics
python scripts/benchmark_mcp_and_hooks.py
```

Measured baseline highlights across hosts: **`99.6%`** context reduction vs. raw KG reads, **`3.7 ms`** p50 MCP query latency, and **`~45 ms`** p50 `python -S` stdlib lifecycle hooks. Or invoke **`omnibus_metrics`** directly from any MCP host to inspect live session latency, context tokens saved, mechanical hook blocks, overrides resolved, and Obsidian notes indexed. See [docs/DEMO_WALKTHROUGH.md](../docs/DEMO_WALKTHROUGH.md) for the full walkthrough.
