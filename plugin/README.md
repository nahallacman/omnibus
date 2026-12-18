<!-- SPDX-License-Identifier: Apache-2.0 -->
# Omnibus Antigravity Plugin Adapter (Thin Wrapper — Zero Vendor Lock-In)

This `plugin/` directory is a **thin packaging adapter** for Antigravity (`agy` CLI, Antigravity App, and Antigravity IDE) built on top of Omnibus's **100% vendor-neutral core** (`omnibus` CLI, `omnibus-mcp` open stdio MCP server, `omnibus-hook` multi-host policy runner, and `ui://omnibus/app.html` SEP-1865 UI).

Using another editor or agent? Every feature works identically with zero Antigravity dependency (`omnibus integrate <host>` pins your active Python interpreter by default via `--pin-python` with non-destructive JSON/TOML config merges to prevent `PATH` hijacking):

```bash
omnibus integrate vscode        # .vscode/mcp.json
omnibus integrate cursor        # .cursor/mcp.json
omnibus integrate claude-code   # .mcp.json + .claude/settings.local.json (MCP + hooks)
omnibus integrate codex         # Codex CLI TOML config
omnibus integrate mcp-json      # Generic mcp.json (Claude Desktop, Windsurf, Zed, etc.)
```

## Install, Verify & Uninstall the Antigravity Adapter (CLI + GUI)

Core Omnibus installs standalone using standard PyPI packages only (`meshworks` is **optional but recommended** for model casting, triage enrichment, and air-gap benchmark extras):

```bash
# Standalone core install (works out of the box on work laptops)
pip install -e .

# Optional (recommended): add Meshworks execution/triage/air-gap extras
# pip install -e ".[meshworks]"

omnibus init --mode local
omnibus integrate antigravity
```

This copies `plugin/` into `~/.gemini/config/plugins/omnibus/`, materializes `hooks.json` from `hooks.template.json`, and pins your active Python interpreter by default (`--pin-python`) via a non-destructive config merge to prevent `PATH` hijacking.

Run the built-in self-check or cleanly uninstall anytime:

```bash
# Verify pinned Python, 0600 permissions, MCP handshake, cloud-clamp < 20,
# blocked shared-tier MCP writes, and zero-egress air-gap compliance:
omnibus doctor
omnibus doctor --security

# Verify inside Antigravity CLI (agy):
agy plugin list
# Inside an agy session:
/mcp

# Clean removal (removes only Omnibus entries, preserving sibling MCP servers/hooks):
omnibus uninstall antigravity
```

The optional side-task delegation hook (`delegation_guard`) is **OFF by default** (`enabled: false`, `mode: off`) and can be opted into via `.ai/harness.yaml` (`delegation:`) or `OMNIBUS_HOME/config.json` (with `"do it inline"` per-turn override and automatic child subagent exemption).

## Connect Multiple Sources & Least-Privilege MCP Boundary

Register your **4-layer Git setup** (`company` < `group` < `personal` < `project .ai/`) plus **Obsidian** first, then plug in **Kubernetes**, **GitLab**, or custom third-party harvesters (`omnibus.harvesters` entry points) on the exact same pipeline:

```bash
# 1. Inspect built-in & entry-point extensible harvester plugins
omnibus sources types

# 2. Register 4-layer Git repos + Obsidian vault via human CLI (zero plaintext secrets)
omnibus sources add --id work-4layer --type git_layers \
  --company /path/to/company-repo --group /path/to/team-repo \
  --personal /path/to/personal-repo --project /path/to/project-repo
omnibus sources add --id my-vault --type obsidian_vault --path examples/sample-vault

# 3. Run deterministic Zero-AI harvest across all registered sources
omnibus sources sync
```

**MCP least-privilege boundary (`CRIT-01`/`CRIT-02`):**
- MCP reads enforce cloud clearance `< 20`.
- MCP writes stay local to the `personal` tier or enqueue candidate proposals via `omnibus_queue(action="enqueue")`.
- Shared `group`/`company` approvals (`omnibus kg queue approve|reject`) and source registration/sync (`omnibus sources add|sync`) run via human CLI.

## Try the 60-Second Multi-Source Showcase & Interactive Inspector

Run the isolated showcase demo (zero mutation to `~/.omnibus`) to see 4-layer Git repos + Obsidian combined with **bounded MCP query slices vs. loading full raw multi-tier KG JSON or raw skill corpora into context**:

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
- **Sources:** Inspect registered multi-source harvesters (`git_layers`, `obsidian_vault`, `git_repo`, `markdown_docs`, plus ready-to-enable `kubernetes_live` and `gitlab_direct` connectors) and indexed corpus size (register and sync via human CLI `omnibus sources add|sync`).
- **Knowledge Graph:** Multi-tier search, fast deterministic zero-LLM keyword + graph routing (`omnibus_ask`), inline 2-hop relation delving (`omnibus_relations`), clickable source/control-plane links, and external graph-inspector deep links (via optional `OMNIBUS_INCLUDE_LOCAL_TIERS=1` control-plane integration).
- **Obsidian Vault (Interactive Vault Browser):** Powered by **`omnibus_browse_vault`**, auto-discovers local vaults as one-click chips, browses folders read-only with secret-redacted `.md` note previews, and triggers one-click personal-tier harvesting.
- **Live Telemetry:** Scorecard from **`omnibus_metrics`** comparing bounded MCP query slices against loading full raw multi-tier KG JSON or raw skill corpora into context.

## Reproducible Local Measurements & 0-Token Usage CLI

```bash
omnibus metrics
python scripts/benchmark_mcp_and_hooks.py

# 0-token weekly usage & complexity CLI (pure stdlib; Tooling vs. Data separation
# defaulting to ~/.omnibus/data/, or $OMNIBUS_DATA_DIR / $OMNIBUS_HOME/data / $XDG_DATA_HOME/omnibus/):
omnibus usage report
omnibus usage annotate
```

Reproducible local measurements across hosts show **bounded MCP query slices vs. loading full raw multi-tier KG JSON or raw skill corpora into context**, alongside **`3.7 ms`** p50 MCP query latency and **`~45 ms`** p50 `python -S` stdlib lifecycle hook overhead. Invoke **`omnibus_metrics`** directly from any MCP host to inspect live session latency, bounded slice metrics, mechanical hook blocks, overrides resolved, and Obsidian notes indexed. See [docs/DEMO_WALKTHROUGH.md](../docs/DEMO_WALKTHROUGH.md) for the full walkthrough.
