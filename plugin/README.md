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

## Measure Real Impact (Any Host)

```bash
omnibus metrics
```

Or invoke the native **`omnibus_metrics`** MCP tool from any MCP host to inspect measured latency, context bytes/tokens saved vs. raw KG reads, mechanical hook blocks, local overrides resolved, and Obsidian notes indexed.
