# Omnibus Knowledge Graph Curator Rule

To keep active task context windows clean, never read or hand-edit raw Knowledge Graph JSON files (`knowledge-graph.json`, `curated-graph.json`, `.ai/graphify/*.json`) during general coding or operations work (mechanically enforced by Omnibus's `PreToolUse` hook).

- **Prefer native MCP tools (`omnibus_ask`, `omnibus_sources`, `omnibus_query`, `omnibus_relations`, `omnibus_status`, `omnibus_resolve_overrides`, `omnibus_add_node`, `omnibus_add_edge`, `omnibus_observe`, `omnibus_harvest_obsidian`, `omnibus_browse_vault`, `omnibus_metrics`, `omnibus_open_inspector`):** Zero shell commands, System-1 calibrated natural-language routing (`0` LLM tokens by default), automatic corpus token-savings telemetry, and built-in side-pane UI in Antigravity GUI with clean text output in `agy` CLI.
- **Tier & review discipline:** Keep `personal` tier updates local and direct; route `group` and `company` tier updates through isolated branches and human-approved pull/merge requests (never enable auto-merge). Never persist plaintext credentials inside `sources.json` (use `token_env` references only).
- **Obsidian vaults:** Harvest local Markdown vaults exclusively into the `personal` tier via `omnibus_harvest_obsidian` or `omnibus_sources` so private personal notes never leak into shared `group` or `company` repositories.
- Treat the returned `graph_revision` receipt (`<= 8` lines) as the canonical confirmation of persistence.
