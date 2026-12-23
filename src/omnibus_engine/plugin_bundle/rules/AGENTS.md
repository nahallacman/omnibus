# Omnibus Knowledge Graph Rules

- **Query before reading:** Call `omnibus_ask` or `omnibus_query` (~1K tokens) before multi-file `read_file`/grep sweeps across repos, docs, or Obsidian vaults.
- **Route routine ops first:** Call `omnibus_decide` (Tier-0, <1 ms) before shell/CI status checks or ambiguous routing; use `omnibus_route_local` for safe git/CI queries.
- **No raw KG reads:** Never open `knowledge-graph.json` or `curated-graph.json`; use bounded `omnibus_*` MCP tools.
- **Zero-spin-up writes:** Call `omnibus_ingest` directly so facts, observations, Obsidian notes, and `.ai/` docs auto-route, auto-link, and sync (`if_changed`) without spinning up a subagent.
- **Reuse one curator:** Spawn `omnibus-curator` once per session (`cheap_frontier` for triage, `high_powered_frontier` for shared approvals); re-wake via `send_message`.
- **Tier & governance:** Keep `personal`/Obsidian local; queue `group`/`company` via `omnibus_queue` (never auto-merge; `token_env` only). Opt-in strict guards via `.ai/harness.yaml` or `OMNIBUS_GOVERNANCE_MODE=strict`. Treat `<= 8`-line `graph_revision` receipts as confirmation.
