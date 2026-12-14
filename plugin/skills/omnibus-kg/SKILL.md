---
name: omnibus-kg
description: Query, sync extensible multi-source harvesters (4-layer Git repos, Obsidian, Markdown docs, K8s, GitLab), curate tiers, and inspect token-savings metrics via native Omnibus MCP tools or CLI without bloating context windows.
---

# Omnibus Multi-Source Knowledge Graph (`omnibus-kg`)

Use **Omnibus** (`omnibus-engine`) to unify multiple organizational data sources into one MLS-governed Knowledge Graph (`company < group < personal < project .ai/`)—saving >98% lookup tokens versus scanning raw repositories and documents directly.

## Context Hygiene Rule
Do **not** open raw `knowledge-graph.json` or `curated-graph.json` files directly in active coding conversations. Always use native **`omnibus_*` MCP tools** (preferred) or bounded CLI commands via `omnibus-curator`.

## Native MCP Workflow (Preferred — Zero Shell Prompts)
1. **Discover & Register Multiple Sources (`omnibus_sources`):**
   - `omnibus_sources(action="types")` — list built-in and entry-point (`omnibus.harvesters`) plugins (start with `git_layers` + `obsidian_vault`; add `kubernetes_live` / `gitlab_direct` connectors anytime).
   - `omnibus_sources(action="add", id="work-4layer-git", type="git_layers", config={"company": "...", "group": "...", "personal": "...", "project": "..."})`
   - `omnibus_sources(action="add", id="my-vault", type="obsidian_vault", config={"vault": "..."})`
   - `omnibus_sources(action="sync")` — deterministic Zero-AI harvest into external tiers with exact raw-corpus byte tracking.
2. **System-1 Natural-Language Q&A & Bounded Lookups (`omnibus_ask`, `omnibus_query`, `omnibus_relations`, `omnibus_resolve_overrides`):**
   - `omnibus_ask(question="What breaks if payments-api restarts?", limit=6)` — calibrated System-1 Decision Tree natural-language interpretation (`0` LLM tokens, intent classification, confidence/entropy, observations, 1-2 hop neighbors, and explicit System-2 escalation hints).
   - `omnibus_route_local(request="check git status")` — air-gapped 3-stage local action router (Stage-0 Jev zero-LLM -> Stage-1 loopback Ollama/llama-server -> Stage-2 fail-closed escalation) for safe parameterized git/CI checks without cloud LLM spend.
   - `omnibus_query(query="payments-api", limit=8)` — returns a compact bounded slice across all connected sources + clickable links (supports both keywords and natural-language queries).
   - `omnibus_relations(node="payments-api", depth=2)` — traverses multi-hop dependencies across repos, docs, and notes.
   - `omnibus_resolve_overrides(workspace="...")` — compiles 5-tier precedence and shows pinned `non_overridable` security locks.
3. **Visual Side-Pane & Token-Savings Scorecard (`omnibus_open_inspector`, `omnibus_metrics`):**
   - `omnibus_open_inspector(tab="sources")` — open the interactive SEP-1865 UI (`Precedence`, `Sources`, `Knowledge Graph`, `Obsidian Vault`, `Empirical Proof`).
   - `omnibus_metrics()` — inspect measured p50/p95 latency and tokens saved vs. both raw KG JSON and raw multi-source company corpus.

## Direct CLI Reference

```bash
# Standalone install (meshworks is optional but recommended via .[meshworks])
pip install -e .
omnibus init --mode local

# Register & sync 4-layer Git repos + Obsidian vault
omnibus sources types
omnibus sources add --id work-4layer --type git_layers \
  --company /path/to/company-repo --group /path/to/team-repo \
  --personal /path/to/personal-repo --project /path/to/project-repo
omnibus sources add --id my-vault --type obsidian_vault --path /path/to/MyVault
omnibus sources sync

# System-1 natural-language Q&A, bounded queries, 2-hop relations, clickable deep-links, and token-savings proof
omnibus kg ask "How do we rotate TLS certs for payments?"
omnibus route "check git status" --repo .
omnibus kg query "payments-api" --limit 8
omnibus kg relations "payments-api" --depth 2
omnibus kg add-node --tier personal --id svc:payments --label "Payments API" \
  --url "https://backstage.company.example/catalog/default/component/payments-api" \
  --link "Grafana SLO|grafana=https://grafana.company.example/d/payments"
omnibus kg validate
omnibus metrics
```
