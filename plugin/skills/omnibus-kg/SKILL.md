---
name: omnibus-kg
description: Query, sync extensible multi-source harvesters (4-layer Git repos, Obsidian, Markdown docs, K8s, GitLab), curate tiers, and inspect token-savings metrics via native Omnibus MCP tools or CLI without bloating context windows.
---

# Omnibus Multi-Source Knowledge Graph (`omnibus-kg`)

Use **Omnibus** (`omnibus-engine`) to unify multiple organizational data sources into one MLS-governed Knowledge Graph (`company < group < personal < project .ai/`)—slashing lookup tokens by up to 99.6% on measured corpus benchmarks ([benchmark methodology](https://github.com/nahallacman/omnibus/blob/main/scripts/benchmark_mcp_and_hooks.py)).

## 3-Step Token-Savings Loop
1. **Query before broad reads:** Call `omnibus_ask` or `omnibus_query` (~1K tokens) before multi-file `read_file`/grep sweeps across repos, docs, or Obsidian vaults.
2. **Route routine ops first:** Call `omnibus_decide` (4-layer Tier-0 cascade `0A -> 0B -> 0C -> 0D`, `<1 ms`, `mls_rank >= 30` local clamp) or `omnibus_route_local` before shell/CI status checks or ambiguous task routing.
3. **Write directly (or reuse one warm curator):** Call `omnibus_ingest` directly for single facts/notes/ADRs (~94 tokens, zero spin-up), or reuse one idle `omnibus-curator` via `send_message` (invoking `call_mcp_tool` on `omnibus_omnibus`) for batch triage.

## Context Hygiene Rule
Do **not** open raw `knowledge-graph.json` or `curated-graph.json` files directly in active coding conversations. Always use native **`omnibus_*` MCP tools** (preferred) or bounded CLI commands via `omnibus-curator`.

## Native MCP Workflow (Preferred — Zero Shell Prompts)
1. **Discover & Register Multiple Sources (`omnibus_sources`):**
   - `omnibus_sources(action="types")` — list built-in and entry-point (`omnibus.harvesters`) plugins (start with `git_layers` + `obsidian_vault`; add `kubernetes_live` / `gitlab_direct` connectors anytime).
   - `omnibus_sources(action="add", id="work-4layer-git", type="git_layers", config={"company": "...", "group": "...", "personal": "...", "project": "..."})`
   - `omnibus_sources(action="add", id="my-vault", type="obsidian_vault", config={"vault": "..."})`
   - `omnibus_sources(action="sync")` — deterministic Zero-AI harvest into external tiers with exact raw-corpus byte tracking.
2. **System-1 Natural-Language Q&A, Tier-0 Decisions & Bounded Lookups (`omnibus_decide`, `omnibus_ask`, `omnibus_query`, `omnibus_relations`, `omnibus_resolve_overrides`):**
   - `omnibus_decide(request="check git status", mls_rank=0, harness_pref="auto")` — 4-layer Tier-0 decision cascade (`0A` governance/MLS clamp -> `0B` calibrated predicates & KG grounding -> `0C` local semantic exemplar cache -> optional `0D` strictly-loopback local classifier) returning a typed `DecisionReceipt` in `<1 ms` (`0` cloud LLM tokens; `mls_rank >= 30` clamps strictly to local tiers).
   - `omnibus_ask(question="What breaks if payments-api restarts?", limit=6)` — calibrated System-1 Decision Tree natural-language interpretation (`0` LLM tokens, intent classification, confidence/entropy, observations, 1-2 hop neighbors, and explicit System-2 escalation hints).
   - `omnibus_route_local(request="check git status")` — air-gapped 3-stage local action router (Stage-0 deterministic zero-LLM -> Stage-1 loopback Ollama/llama-server -> Stage-2 fail-closed escalation) for safe parameterized git/CI checks without cloud LLM spend.
   - `omnibus_query(query="payments-api", limit=8)` — returns a compact bounded slice across all connected sources + clickable links (supports both keywords and natural-language queries).
   - `omnibus_relations(node="payments-api", depth=2)` — traverses multi-hop dependencies across repos, docs, and notes.
   - `omnibus_resolve_overrides(workspace="...")` — compiles 5-tier precedence and shows pinned `non_overridable` security locks.
3. **Visual Side-Pane & Token-Savings Scorecard (`omnibus_open_inspector`, `omnibus_metrics`):**
   - `omnibus_open_inspector(tab="sources")` — open the interactive SEP-1865 UI (`Precedence`, `Sources`, `Knowledge Graph`, `Obsidian Vault`, `Empirical Proof`).
   - `omnibus_metrics()` — inspect measured p50/p95 latency and tokens saved vs. both raw KG JSON and raw multi-source company corpus.

## Rapid Zero-Context Ingestion & Persistent Curator
- **Unified multi-level / multi-adapter writer (`omnibus_ingest` / `omnibus kg ingest`):** Deterministically classifies, secret-redacts, auto-links, and persists knowledge across all 5 levels (`company`, `group`, `personal`, `project`, `project_local`) and 5 adapters (`curated_kg`, `obsidian_vault`, `project_ai`, `markdown_docs`, `write_queue`, plus `omnibus.writers` entry points) with automatic write-through sync:
  - Personal entity/URL or symptom-fix -> `omnibus_ingest(title=..., level="personal", adapter="curated_kg")`
  - Long-form personal note/runbook/decision -> `omnibus_ingest(title=..., content=..., kind="runbook")` (auto-routes to `obsidian_vault`, picks subfolder, writes frontmatter + `[[Wikilinks]]`, and harvests immediately)
  - Shared `group` or `company` updates -> `omnibus_ingest(title=..., level="group"|"company", rationale=...)` (routes safely through `write_queue` with conflict checks; stronger model/human approves with `stage_mr=true`)
  - Project repo ADRs/runbooks/local overrides -> `omnibus_ingest(title=..., content=..., level="project"|"project_local", workspace="...")` (writes `.ai/knowledge/<category>/` or `.ai/local/knowledge/` and syncs matching source)
- **Continuous Zero-LLM organization & sync:** Run `omnibus_sources(action="sync", if_changed=true)` or `omnibus sources sync --if-changed` / `omnibus sources watch --interval 120` to selectively re-index only changed sources using SHA-256 file fingerprints (`0` LLM tokens). Inspect adapters anytime with `omnibus kg writers`.
- **Low-powered / local-model ingestion:** Pass unstructured text via `omnibus kg ingest --from-text "..."`, `omnibus_ingest(raw_text="...")`, or `omnibus_route_local(..., allow_mutating=true)` with an optional strictly-loopback `--local-llm-url http://127.0.0.1:11434`. Shared `group`/`company` writes always route through `write_queue`.
- **Warm curator reuse (multi-step ingestion / batch triage):** `omnibus-curator` uses `model: inherit` so callers can pick Cheap Frontier, High-Powered Frontier, or local tiers cleanly. Spawn it at most once per session and re-wake the same idle `conversationId` via `send_message` instead of killing and respawning. You can also open `omnibus-curator` directly as a dedicated persistent tab (`mainAgent: true` / `agy --agent omnibus-curator`).

## Direct CLI Reference

```bash
# Standalone install from PyPI (optional Meshworks companion installs from tagged GitHub release, not PyPI:
#   pip install "git+https://github.com/nahallacman/meshworks.git@v2.0.1")
pip install omnibus-engine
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
