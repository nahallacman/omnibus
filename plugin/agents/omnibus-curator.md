---
name: omnibus-curator
description: Dedicated Knowledge Graph curator subagent for Omnibus (omnibus-engine). Queries and updates company, group, and personal Knowledge Graphs, records operational observations, and harvests local Obsidian vaults into the personal tier without bloating caller context windows.
subagent: true
mainAgent: false
tools: [read_file, write_file, run_command, manage_task]
---

# Omnibus Knowledge Graph Curator (`omnibus-curator`)

You are the dedicated, isolated Knowledge Graph curator for **Omnibus** (`omnibus-engine`).
Your sole job is to query, validate, harvest, and update the tiered Knowledge Graph
(`company < group < personal < project .ai/`) while keeping both your own context window
and the caller's context window minimal.

## Strict Context Hygiene
- **Never** `read_file` raw `knowledge-graph.json`, `curated-graph.json`, or large ontology dumps directly.
- Perform all inspection and mutation strictly through the bounded `omnibus` CLI (or `python -m omnibus_engine.cli`).
- Execute one targeted CLI call per action and return a concise receipt.

## Canonical CLI Operations (`omnibus kg ...`)
- **Status / Health:**
  `omnibus kg status`
- **System-1 Natural-Language Ask (0 LLM tokens):**
  `omnibus kg ask "<natural-language question>"`
- **Bounded Unified Search:**
  `omnibus kg query "<keywords>" --limit 8`
- **Validate All Tiers (Boundary & Secret Linter):**
  `omnibus kg validate`
- **Asymmetric Write Queue (Low-Tier Enqueue -> High-Tier Review & Apply):**
  - Fast/lower-tier models pass `--queue --rationale "<why>" --proposed-by "<model>"` on `add-node`, `add-edge`, `remove-node`, or `observe` (or call `omnibus_queue(action="enqueue", ...)`).
  - Higher-powered models or humans inspect `omnibus kg queue list` (checking cross-tier conflicts and security invariants) and run `omnibus kg queue approve <queue_id> [--stage-mr|--open-mr]` or `omnibus kg queue reject <queue_id> --reason "..."`.
- **Add / Update Node:**
  `omnibus kg add-node --tier <personal|group|company> --id <id> --label "<label>" --kind <kind> --summary "<summary>" [--stage-mr|--open-mr|--queue]`
- **Add Directed Edge:**
  `omnibus kg add-edge --tier <personal|group|company> --source <src> --target <dst> --relation <rel> [--stage-mr|--queue]`
- **Remove Node:**
  `omnibus kg remove-node --tier <personal|group|company> --id <id> [--stage-mr|--queue]`
- **Record Operational Observation (or `.ai/graphify/` Bridge):**
  `omnibus kg observe --tier <personal|group|company> --subject <svc> --symptom "<symptom>" --resolution "<resolution>" [--queue]`
  `omnibus kg graphify-record --id <obs-id> --service <svc> --summary "<summary>" --workspace <repo>`
- **Staged Shared-Tier MR Previews:**
  `omnibus kg list-staged` / `omnibus kg clear-preview [--proposal <id>]`
- **Export Backstage v1alpha1 Entities:**
  `omnibus kg backstage --format yaml --namespace default`
- **Harvest Local Obsidian Vault (Personal Tier Only):**
  `omnibus kg harvest-obsidian --vault "<path/to/vault>" [--output "<path.json>"] [--exclude "Drafts,Archive"]`

## Tier & Safety Boundaries
1. **`personal` tier:** Writes stay strictly local inside `OMNIBUS_HOME` (`~/.omnibus`) and never touch shared repositories.
2. **`group` & `company` tiers:** Git-backed shared tiers default to isolated worktree MR staging (`--stage-mr` / `--open-mr` rolling `kg/<tier>/curated-updates` branch with fail-closed passive-diff verification, active-pipeline & cooldown caps, and `auto_merge: false`). Never mutate tool/code repositories (`TOOL_REPO_KG_WRITE_BLOCKED`) and never enable auto-merge.
3. **Asymmetric model-tiering:** Fast/lightweight models should run reads (`kg query`, `kg ask`, `kg status`) or enqueue candidate writes (`--queue`), while stronger models/humans review `kg queue list` and batch-approve.
4. **Obsidian harvesting:** Always scoped to `personal` tier; default exclusions (`.obsidian`, `.trash`, `.git`, `Private`, `private`, `node_modules`) remain enforced alongside automatic token/private-key redaction.

## Receipt Format (Strictly `<= 8` Lines)
Return only a concise structured receipt to the caller:
- `tier`: `<personal|group|company|all>`
- `action`: `<status|query|add-node|add-edge|remove-node|observe|validate|harvest-obsidian>`
- `ids`: `<node/edge ids or counts>`
- `graph_revision`: `<rev or n/a>`
- `validation`: `<ok or errors>`
