---
name: omnibus-kg
description: Query, curate, validate, and export Omnibus multi-tier Knowledge Graphs (company, group, personal, and project .ai/ scopes) via the isolated omnibus-curator subagent or bounded omnibus CLI without bloating active context windows.
---

# Omnibus Multi-Tier Knowledge Graph (`omnibus-kg`)

Use **Omnibus** (`omnibus-engine`) to query and maintain your organization's layered truth plane—where broad `company` directives establish the baseline, `group` and `personal` layers add local overrides for your specific area, and `non_overridable` security guardrails stay pinned.

## Context Hygiene Rule
Do **not** open raw `knowledge-graph.json` or `curated-graph.json` files directly in active coding conversations. Always use bounded CLI queries or delegate to the **`omnibus-curator`** subagent.

## Subagent Delegation (Antigravity)
- **Reads (`status`, `query`, `validate`):** Run `omnibus kg query ...` directly or invoke `omnibus-curator` on a fast model (`Model="flash"`).
- **Writes & reconciliations (`add-node`, `add-edge`, `remove-node`, `observe`):** Invoke `omnibus-curator` on a capable model (`Model="inherit"` or `Model="pro"`) with a concise brief specifying the target tier, IDs, and summary:

```text
invoke_subagent(
  TypeName="omnibus-curator",
  Model="inherit",
  Role="Omnibus KG Curator",
  Prompt="Tier: personal | Action: add-node | id=svc:payments | kind=service | label='Payments API' | summary='Local override notes for staging deployment.'"
)
```

## Direct CLI Reference

```bash
# Bootstrap local standalone mode (~/.omnibus)
omnibus init --mode local

# Inspect tier health and graph revisions
omnibus kg status

# Bounded unified search across all tiers
omnibus kg query "deployment runbook" --limit 8

# Upsert a personal node or add a directed dependency edge
omnibus kg add-node --tier personal --id note:deploy-override --kind runbook --label "Staging Deploy Override" --summary "Use regional image mirror in staging."
omnibus kg add-edge --tier personal --source note:deploy-override --target svc:payments --relation documents

# Record a structured operational observation
omnibus kg observe --tier personal --subject svc:payments --symptom "HTTP 502 on cold start" --resolution "Increase readiness initialDelaySeconds to 15s."

# Validate boundary linter & zero-secret invariants
omnibus kg validate
```
