---
name: omnibus-obsidian
description: Harvest a local Obsidian vault into your personal-tier Omnibus Knowledge Graph with deterministic zero-AI parsing of YAML frontmatter, wikilinks, tags, MLS security labels, and automatic credential redaction.
---

# Omnibus Obsidian Vault Harvester (`omnibus-obsidian`)

Connect any local **Obsidian** Markdown vault into your **`personal`** tier in **Omnibus** (`omnibus-engine`) so personal architecture notes, runbooks, and MOCs join your unified searchable Knowledge Graph—without ever leaking private notes into shared `group` or `company` repositories.

## How It Works (Zero-AI, Deterministic)
- **Nodes:** Every `.md` note becomes a personal-tier KG node (slugified path ID, title from frontmatter or first `# H1`, summary excerpt, tags, aliases).
- **Edges:** `[[Wikilinks]]`, `[[Note|Alias]]`, `[[Note#Heading]]`, and relative Markdown links `[text](./other.md)` become directed graph edges (`links_to`).
- **Frontmatter Controls:** Optional YAML frontmatter lets you set `mls_rank` (`0`–`50`), `compartments`, `domain`, `kind` (`note`, `runbook`, `concept`, `decision`, `moc`, `project`, `service`, etc.), `status`, `tags`, `aliases`, and `primary_url` (`http://`/`https://` allowlisted only).
- **Security & Privacy Built In:**
  - Always pinned to `personal` tier (never promotes into `group` or `company`).
  - Excludes `.obsidian`, `.trash`, `.git`, `Private`, `private`, and `node_modules` by default.
  - Refuses symlink escapes outside the vault root.
  - Automatically redacts embedded API keys, bearer tokens, private key PEM blocks, and URI credentials.

## Quickstart CLI

```bash
# Harvest a local Obsidian vault and inspect the JSON summary
omnibus kg harvest-obsidian --vault "/path/to/MyVault"

# Persist the harvested personal-tier graph to a specific output file
omnibus kg harvest-obsidian \
  --vault "/path/to/MyVault" \
  --output "$HOME/.omnibus/data/obsidian-personal-graph.json" \
  --exclude "Journal,Scratch"
```

## Example Note Frontmatter

```yaml
---
title: Staging Kubernetes Rollout Notes
kind: runbook
domain: deployments_k8s
mls_rank: 10
compartments: [platform]
tags: [kubernetes, staging, override]
---
```

## Pairing with the Obsidian Antigravity Plugin
Use the Marketplace **Obsidian** plugin when you want to read, search, or author Markdown notes inside your vault, and use **Omnibus** (`omnibus-obsidian`) whenever you want that vault indexed into your MLS-governed Knowledge Graph alongside company and team tiers.
