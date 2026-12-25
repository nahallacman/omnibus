---
title: Secret Redaction Proof
kind: runbook
domain: processes_workflows
mls_rank: 10
status: healthy
tags: [security, redaction, dlp, demo]
---
# Secret Redaction Proof

Synthetic credential hygiene verification: an accidental demo token glpat-DEMO00001234 pasted into a local note is scrubbed automatically by Omnibus before entering the personal Knowledge Graph.

## How Deterministic Scrubbing Works

- The Zero-AI Obsidian harvester scans note titles, frontmatter summaries, and extracted prose excerpts before emitting personal-tier Knowledge Graph nodes.
- Matched personal access tokens, API keys, bearer headers, private key blocks, and embedded Git URL credentials are replaced in-memory with deterministic redaction placeholders.
- Pairs with [[Security/MLS_Clearance_Example]] and [[Home]] to verify both boundary hygiene and personal-tier isolation.
