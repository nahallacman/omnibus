---
name: omnibus-standup
description: >-
  Generate the Omnibus daily town / standup report with open tasks and MRs,
  Tier-0 decision-model breakdown, local vs. cloud token usage, and estimated
  USD cost savings. Use when the user asks for their daily report, standup,
  town report, or decision-model savings/cost summary.
---

# Omnibus Daily Standup & Cost Report

1. Call the `omnibus_standup` MCP tool:
   - Default (last 24h): `{"days": 1}`
   - Weekly rollup: `{"days": 7}`
   - Custom blended cloud rate: `{"days": 1, "usd_per_1m_tokens": 3.0}`
   - Compact summary: `{"days": 1, "short": true}`
2. If the MCP server is unavailable, fall back to the CLI:
   `omnibus standup --days 1` (or `omnibus tokens` for raw ledger stats).
3. Present the returned briefing concisely, highlighting decision-model layer
   hits, MLS-clamped/blocked counts, local tokens (`$0.00`), cloud tokens
   avoided, and estimated USD saved.
4. For automated morning delivery, remind the user they can pair this prompt
   with `/schedule`.
