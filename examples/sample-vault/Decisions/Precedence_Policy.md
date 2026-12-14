---
title: Five-Tier Skill Precedence Policy
kind: decision
domain: company_org
mls_rank: 0
status: healthy
tags: [adr, governance, precedence, skills]
---
# Five-Tier Skill Precedence Policy

Omnibus compiles engineering guidance deterministically across five ordered tiers: `company (1) < group (2) < personal (3) < project .ai/ (4) < project_local .ai/local/ (5)`.

## Decision

- Teams and individual engineers may override default workflow skills (for example `deployment-standards` for [[Architecture/Payments_Service]] preview clusters) in higher-specificity tiers.
- Security baselines marked `non_overridable: true` (such as `secret-hygiene-floor`) stay pinned at the locking tier; lower-authority override attempts are mechanically blocked and audited.
- Classified notes remain governed by Bell-LaPadula clearance checks described in [[Security/MLS_Clearance_Example]].
