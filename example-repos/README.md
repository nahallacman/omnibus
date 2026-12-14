# Example Skill Repos

This directory contains example three-tier skill repository structures used by
the brain skill watcher. The watcher polls GitLab `repository/commits` endpoints
for these repos and opens persistent Herdr alert terminals when new commits land.

## Structure

```
example-repos/
  company-skills/          # Company-wide skills (baseline, priority 1)
    deploy-k8s/
      SKILL.md
    review-mr/
      SKILL.md
  group-skills/            # Group/team skills (priority 2)
    internal-cli/
      SKILL.md
  personal-skills/         # Personal skills (priority 3, highest)
    deploy-k8s/
      SKILL.md
    my-shortcuts/
      SKILL.md
```

## Skill File Format

Each skill is a directory containing a `SKILL.md` with YAML frontmatter:

```yaml
---
name: deploy-k8s
description: Deploy applications to Kubernetes
metadata:
  id: deploy-k8s
  category: infrastructure
  intended_audience: platform-engineers
  execution_context: ci-cd
  persona: ["devops", "platform"]
  version: "1.0.0"
---
# deploy-k8s

Skill body content goes here.
```

## Precedence

When the same skill ID exists in multiple sources, precedence is:
- **personal** (3) > **group** (2) > **company** (1)
