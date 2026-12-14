<!-- SPDX-License-Identifier: Apache-2.0 -->
# Teammate Stack Onboarding Guide

Everything a teammate needs to stand up the full **Omnibus + Herdr + `herdr-reviewr`** stack safely — with **explicit consent gates before any local machine or GitLab scan**, **idempotent self-healing (`omnibus onboard doctor --repair` + AI repair prompt)**, and **container / separate-WSL isolation options** so nobody risks breaking their main environment.

---

## 0. Choose Your Isolation Level (Recommended Safety Ladder)

| Option | Isolation | Best For | Command |
|---|---|---|---|
| **A. Isolated Container** *(Safest)* | Zero changes to host OS/WSL; isolated Docker/Podman volume | Trying the stack cleanly without touching your workstation | `$HOME/dev/omnibus/scripts/install_teammate_stack.sh --container` |
| **B. Separate WSL2 Distro** *(Clean Linux + native Herdr)* | Dedicated Linux distro (`wsl --unregister brain-dev` resets completely) | Daily Windows 11 dev without risking your primary WSL distro | `wsl --install -d Ubuntu-24.04 --name brain-dev` then run Option C inside it |
| **C. Idempotent Host Install** | Consent-gated, non-destructive, safe to re-run anytime | Adding directly to an existing Linux/WSL workstation | `$HOME/dev/omnibus/scripts/install_teammate_stack.sh` |

> **Preview first (zero disk changes):** `$HOME/dev/omnibus/scripts/install_teammate_stack.sh --dry-run`
> **Optional Slack blocker daemon:** append `--install-slack-service` (opt-in only).

---

## 1. Explicit Consent & Security Model

Omnibus **never** scans your local machine or queries your GitLab account unprompted:
- `scripts/install_teammate_stack.sh` displays every path it will inspect/touch and prompts **`Proceed? [y/N]`** (or requires explicit `--yes` in scripted mode).
- `omnibus onboard doctor` prompts for explicit permission (`[y/N]` or `--allow-local-scan`) before inspecting PATH tools, `~/.local/bin`, `~/.config/herdr`, or auth file presence (read-only; zero secrets read).
- `omnibus onboard discover` prompts for explicit permission (`[y/N]` or `--allow-gitlab-scan`) before calling `glab api` to guess your `.ai` repositories.

---

## 2. One-Command Install & Idempotent Self-Heal

```bash
git clone https://gitlab.example.com/your-org/omnibus.git "$HOME/dev/omnibus"
"$HOME/dev/omnibus/scripts/install_teammate_stack.sh" --gitlab-host gitlab.example.com
```

### If Anything Breaks — Never Left Holding the Bag
Re-run the single idempotent convergence command anytime:

```bash
brain onboard doctor --repair
# (or re-run `omnibus onboard --repair` to self-heal)
```

It safely fixes symlinks, `~/.omnibus/config.json`, and `herdr-reviewr` config without clobbering user edits, prints exact remediation commands for auth/tools, and automatically prints a **zero-secret, copy-pasteable AI repair prompt** (`omnibus onboard doctor --ai-fix-prompt`) you can hand to any AI assistant to finish fixing your machine.

---

## 3. Sign In & Launch Guided First-Run Tier Setup

```bash
glab auth login --hostname gitlab.example.com
gcloud auth application-default login && gcloud auth application-default set-quota-project example-vertex-project
brain onboard wizard --gitlab-host gitlab.example.com
# or launch Omnibus in guided first-run onboarding mode:
brain reinit --onboarding
```

On first launch (`onboarding_completed: false`), `omnibus reinit` automatically loads Omnibus in **First-Run Teammate Onboarding Mode**:

1. **Permission First:** Omnibus asks whether it may run `omnibus onboard discover --allow-gitlab-scan` to guess your **Company**, **Group `.ai`**, and **Personal `.ai`** repos from your GitLab access — or lets you provide paths/URLs manually.
2. **Group `.ai` (Existing Repo Required):** Omnibus enforces that `--tier group` **must** bind to an **existing** group repository (`--create-new` is rejected for `group`).
3. **Personal `.ai` (Existing OR New Scaffold):** Bind your existing personal repo, **or** let Omnibus scaffold a clean AICaC v2.0 starter repo:
   ```bash
   brain onboard bind --tier personal --create-new --repo ~/.omnibus/tiers/personal-ai
   ```
4. **Finish:** Run `omnibus onboard complete` (or run the terminal wizard directly anytime with `omnibus onboard wizard`).
