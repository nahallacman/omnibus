<!-- SPDX-License-Identifier: Apache-2.0 -->
# Omnibus v2.1.0 Independent Integration Audit

Audit scope: independent verification of Omnibus (`v2.1.0` tag / commit `1db1696`), legacy `~/.brain` migration readiness, Antigravity `hooks.json` collision analysis, and Python 3.13 venv readiness for `meshworks`, `omnibus-engine`, and `opscryer`.

---

## Executive Summary

| Audit Check | Status | Key Finding |
| :--- | :--- | :--- |
| 1. `python3 scripts/ci_verify.py` | **PARTIAL FAIL** | Static gates pass (`111` modules `<= 700` LOC, `0` LF/OPSEC/plugin errors); unit (`23/23` errors) & integration (`4` errors, `1` failure) fail on missing `cryptography` in Python `3.13.5`. |
| 2. `migrate_brain_to_omnibus.py --dry-run` | **BLOCKED (FAILS CLOSED)** | Fails on import (`ModuleNotFoundError: No module named 'cryptography'`). Read-only inspection of `~/.brain` also reveals schema/layout gaps vs. the migrator. |
| 3. Hook Collision Audit | **COMPATIBLE (WITH MERGE CARE)** | Top-level keys do not collide (`herdr`, `brain-cockpit`, `context-ceiling` vs. `omnibus-governance`), but bare `omnibus-hook` in `plugin/hooks.template.json` requires `--pin-python` for venv installs. |
| 4. Python 3.13 Venv Readiness | **PARTIAL** | `Python 3.13.5` + `venv`/`ensurepip` are present, but user site-packages has legacy `central-brain` editable pollution; isolated venv + wheelhouse/PyPI is required for `omnibus-engine` & `opscryer[server]`. |

### Metadata Discrepancies vs. `docs/AI_INTEGRATION_PROMPT.md`
- **Version string drift:** Git tag `v2.1.0` is attached to commit `48ba1d6`, yet `pyproject.toml` (`version = "2.0.0"`), `src/omnibus_engine/__init__.py` (`__version__ = "2.0.0"`), `plugin/plugin.json` (`"version": "2.0.0"`), and `CHANGELOG.md` (`[2.0.0]`) still report `2.0.0`.

---

## 1. `scripts/ci_verify.py` Verification Results

Executed `python3 scripts/ci_verify.py` against `/usr/bin/python3` (`Python 3.13.5`):

- **Static Gates (PASS):**
  - `crlf_files`: `[]`
  - `opsec_findings`: `[]`
  - `module_constraints`: `ok: true`, `module_count: 111`, `max_loc: 692` (`src/omnibus_engine/mcp/server.py`, cap `<= 700`), `errors: []`
  - `plugin_public_hygiene`: `ok: true`, `plugin_skills: 2`, `plugin_agents: 1`, `errors: []`
- **Runtime Test Suites (FAIL):**
  - `unit_tests`: `23` test modules failed to load (`errors: 23`, `failures: 0`, `ok: false`).
  - `integration_tests`: `5` tests ran (`errors: 4`, `failures: 1`, `ok: false`).
  - `meshworks_resolved_from`: `""` inside workspace sandbox (`meshworks` is not installed in site-packages, and sibling `../meshworks/src` sits outside the workspace boundary).
  - **Root cause:** `src/omnibus_engine/__init__.py` eagerly imports `kg` -> `security` -> `platform/crypto.py`, which fails closed on `from cryptography.exceptions import InvalidSignature, InvalidTag` when `cryptography` is not installed.

---

## 2. Migration Dry-Run Audit (`~/.brain` -> `~/.omnibus`)

Executed `python3 scripts/migrate_brain_to_omnibus.py --dry-run` (read-only; `--apply` was **never** run; `~/.omnibus`, `~/.brain`, and `~/.gemini/config/hooks.json` remain untouched):

- **Execution blocker:** `scripts/migrate_brain_to_omnibus.py` imports `omnibus_engine.cli.cmd_integrations`, triggering `omnibus_engine/__init__.py` -> `platform/crypto.py` and failing immediately with `ModuleNotFoundError: No module named 'cryptography'`.
- **Read-only structural audit of `~/.brain` vs. migrator assumptions:**
  1. **Skill tiers live outside `~/.brain/tiers/`:** `~/.brain/tiers/` does not exist. Instead, `~/.brain/config.json` (`mode: local`, `schema_version: brain-workstation-config/v1`) defines a `tier_dirs` map (`company`, `group`, `personal`) pointing to existing external tier repositories containing skills. `migrate_brain_to_omnibus.py` only scans `~/.brain/tiers/{company-skills,group-skills,personal-skills,company,group,personal}`, so it would copy **0** skill tiers and skip `predump`.
  2. **Runtime state lives under `~/.brain/data/`:** `~/.brain/data/` holds `company-knowledge-graph.json`, `knowledge-graph.json`, `tasks.json`, `mrs.json`, `runs.json`, `projects.json`, `daily_log.json`, `cost_baseline.json`, `skills.json`, `skills-manifest.json`, `settled_production_systems.yaml`, `workspace-spatial-graph.json`, and `eval_attestations/`. The migrator only checks top-level `~/.brain/{curated-graph.json,knowledge-graph.json,daily_log.json,kg_write_queue.json}` and would miss `~/.brain/data/*`.
  3. **Secrets & target state:** `~/.brain/local.key` is correctly excluded by `_FORBIDDEN_SUFFIXES` (`.key`). Neither `~/.omnibus` nor `~/.gemini/config/plugins/` currently exists on this host.
- **Recommended remediation before `--apply`:** Run inside a Python 3.13 venv containing Omnibus's runtime deps, inspect the actual JSON `--dry-run` output, and register the external `tier_dirs` explicitly via `omnibus sources add --type git_layers` after migration.

---

## 3. Hook Collision Audit (`plugin/hooks.template.json` vs. `~/.gemini/config/hooks.json`)

### Inventory Comparison

| Hook Group | Source | Events Hooked | Matcher / Scope | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `herdr` | Live `~/.gemini/config/hooks.json` | `PreInvocation` | `herdr-agent-state.sh session` | Reports `conversationId` / `transcriptPath` over `HERDR_SOCKET_PATH`; emits `{}`. |
| `brain-cockpit` | Live `~/.gemini/config/hooks.json` (`plugins/herdr-neon-cockpit`) | `PreInvocation`, `Stop` | `hook_bridge.py` (`cockpit_core.py`) | Tracks session state, idle/error status, elapsed time, and recent tool verbs. |
| `context-ceiling` | Live `~/.gemini/config/hooks.json` (`brain!74` / `TASK-168`) | `PreInvocation`, `PreToolUse` | `PreToolUse` matcher: `"*"` (`context_ceiling.py`) | Warns at `120K`/`150K` on `PreInvocation`; hard-denies `BRAIN_SUBAGENT=1` tools at `>=160K` (except clean `git status`/`add`/`commit` below `175K`) and all tools `>=175K`. |
| `omnibus-governance` | `plugin/hooks.template.json` / `cmd_integrations.py` | `SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop` | `PreToolUse` read/write/exec tools; `PostToolUse` omnibus/subagent/write/exec | Injects tier/override context (`SessionStart`), enforces delegation (`PreInvocation`/`PreToolUse`/`PostToolUse`/`Stop`), blocks raw KG reads/repo KG writes/`--auto-merge`. |

### Collision & Runtime Findings
1. **No JSON key collision:** Top-level group names (`herdr`, `brain-cockpit`, `context-ceiling`, `omnibus-governance`) are distinct. Additionally, `omnibus integrate antigravity` writes `~/.gemini/config/plugins/omnibus/hooks.json` instead of mutating `~/.gemini/config/hooks.json`.
2. **Bare command resolution failure risk:** `plugin/hooks.template.json` invokes bare `omnibus-hook <event> --format antigravity`. If Omnibus is installed inside a venv and `omnibus-hook` is not on global `PATH`, the hook command fails. Always materialize via `omnibus integrate antigravity --pin-python` so commands expand to `"<venv>/bin/python3" -S ".../omnibus_engine/mcp/hooks.py" ...`.
3. **Additive `PreInvocation` behavior:** `context-ceiling` emits `injectSteps` at `>=120K` tokens; `omnibus-governance` emits `injectSteps` once per delegation-required turn. Neither strips the other's group key.
4. **Subagent signal mismatch on `PreToolUse`:** `context-ceiling` gates hard `160K`/`175K` denies on `BRAIN_SUBAGENT=1`. `omnibus_engine/mcp/delegation_guard.py` (`is_subagent_session`) checks `OMNIBUS_DELEGATION_ROLE=worker`, `<SYSTEM_MESSAGE>`/`[Message]` prefixes, or transcript line 1 — not `BRAIN_SUBAGENT=1`. Subagents dispatched without `OMNIBUS_DELEGATION_ROLE=worker` rely on transcript/prefix detection to avoid false main-thread blocks.
5. **`Stop` interaction:** `brain-cockpit` records telemetry and returns `{}`; `omnibus-governance` emits a single-fire `{"decision": "continue", ...}` when a delegation-required `NO_TOOL_CALL` turn ends with 0 subagents. Benign, as `brain-cockpit` updates cleanly on each `Stop`.

### Exact Non-Destructive Merge Steps
1. **Back up live hooks first:**
   ```bash
   cp -a ~/.gemini/config/hooks.json ~/.gemini/config/hooks.json.bak
   ```
2. **Prefer isolated plugin registration (recommended):** Install Omnibus in a Python 3.13 venv and run:
   ```bash
   omnibus integrate antigravity --pin-python
   ```
   This leaves `~/.gemini/config/hooks.json` (`herdr`, `brain-cockpit`, `context-ceiling`) completely untouched while registering `~/.gemini/config/plugins/omnibus/hooks.json`.
3. **If consolidating into `~/.gemini/config/hooks.json`:** Read `~/.gemini/config/hooks.json`, preserve existing keys (`herdr`, `brain-cockpit`, `context-ceiling`) verbatim, insert **only** `"omnibus-governance"` using pinned `"<venv>/bin/python3" -S "<site-packages>/omnibus_engine/mcp/hooks.py" <event> --format antigravity` commands (never bare `omnibus-hook`), and validate:
   ```bash
   python3 -m json.tool ~/.gemini/config/hooks.json >/dev/null
   ```
4. **Smoke-test before restarting `agy`/`herdr`:** Pipe `{}` into `context_ceiling.py`, `hook_bridge.py`, and the pinned `hooks.py session-start --format antigravity` command and confirm valid JSON on stdout with exit code `0`.

---

## 4. Python 3.13 Venv Install Readiness

- **Host baseline:** `/usr/bin/python3` is `Python 3.13.5` with `venv` and `ensurepip` stdlib modules and local wheels in `/usr/share/python-wheels/` (`pip-25.1.1`, `setuptools-78.1.1`).
- **Critical isolation requirement:** `~/.local/lib/python3.13/site-packages/` has an editable install of legacy `central-brain==0.1.0` pointing to the legacy `brain` checkout. Running `meshworks` unit tests under global `/usr/bin/python3` failed `2` tests (`bridge` namespace detected on `sys.path`; legacy `brain/data` path leaked). Every v2 install **must** use an isolated `python3 -m venv` (`include-system-site-packages = false`).
- **Existing legacy `.venv` status:** Legacy `brain/.venv` (`Python 3.13.5`) contains only `central-brain`, `cmake`, `pip`, `PyYAML`, and `zstandard` — **not** suitable for Omnibus v2 without installing missing deps (and should remain isolated from v2).

| Package | Version / Tag | `requires-python` | Runtime Dependencies | Host Offline Readiness (Python 3.13) |
| :--- | :--- | :--- | :--- | :--- |
| `meshworks` | `v2.0.1` | `>=3.11` | None (pure stdlib) | **READY** — can install offline into a clean venv with `--no-build-isolation` using system `setuptools` wheel. |
| `omnibus-engine` | tag `v2.1.0` (`pyproject.toml`: `2.0.0`) | `>=3.11` | `cryptography>=42`, `PyJWT[crypto]>=2.13.0,<3`, `pyyaml>=6.0` (+ optional `[meshworks]`, `[server]`, `[postgres]`) | **BLOCKED OFFLINE** — `cryptography` and `PyJWT[crypto]` wheels are absent on host; PyPI/mirror/wheelhouse required before `ci_verify.py` or migrator can run. |
| `opscryer` | `v2.1.0` | `>=3.11` | `meshworks>=2.0,<3.0`, `pyyaml>=6.0` (+ optional `[server]`: `fastapi`, `uvicorn`, `pydantic`) | **PARTIAL** — CLI & `52/52` unit tests pass on Python `3.13.5` with `OPSCRYER_MESHWORKS_SRC`; `[server]` integration (`fastapi`) fails offline without wheels. |
