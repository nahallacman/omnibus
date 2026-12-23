<!-- SPDX-License-Identifier: Apache-2.0 -->
# Privacy Policy — Omnibus (`omnibus-engine`)

**Effective Version:** `omnibus-engine` v2.x  
**Maintainer:** nahallacman ([https://github.com/nahallacman/omnibus](https://github.com/nahallacman/omnibus))  
**License:** Apache License, Version 2.0

Omnibus is designed from the ground up as a **local-first, air-gap-compatible** Knowledge Graph and skill governance engine. It does not operate any hosted SaaS service, analytics backend, or telemetry collector.

---

## 1. Zero Telemetry & Zero Phone-Home

- **No usage analytics, telemetry, or crash reports** are collected or transmitted by Omnibus.
- **No external network calls in the UI:** The bundled SEP-1865 MCP App (`omnibus-app.html`) is 100% self-contained with zero external `http://` or `https://` resources, fonts, scripts, or tracking pixels.
- **Mechanically verified in CI:** Every offline CI run (`scripts/ci_verify.py`) executes the full unit test suite under an outbound socket and DNS trap (`enforce_airgap_socket_trap()`) and fails closed if any external URL appears in the UI bundle.

---

## 2. What Data Is Stored Locally

All Omnibus data stays on your machine unless you explicitly configure a remote source or team Git repository:

| Location | Contents | Purpose |
| :--- | :--- | :--- |
| `~/.omnibus` (`OMNIBUS_HOME`) | Tiered Knowledge Graph JSON (`personal`, `group`, `company`), optional SQLite WAL store, `sources.json` registry, and local session metrics (`omnibus_metrics.jsonl`) | Persistent local search, override resolution, and token-savings metrics |
| `~/.omnibus/config.json` | Local Omnibus preferences and last-used/remembered Obsidian vault paths | Restores user settings and vault picker shortcuts across sessions |
| `~/.omnibus/write-queue.json` | Queued candidate Knowledge Graph mutation proposals (`omnibus kg queue` / `omnibus_queue`) | Stages asymmetric read/write proposals locally for higher-tier model or human review before approval |
| `$PLUGIN_DATA` (Antigravity plugin storage) | Isolated version-pinned Python virtual environment (`venv/`) and `.ready-<version>` stamp | Self-contained Tier 2 plugin runtime without modifying system Python |
| Encrypted OIDC cache (`oidc-session.aead.json`, opt-in central mode only) | AES-256-GCM + HKDF-SHA256 encrypted session metadata for clearance ranks `< 40` | Encrypted local caching when you explicitly opt into central mode (`rank >= 40` streams in memory only) |

---

## 3. When Network Requests Occur

Omnibus makes network requests **only** in the following user-initiated situations:

1. **First-Run Plugin Bootstrap (Tier 2 installs only, once per plugin version):** When installed via a standalone plugin bundle without a preinstalled `omnibus-engine` package, `scripts/bootstrap_mcp.py` creates an isolated virtual environment under `$PLUGIN_DATA/venv` and installs `omnibus-engine==<version>` from PyPI (or your configured `PIP_INDEX_URL`, `UV_INDEX_URL`, `PIP_FIND_LINKS`, or `OMNIBUS_WHEELHOUSE`). Setting `OMNIBUS_OFFLINE=1` disables all network downloads.
2. **Explicitly Configured Connectors (Opt-In Only):** Omnibus never scans remote GitLab instances, Kubernetes APIs, Backstage catalogs, or central sync servers unless you explicitly register them via `omnibus sources add` or `omnibus init --url ...`.
3. **User-Invoked Local Routing & Ops Helpers (`omnibus_route_local`):** When explicitly invoked by the user, `omnibus_route_local` can call optional strictly-loopback (`127.0.0.1` / `localhost`) local LLM endpoints, execute opt-in `git pull --ff-only` updates only when `allow_mutating=true` is explicitly passed, and query remote CI pipelines only when `GITLAB_BASE_URL` (or the Omnibus CI API URL variable) is explicitly configured in the environment.
4. **Passive Merge Request Staging (`--open-mr`, Opt-In Only):** When you explicitly pass `--open-mr` on a Git-backed `group` or `company` tier repo, Omnibus verifies the diff contains 100% passive data/docs, pushes the rolling branch to your host-pinned GitLab remote, and opens or reuses a human-review Merge Request (auto-merge is strictly disabled).
5. **Outbound Slack Alerts (`slack_watcher`, Opt-In Only):** When explicitly invoked with a configured `SLACK_WEBHOOK_URL` via `omnibus_engine.integrations.slack_watcher` (for blocked-task alerts or human-review MR notices), Omnibus sends an HTTPS `POST` request to that validated webhook URL (enforcing TLS `>= 1.2` and blocking private/loopback SSRF targets). No outbound Slack traffic occurs unless you explicitly invoke the watcher or publisher helpers.

---

## 4. Local File Access, Secret Redaction & Hook Boundaries

- **Explicit Source Opt-In:** Local Obsidian vaults and Git repositories are indexed only when explicitly passed to `omnibus_harvest_obsidian` or registered via `omnibus_sources`.
- **Read-Only Local Vault Auto-Discovery for UI Pickers:** When you invoke `omnibus_open_inspector` or `omnibus_browse_vault`, Omnibus performs read-only local Obsidian vault auto-discovery—reading Obsidian Desktop's local `obsidian.json` registry and checking standard user folders (`~/Documents`, `~/Obsidian`, `~/Vaults`, `~/Notes`) for `.obsidian` directories—solely to populate UI picker chips and folder listings. Note contents are **not** indexed into the Knowledge Graph until you explicitly harvest or register a vault.
- **Personal Tier Isolation & DLP:** Harvested Obsidian notes stay strictly inside your local `personal` tier (never promoted to shared `group`/`company` repositories). Sensitive folders (`.obsidian`, `.trash`, `.git`, `Private`, `private`, `node_modules`) are excluded by default, symlink escapes are rejected, and detected tokens, API keys, and private-key blocks are replaced with `[REDACTED_TOKEN]`.
- **Zero Plaintext Credentials in Config:** `sources.json` rejects raw secret fields (`token`, `password`, `secret`, `api_key`, `private_key`) and accepts environment-variable references (`token_env`) only.
- **Minimal Default Hook Scope & Opt-Out (`OMNIBUS_RAW_KG_GUARD=0`):** In public Tier 2 distributions, `PreToolUse` hooks match only file read/write tools (not shell execution) to block raw Knowledge Graph JSON context bloat and accidental writes into code repositories. If you intentionally need to inspect raw Knowledge Graph JSON directly in a session, set `OMNIBUS_RAW_KG_GUARD=0` (or `false`/`no`/`off`) to disable `RAW_KG_CONTEXT_BLOAT_GUARD` while keeping the `TOOL_REPO_KG_WRITE_BLOCKED` code-repository write guard active. Optional delegation and auto-merge guards are **disabled by default** and activate only when explicitly enabled via workspace `.ai/harness.yaml` or `OMNIBUS_GOVERNANCE_MODE=strict`.
- **Strict Existence-Oracle Suppression (`OMNIBUS_SECURITY_MODE=secure`):** By default (`OMNIBUS_SECURITY_MODE=standard`), local mutations enforce MLS overwrite protection with standard `"created"`/`"updated"`/`"removed"` feedback. Setting `OMNIBUS_SECURITY_MODE=secure` hides node, edge, and write-queue existence-oracle side channels by returning opaque `WRITE_REJECTED` denials, uniform `"upserted"` actions, and omitting existence booleans (see [SECURITY.md](SECURITY.md)).

---

## 5. Data Retention & Deletion

- **Uninstall Plugin:** Removing the Omnibus plugin from Antigravity terminates the stdio MCP server and allows safe removal of `$PLUGIN_DATA`.
- **Delete All Local State:** Removing `~/.omnibus` (or your custom `OMNIBUS_HOME`) permanently deletes all locally indexed graphs, harvested notes, source registrations, and metrics.

---

## 6. Contact & Security Reporting

For privacy or security questions, see [SECURITY.md](SECURITY.md) or open a Security Advisory at [https://github.com/nahallacman/omnibus/security](https://github.com/nahallacman/omnibus/security).
