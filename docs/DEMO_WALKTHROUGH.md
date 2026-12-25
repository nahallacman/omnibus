<!-- SPDX-License-Identifier: Apache-2.0 -->
# Omnibus 60-Second Showcase Demo Walkthrough

Try Omnibus end-to-end in under a minute using the packaged synthetic sample Obsidian vault (`omnibus_engine/data/sample_vault/`, mirrored in [`examples/sample-vault/`](../examples/sample-vault/))—with zero cloud credentials, zero external network calls, and zero mutation to your real `~/.omnibus` home directory.

---

## 1. One-Command Isolated Showcase (`omnibus demo --pretty`)

Install from PyPI and run the self-contained demo from anywhere (no repository clone required):

```bash
pip install omnibus-engine
omnibus demo --pretty
# Or emit full machine-readable JSON:
omnibus demo
```

What it executes automatically inside an isolated temporary `OMNIBUS_HOME`:

1. **Workstation bootstrap (`bootstrap_workstation(mode="local")`):** Provisions an isolated private `OMNIBUS_HOME`, local encryption key, and empty `company`, `group`, and `personal` tier graphs.
2. **Five-tier precedence & security floor locks (`resolve_tier_overrides()`):**
   - Seeds `deployment-standards` across `company`, `group`, and `personal` -> **`personal` wins** (legal override).
   - Seeds `observability-alerts` across `company` and `group` -> **`group` wins** (legal team override).
   - Seeds `secret-hygiene-floor` in `company` with `non_overridable: true` and attempts a `personal` override -> **blocked with `NON_OVERRIDABLE_SKILL_LOCK`**.
3. **Extensible Multi-Source Harvest (`git_layers` 4-layer Git repos + `obsidian_vault`):**
   - Synthesizes a 4-layer Git setup (`company-platform-standards`, `payments-engineering`, `engineer-personal-playbook`, `checkout-service` with Backstage `catalog-info.yaml`, polyglot manifests, and runbooks) alongside [`examples/sample-vault/`](../examples/sample-vault/), registers both via `register_source`, and syncs them deterministically with zero AI calls (`sync_sources`).
   - Emits a **`token_savings_comparison`** proving >98% token reduction (`naive_full_corpus_tokens_est` vs. bounded `omnibus_query` MCP output in single-digit ms).
   - Lists ready-to-enable Phase 2 connectors (`kubernetes_live`, `gitlab_direct`, `backstage_gitlab`, `prometheus_metrics`, `harbor_registry`) and the `omnibus.harvesters` Python entry-point extension hook.
   - Excludes `.obsidian/` and `Private/` automatically (`PRIVATE_CANARY_EXCLUDED` returns **`0` hits**) and redacts `glpat-DEMO00001234` inside [`Security/Redaction_Proof.md`](../examples/sample-vault/Security/Redaction_Proof.md) to `[REDACTED_TOKEN]`.
4. **Boundary linting (`validate_all_tiers()`):** Verifies Bell-LaPadula no-write-down provenance, Vault-ref hygiene, and zero credential leaks across all tiers.
5. **System-1 Natural-Language Q&A (`omnibus_ask` MCP, `0` LLM tokens):** Routes 4 real natural-language operational questions (*runbook how-to*, *2-hop blast radius*, *503 incident triage matching recorded operational observations*, and *skill override/lock governance*) with calibrated confidence + Shannon entropy `H(p)`, and proves fail-closed `escalate_to_system2: true` on an out-of-scope question.
6. **2-hop neighborhood traversal (`traverse_relations("Payments Service", depth=2)`):** Resolves 1-hop (`TLS Rotation`, `Precedence Policy`, `Home`) and 2-hop (`MLS Clearance Example`, `Redaction Proof`) neighbors and generates a ready-to-open OpsCryer deep link.

---

## 2. Interactive CLI Walkthrough

To persist the sample vault into your real local workstation tiers (`~/.omnibus`) and explore interactively:

```bash
# 1. Install Omnibus from PyPI (include [server] if you want to pair with OpsCryer)
pip install "omnibus-engine[server]"

# 2. Verify installation & initialize isolated local tiers under ~/.omnibus
omnibus --version
omnibus init --mode local
omnibus doctor

# 3. Discover local Obsidian vaults (reads ~/.omnibus/config.json, Obsidian app registry, and common folders)
omnibus kg vaults

# 4. Harvest the synthetic sample vault (from a repo checkout) or your own vault into your personal tier
omnibus kg harvest-obsidian --vault examples/sample-vault

# 5. Validate boundary hygiene across company, group, and personal tiers
omnibus kg validate

# 6. Run System-1 natural-language questions, structured ingest, and bounded queries
omnibus kg ask "How do we rotate TLS certs for payments?"
omnibus kg ingest --from-text "payments-api depends on redis-cluster for idempotency keys"
omnibus kg query "Payments Service" --limit 5
omnibus kg query "PRIVATE_CANARY_EXCLUDED"        # 0 matches (Private/ excluded)
omnibus kg query "Redaction Proof" --limit 3      # Summary contains [REDACTED_TOKEN]

# 7. Delve into 2-hop relations and generate/open clickable OpsCryer deep links
omnibus kg relations "Payments Service" --depth 2 --open
omnibus kg link "Payments Service" --view local_links --depth 2 --open
```

---

## 3. Connect Your AI Host & Use the Interactive Vault Browser (SEP-1865)

Wire Omnibus into any MCP-capable editor or agent in one command—every host shares the exact same vendor-neutral `omnibus-mcp` server, `omnibus-hook` guardrails, and `ui://omnibus/app.html` SEP-1865 UI:

```bash
omnibus integrate vscode        # Writes .vscode/mcp.json
omnibus integrate cursor        # Writes .cursor/mcp.json
omnibus integrate claude-code   # Writes .mcp.json + .claude/settings.local.json (MCP + hooks)
omnibus integrate codex         # Emits Codex CLI [mcp_servers.omnibus] TOML
omnibus integrate mcp-json      # Writes generic mcp.json (Claude Desktop, Windsurf, Zed, etc.)
omnibus integrate antigravity   # Installs thin plugin/ bundle for agy CLI + GUI
```

Once connected, open the **Omnibus Inspector** (`omnibus_open_inspector`) in any SEP-1865 GUI host (or get concise Markdown in CLI hosts):

- **Precedence & Overrides tab:** Inspect winning tier overrides (`company < group < personal < project .ai/ < project_local`) alongside pinned `non_overridable` security locks.
- **Sources tab:** Register and sync extensible multi-source harvesters (`git_layers`, `obsidian_vault`, `git_repo`, `markdown_docs`, plus ready-to-enable `kubernetes_live` and `gitlab_direct` connectors) and inspect raw indexed corpus bytes/tokens.
- **Knowledge Graph tab:** Ask natural-language questions via **Ask (System-1)** (`omnibus_ask`, showing intent, calibrated confidence/entropy, matched observations, neighbor pills, and decision trace) or search across all tiers, expand 2-hop inbound/outbound relations inline (`omnibus_relations`), open clickable company source/control-plane links, and jump straight to OpsCryer.
- **Obsidian Vault tab (Interactive Vault Browser):** Powered by `omnibus_browse_vault`, auto-discovers your local vaults as one-click chips, lets you browse folders and inspect secret-redacted `.md` note previews read-only (excluding `.obsidian`, `.trash`, `Private`, and binary/key files), and triggers one-click **Harvest Vault** directly into your personal tier.
- **Empirical Proof tab:** Displays live measured telemetry from `omnibus_metrics`.

---

## 4. Pair Live Local Tiers with OpsCryer Spatial Cockpit

Expose your local `company`, `group`, and `personal` tiers (including harvested Obsidian notes) to **OpsCryer** over localhost:

```bash
# Terminal 1: Start Omnibus API with local tiers merged into /api/v1/graph/catalog
# (Use OMNIBUS_API_TOKEN for bearer auth, or OMNIBUS_ALLOW_INSECURE_LOCAL_ANON=1 on loopback only for local demos)
export OMNIBUS_INCLUDE_LOCAL_TIERS=1
export OMNIBUS_ALLOW_INSECURE_LOCAL_ANON=1
uvicorn omnibus_engine.api.app:create_app --factory --host 127.0.0.1 --port 8091

# Terminal 2: Point OpsCryer at your local Omnibus API
export OPSCRYER_OMNIBUS_API_URL="http://127.0.0.1:8091"
# Launch OpsCryer on http://127.0.0.1:8088, then jump directly to a 2-hop focus view:
omnibus kg relations "Payments Service" --depth 2 --open
```

---

## 5. Sample Vault Structure (`examples/sample-vault/`)

| Path | Kind / Domain | MLS Label | Purpose in Demo |
| :--- | :--- | :--- | :--- |
| [`Home.md`](../examples/sample-vault/Home.md) | `moc` / `processes_workflows` | `rank: 0` | Entry Map of Content connecting all notes via `[[Wikilinks]]`. |
| [`Architecture/Payments_Service.md`](../examples/sample-vault/Architecture/Payments_Service.md) | `service` / `deployments_k8s` | `rank: 0` | 2-hop traversal focal node linking runbooks and ADRs. |
| [`Runbooks/TLS_Rotation.md`](../examples/sample-vault/Runbooks/TLS_Rotation.md) | `runbook` / `deployments_k8s` | `rank: 10`, `secops` | Operational runbook linking service, MLS policy, and redaction check. |
| [`Decisions/Precedence_Policy.md`](../examples/sample-vault/Decisions/Precedence_Policy.md) | `decision` / `company_org` | `rank: 0` | ADR explaining 5-tier overrides vs. `non_overridable` security floors. |
| [`Security/MLS_Clearance_Example.md`](../examples/sample-vault/Security/MLS_Clearance_Example.md) | `concept` / `processes_workflows` | `rank: 25`, `secops` | Demonstrates Bell-LaPadula clearance dominance and no-write-down. |
| [`Security/Redaction_Proof.md`](../examples/sample-vault/Security/Redaction_Proof.md) | `runbook` / `processes_workflows` | `rank: 10` | Contains synthetic `glpat-DEMO00001234` scrubbed to `[REDACTED_TOKEN]`. |
| [`Private/Personal_Diary.md`](../examples/sample-vault/Private/Personal_Diary.md) | *(Excluded)* | *(Never indexed)* | Contains `PRIVATE_CANARY_EXCLUDED` proving `Private/` stays out of the KG. |

---

## 6. Reproducible Empirical Benchmarks

Verify latency, context savings, and hook guardrails on your own machine anytime:

```bash
python scripts/benchmark_mcp_and_hooks.py
omnibus metrics
```

| Measured Dimension | Verified Result | Notes |
| :--- | :--- | :--- |
| **Context Reduction vs. Raw KG Reads** | **`99.6%`** | Bounded `omnibus_query` slices vs. loading full multi-tier KG JSON into prompts. |
| **Persistent Stdio MCP Query Latency (p50)** | **`3.7 ms`** | Measured end-to-end across JSON-RPC `tools/call` (`omnibus_query`). |
| **Stdlib `python -S` Lifecycle Hooks (p50)** | **`~45 ms`** | Cross-host `SessionStart` & `PreToolUse` mechanical guardrails with zero external deps. |
