<!-- SPDX-License-Identifier: Apache-2.0 -->
# Extensible Multi-Source Harvester Plugins & Ask API

Omnibus keeps **tool code** completely separate from **runtime organizational data**.
Every local or remote data source implements the deterministic Zero-AI `HarvesterPlugin` contract ([`src/omnibus_engine/harvesters/registry.py`](../src/omnibus_engine/harvesters/registry.py)) and plugs into the exact same declarative registry (`~/.omnibus/sources.json`), CLI (`omnibus sources`), MCP tool (`omnibus_sources`), Inspector UI (**Sources** tab), and Python entry-point loader (`group="omnibus.harvesters"`).

---

## Phased Rollout: Start Local, Extend Incrementally

Start with zero-auth local sources to demonstrate immediate multi-source token savings on day 1, then plug in authenticated cluster/SCM connectors on the exact same pipeline:

| Phase | Plugin (`type`) | Stage | Auth | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **Phase 1 (Start Here)** | `git_layers` | `core` | None | Harvests the **4-layer Git setup** (`company` < `group` < `personal` < `project .ai/`): polyglot manifests (`pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`, `pom.xml`, `*.csproj`, `Chart.yaml`), Backstage `catalog-info.yaml`, `SKILL.md` override/lock edges, and Markdown docs/ADRs/runbooks with secret redaction. |
| **Phase 1 (Start Here)** | `obsidian_vault` | `core` | None | Deterministically harvests local Obsidian Markdown vaults into the `personal` tier (`[[Wikilinks]]`, YAML frontmatter MLS labels, `Private/` exclusion, automatic DLP secret redaction). |
| **Phase 1 (Local Docs)** | `git_repo` / `markdown_docs` | `core` | None | Harvests an individual local Git repository or Markdown docs/ADR folder into `company`, `group`, or `personal`. |
| **Phase 1 (Local Catalog)** | `backstage_catalog` / `workspace_ast` / `brain_curated_kg` | `core` | None | Local Backstage `catalog-info.yaml`, workspace AST, and curated 3-tier KG overlay. |
| **Phase 2 (Connectors)** | `kubernetes_live` | `connector` | Read-only bearer (`token_env`) | Read-only K8s API harvester discovering namespaces, deployments, replica health, and containment edges. |
| **Phase 2 (Connectors)** | `gitlab_direct` / `backstage_gitlab` | `connector` | Read-only PAT (`token_env`) | Authenticated GitLab REST API v4 project and Backstage-annotated repo harvester with fail-closed 401/403 skeleton suppression. |
| **Phase 2 (Ops Telemetry)** | `prometheus_metrics` / `harbor_registry` / `http_probes` | `connector` | Optional (`token_env`) | Live Prometheus alerts/metrics, Harbor/OCI registry counts, and SSRF-guarded HTTP probes. |

> **Zero Plaintext Secrets in `sources.json`:** `register_source()` fails closed (`SOURCE_SECRET_REJECTED`) if a config includes raw `token`, `password`, `secret`, or `api_key` fields. Always pass `token_env` referencing an environment variable, and set `SSL_CERT_FILE` or `REQUESTS_CA_BUNDLE` for corporate internal CA certificates.

---

## Quickstart: Multi-Source CLI & MCP Workflow

```bash
# 1. Inspect built-in + third-party entry-point harvester plugins
omnibus sources types

# 2. Phase 1: Register 4-layer Git repos + Obsidian vault
omnibus sources add --id work-4layer --type git_layers \
  --company /path/to/company-platform \
  --group /path/to/payments-team \
  --personal /path/to/personal-playbook \
  --project /path/to/checkout-service

omnibus sources add --id my-vault --type obsidian_vault --path /path/to/MyVault

# 3. Sync all sources deterministically (0 LLM calls; tracks raw corpus bytes for token-savings proof)
omnibus sources sync

# 4. Query unified multi-source graph & check measured token savings
omnibus kg query "payments-api" --limit 8
omnibus kg relations "payments-api" --depth 2
omnibus metrics
```

### Phase 2: Plugging In Kubernetes & GitLab (Same Registry, Zero Core Edits)

```bash
# Register K8s and GitLab connectors referencing env vars for read-only tokens
omnibus sources add --id prod-k8s --type kubernetes_live \
  --url https://k8s.company.example.org:6443 --namespace payments --token-env K8S_READ_TOKEN

omnibus sources add --id company-gitlab --type gitlab_direct \
  --url https://gitlab.company.example.org --token-env GITLAB_READ_TOKEN

# Sync all configured sources together
omnibus sources sync
```

---

## Writing a Custom Third-Party Harvester Plugin (Extensible Entry Points)

Any internal team can ship a custom harvester (e.g., Confluence, Jira, ServiceNow, internal CMDB) in ~15 lines of Python without forking Omnibus:

```python
from omnibus_engine.harvesters.registry import HarvestContext, HarvesterPlugin, HarvestResult


class InternalCmdbHarvester(HarvesterPlugin):
    plugin_id = "internal_cmdb"
    description = "Harvests service ownership from the company CMDB."
    requires_auth = True
    default_tier = "company"
    stage = "connector"
    config_schema = {"url": "CMDB API URL", "token_env": "Env var for read-only API token"}

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        nodes = [{"id": "svc:billing", "label": "Billing API", "kind": "service", "tier": "company"}]
        return HarvestResult(
            plugin_id=self.plugin_id,
            nodes=nodes,
            metadata={"stats": {"files_scanned": 1, "source_bytes_scanned": 4096}},
        )
```

Expose it via standard Python packaging in your plugin's `pyproject.toml`:

```toml
[project.entry-points."omnibus.harvesters"]
internal_cmdb = "my_company_omnibus.cmdb:InternalCmdbHarvester"
```

Once installed into the Python environment, `omnibus sources types`, `omnibus sources add --type internal_cmdb ...`, `omnibus_sources` MCP, and the Inspector UI discover it automatically.

---

## Curating Nodes with Clickable Company Deep-Links

Attach primary URLs and multiple control-plane links (Backstage, Grafana, GitLab, Jira, runbooks) directly from CLI or MCP (`omnibus_add_node`):

```bash
omnibus kg add-node \
  --tier personal \
  --id svc:payments-api \
  --label "Payments API" \
  --kind service \
  --domain deployments_k8s \
  --summary "Production payment settlement service" \
  --url "https://backstage.company.example.org/catalog/default/component/payments-api" \
  --link "Grafana SLO|grafana=https://grafana.company.example.org/d/payments-slo" \
  --link "ArgoCD App|argocd=https://argocd.company.example.org/applications/payments-api" \
  --tags "payments,tier-1"
```

---

## System-1 Decision Tree Natural-Language Ask (`omnibus_ask`, `omnibus kg ask`, & `/api/v1/ask`)

Omnibus dynamically compiles an acyclic **System-1 Decision Tree** (`src/omnibus_engine/kg/system1_nl.py`) directly from whatever sources you have harvested—with **zero hardcoded services** and **`0` LLM tokens** by default:

- **Typed Intent Predicates with Calibrated Confidence & Entropy:** Classifies `blast_radius`, `incident_triage`, `runbook_how_to`, `ownership_lookup`, `governance_override`, and `topology_lookup` using logistic-sigmoid probabilities and Bernoulli Shannon entropy `H(p)`, emitting `escalate_to_system2: true` when no graph match exists or confidence drops below threshold.
- **MCP & CLI Entry Points:**
  - MCP tool: `omnibus_ask(question="What breaks if payments-api restarts?", limit=6)` (plus upgraded natural-language `omnibus_query`).
  - CLI command: `omnibus kg ask "How do we rotate TLS certs for payments?"`
- **Optional Upgrades:**
  - Automatically enriches parameters and incident triage playbooks when optional `meshworks` is installed (`pip install "omnibus-engine[meshworks]"`), while running 100% standalone without it.
  - Pluggable System-1 scorer hook (`register_predicate_scorer(fn)`) allows teams to attach an optional local or enterprise small classifier only for ambiguous high-entropy queries (`H(p) >= 0.85`).
- **Backstage / ASGI HTTP API (`pip install "omnibus-engine[server]"`):**
  - `GET /api/v1/harvesters` — Active registered plugin types and status.
  - `GET /api/v1/ask?q=<question>&limit=6&live=0` — Query the merged Knowledge Graph, live telemetry, and curated deep-links.
  - `POST /api/v1/ask` — Read-only JSON query body `{"question": "...", "limit": 6, "live": false}`.
