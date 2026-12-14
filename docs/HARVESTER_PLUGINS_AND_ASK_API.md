# Swappable Harvester Plugins & Backstage "Ask Omnibus" API

Omnibus keeps **tool code** completely separate from **runtime environment data**.
Every external or local data source implements one `HarvesterPlugin` interface (`engine/harvester_plugins.py`) and is swapped purely via runtime configuration (`OMNIBUS_HARVESTER_CONFIG` JSON file/string or `OMNIBUS_HARVESTER_PLUGINS`) or Python entry points (`group="brain.harvesters"`).

## Built-In Interchangeable Plugins

| Plugin (`type`) | Kind | Purpose | Swaps With |
| :--- | :--- | :--- | :--- |
| `gitlab_direct` | `scm` | Direct GitLab v4 API (homelab or work laptop; supports explicit `projects`, `groups`, or `discover_membership`) | `backstage_gitlab` |
| `backstage_gitlab` | `scm` | GitLab v4 API routed through a Backstage proxy (`/api/proxy/gitlab/api/v4`), auto-picking up `gitlab.com/project-slug` annotations discovered by `backstage_catalog` | `gitlab_direct` |
| `backstage_catalog` | `catalog` | Ingests Backstage `/api/catalog/entities`, relations (`ownedBy`, `partOf`, `dependsOn`, `providesApi`, `consumesApi`), `metadata.links`, and Backstage entity URLs | — |
| `brain_curated_kg` | `curated_kg` | Ingests Omnibus's 3-tier curated Knowledge Graph (`company`, `group`, `personal`) including multi-link `control_plane_urls` curated via `omnibus kg upsert-node --link` | — |
| `workspace_ast` | `workspace` | Scans local cloned git repos (`.git/config`, `catalog-info.yaml`, `.ai/skills/`, manifests) with zero cluster required | — |
| `harbor_registry` | `registry` | Polls Harbor / OCI v2 health and project repository counts with Harbor Web UI links | — |
| `http_probes` | `probes` | Live HTTP/HTTPS probes supporting rich `{name, url, primary_url, control_plane_urls}` dashboard links | — |
| `kubernetes_live` | `kubernetes` | Read-only K8s API harvester (in-cluster ServiceAccount or explicit `api_url`) discovering real nodes, namespaces, deployments/statefulsets, CrashLoop/OOM faults, `HTTPRoute`/`Ingress` URLs, and ArgoCD links | — |
| `prometheus_metrics` | `metrics` | Live Prometheus CPU/RAM host metrics and firing alerts overlaid onto matching K8s nodes/deployments (direct or Backstage-proxied) | — |

Both `gitlab_direct` and `backstage_gitlab` emit identical canonical repository and CI test node IDs (`proj-<slug>`, `test-ci-<slug>`), so links and metrics merge onto the same boxes when switching environments.

---

## 3 Runtime Profiles (Bring-Your-Own Config)

Set `OMNIBUS_HARVESTER_CONFIG=/path/to/harvesters.json` at runtime (never commit private environment configs to the Omnibus repo).

### 1. Homelab / Direct Cluster
```json
{
  "profile": "direct_cluster",
  "plugins": [
    {
      "type": "gitlab_direct",
      "config": {
        "api_url": "https://git.cluster.example.org/api/v4",
        "token_env": "GITLAB_READ_TOKEN",
        "groups": ["prod"]
      }
    },
    {
      "type": "harbor_registry",
      "config": {
        "api_url": "https://registry.cluster.example.org/api/v2.0",
        "projects": ["library", "platform"]
      }
    },
    {
      "type": "http_probes",
      "config": {
        "probes": [
          {
            "name": "opscryer",
            "url": "https://opscryer.cluster.example.org/healthz",
            "primary_url": "https://opscryer.cluster.example.org",
            "control_plane_urls": [
              {"label": "Grafana Overview", "url": "https://grafana.cluster.example.org/d/overview", "system": "grafana"},
              {"label": "ArgoCD App", "url": "https://argocd.cluster.example.org/applications/opscryer", "system": "argocd"}
            ]
          }
        ]
      }
    },
    { "type": "brain_curated_kg", "config": { "auto_resolve": true } }
  ]
}
```

### 2. Company Backstage Installation
```json
{
  "profile": "company_backstage",
  "plugins": [
    {
      "type": "backstage_catalog",
      "config": {
        "base_url": "https://backstage.company.example.org",
        "token_env": "OMNIBUS_BACKSTAGE_TOKEN"
      }
    },
    {
      "type": "backstage_gitlab",
      "config": {
        "base_url": "https://backstage.company.example.org",
        "proxy_path": "/api/proxy/gitlab/api/v4",
        "token_env": "OMNIBUS_BACKSTAGE_TOKEN"
      }
    },
    { "type": "brain_curated_kg", "config": { "auto_resolve": true } }
  ]
}
```

### 3. Work Laptop Direct (Zero Cluster Required)
```json
{
  "profile": "work_laptop",
  "plugins": [
    {
      "type": "gitlab_direct",
      "config": {
        "api_url": "https://gitlab.company.example.org/api/v4",
        "token_env": "GITLAB_TOKEN",
        "discover_membership": true
      }
    },
    {
      "type": "workspace_ast",
      "config": { "roots": ["/path/to/local/repos"] }
    },
    { "type": "brain_curated_kg", "config": { "auto_resolve": true } }
  ]
}
```

---

## Backstage "Ask Omnibus" API (`GET/POST /api/v1/ask`)

Omnibus exposes a deterministic, zero-AI, MLS-rank-filtered Q&A API directly on `serve-api`:

- `GET /api/v1/harvesters` — Active profile, registered plugin types, and last harvest status.
- `GET /api/v1/ask?q=<question>&limit=6&live=0` — Query the merged Knowledge Graph, live telemetry, and curated deep-links.
- `POST /api/v1/ask` — Read-only JSON query body `{"question": "...", "limit": 6, "live": false}`.

Example Backstage `app-config.yaml` proxy block:
```yaml
proxy:
  endpoints:
    '/brain':
      target: 'https://brain.company.example.org'
      allowedMethods: ['GET', 'POST']
      headers:
        Authorization: 'Bearer ${OMNIBUS_LIVE_API_TOKEN}'
```

Your Backstage Question Box card simply calls `GET /api/proxy/brain/api/v1/ask?q=...` and renders `answer`, `matches[]`, `neighbors[]`, and 1-click `quick_links[]`.

## Curating Multi-Link Dashboards via CLI / `omnibus-curator`

```bash
python -m omnibus_engine.cli kg upsert-node \
  --tier personal \
  --id svc:payments-api \
  --label "Payments API" \
  --kind service \
  --domain deployments_k8s \
  --summary "Production payment settlement service" \
  --url "https://payments.cluster.example.org" \
  --link "Grafana SLO=https://grafana.cluster.example.org/d/payments-slo" \
  --link "ArgoCD App|argocd=https://argocd.cluster.example.org/applications/payments-api" \
  --direct
```
