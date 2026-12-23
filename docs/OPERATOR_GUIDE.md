<!-- SPDX-License-Identifier: Apache-2.0 -->
# Omnibus v2.0 — Operator & Central Sync Guide

Concise operational runbook for installing **Omnibus (`omnibus-engine` v2.0)**, harvesting multi-source organizational knowledge, deploying the hardened Central API & MLS Sync service, enforcing Bell-LaPadula clearance controls, wiring vendor-neutral AI clients, and running offline verification gates.

---

## 1. Installation & Workstation Bootstrap

Omnibus requires **Python `>= 3.11`**. Core CLI, MCP, lifecycle hooks, MLS cryptography, and local harvesters depend strictly on standard PyPI packages (`cryptography`, `PyJWT[crypto]`, `pyyaml`).

| Install Profile | Command | Included Capabilities |
| :--- | :--- | :--- |
| **Standalone Core (Default)** | `pip install -e .` | `omnibus` CLI, `omnibus-mcp` stdio server + SEP-1865 UI, `omnibus-hook` guardrails, 4-layer Git & Obsidian harvesters, System-1 `0`-LLM-token Q&A, MLS lattice & AEAD envelopes, SQLite WAL store. |
| **Central API Server** | `pip install -e ".[server]"` | Adds `fastapi`, `uvicorn`, and `pydantic` for the live HTTP/ASGI server (`create_app`), `/api/v1/ask`, OpsCryer spatial catalog, and Backstage export. |
| **Multi-Replica PostgreSQL** | `pip install -e ".[server,postgres]"` | Adds `psycopg[binary]` v3 for horizontally scaled `replicas >= 2` deployments with PostgreSQL advisory locks. |
| **Optional Meshworks Companion** | `pip install git+https://github.com/nahallacman/meshworks.git` | Optional companion (hosted on GitHub rather than PyPI) adding model casting (`omnibus ops cast`), System-1 triage enrichment, golf benchmarks, and `meshworks.airgap` extras. |

> **Note on `.[full]` and `.[meshworks]`:** Because `meshworks>=2.0` is distributed via GitHub (`https://github.com/nahallacman/meshworks`) or an internal wheelhouse rather than public PyPI, install `meshworks` from GitHub first (or supply `--find-links <wheelhouse>`) before requesting `.[meshworks]` or `.[full]`.

### First-Time Workstation Setup

Omnibus keeps organizational data strictly outside tracked source repositories under `OMNIBUS_HOME` (default `~/.omnibus`), protected with Windows DPAPI (`dpapi-v1`) or POSIX `0600` (`file-0600-v1`) key wrapping.

**POSIX (Linux / macOS — Bash):**

```bash
# 1. Install standalone core (or ".[server]" if running the local API / pairing with OpsCryer)
pip install -e .

# 2. Optional: configure custom isolated home/data paths (defaults to ~/.omnibus)
export OMNIBUS_HOME="$HOME/.omnibus"
export OMNIBUS_DATA_DIR="$OMNIBUS_HOME/data"

# 3. Bootstrap private keystore, tiers (company/group/personal), and SQLite state store
omnibus init --mode local
omnibus status
```

**Windows (PowerShell):**

```powershell
# 1. Install standalone core (or ".[server]" if running the local API / pairing with OpsCryer)
pip install -e .

# 2. Optional: configure custom isolated home/data paths (defaults to $HOME\.omnibus)
$env:OMNIBUS_HOME = Join-Path $HOME ".omnibus"
$env:OMNIBUS_DATA_DIR = Join-Path $env:OMNIBUS_HOME "data"

# 3. Bootstrap private keystore, tiers (company/group/personal), and SQLite state store
omnibus init --mode local
omnibus status
```

---

## 2. Multi-Source Harvesting (`omnibus sources`)

All local and remote harvesters share the deterministic Zero-AI `HarvesterPlugin` contract (`src/omnibus_engine/harvesters/registry.py`), declarative registry (`~/.omnibus/sources.json`), and third-party Python entry-point discovery (`omnibus.harvesters`).

| Source Type (`--type`) | Stage | Auth | Target Tier(s) | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `git_layers` | `core` | None | `company`, `group`, `personal` | Harvests the 4-layer Git setup (`--company`, `--group`, `--personal`, `--project`): manifests, Backstage `catalog-info.yaml`, `SKILL.md` override/lock edges, and Markdown runbooks/ADRs. |
| `obsidian_vault` | `core` | None | `personal` (pinned) | Deterministically harvests local Obsidian vaults (`[[Wikilinks]]`, YAML frontmatter MLS labels, default `Private/`/`.obsidian/`/`.trash/` exclusion, automatic DLP secret redaction). |
| `markdown_docs` | `core` | None | Configurable (`--tier`) | Indexes standalone Markdown docs, ADRs, and runbook folders. |
| `git_repo` | `core` | None | Configurable (`--tier`) | Indexes an individual local Git repository. |
| `kubernetes_live` | `connector` | Read-only bearer (`--token-env`) | `company` | Discovers namespaces, deployments, replica health, and containment edges via Kubernetes API. |
| `gitlab_direct` | `connector` | Read-only PAT (`--token-env`) | `company` | Indexes GitLab REST API v4 repositories and metadata with fail-closed 401/403 handling. |

> **Zero Plaintext Secrets in `sources.json`:** `omnibus sources add` fails closed (`SOURCE_SECRET_REJECTED`) if literal `token`, `password`, `secret`, or `api_key` keys are supplied. Always reference an environment variable via `--token-env`, and set `SSL_CERT_FILE` or `REQUESTS_CA_BUNDLE` for corporate CA bundles.

### Registering, Syncing & Querying Sources

**POSIX (Bash):**

```bash
# Inspect all built-in core plugins, Phase-2 connectors, and installed entry-point plugins
omnibus sources types

# 1. Register 4-layer Git repos (omit any layer you do not use yet)
omnibus sources add --id work-4layer --type git_layers \
  --company /path/to/company-standards \
  --group /path/to/team-engineering \
  --personal /path/to/personal-playbook \
  --project /path/to/current-service

# 2. Register a local Obsidian vault (always pinned to the personal tier)
omnibus sources add --id my-vault --type obsidian_vault --path examples/sample-vault

# 3. Register standalone Markdown ADRs/runbooks
omnibus sources add --id team-adrs --type markdown_docs --tier group --path /path/to/team-docs

# 4. Optional Phase-2 connectors (tokens stay strictly in env vars, never in sources.json)
export K8S_READ_TOKEN="your-readonly-sa-token"
export GITLAB_READ_TOKEN="your-readonly-pat"
omnibus sources add --id prod-k8s --type kubernetes_live \
  --url https://k8s.example.org:6443 --namespace payments --token-env K8S_READ_TOKEN
omnibus sources add --id corp-gitlab --type gitlab_direct \
  --url https://gitlab.example.org --token-env GITLAB_READ_TOKEN

# Sync all enabled sources (0 LLM calls) and inspect indexed corpus totals
omnibus sources sync
omnibus sources list
```

**Windows (PowerShell):**

```powershell
omnibus sources add --id my-vault --type obsidian_vault --path examples/sample-vault
omnibus sources add --id team-adrs --type markdown_docs --tier group --path C:\dev\team-docs
$env:GITLAB_READ_TOKEN = "your-readonly-pat"
omnibus sources add --id corp-gitlab --type gitlab_direct `
  --url https://gitlab.example.org --token-env GITLAB_READ_TOKEN
omnibus sources sync
omnibus sources list
```

### Daily Knowledge Graph & Governance Commands

```bash
omnibus kg status                                            # Tier counts, revisions, queued writes
omnibus kg ask "How do we rotate TLS certs for payments?"    # System-1 NL Q&A (0 LLM tokens)
omnibus kg query "Payments Service" --limit 8                # Bounded multi-tier lookup
omnibus kg relations "Payments Service" --depth 2            # 2-hop neighborhood + OpsCryer link
omnibus kg vaults                                            # Auto-discover local Obsidian vaults
omnibus kg harvest-obsidian --vault examples/sample-vault    # Direct personal-tier Obsidian sync
omnibus kg validate                                          # Boundary & DLP linter across all tiers
omnibus kg queue list                                        # Inspect pending asymmetric write queue
omnibus kg queue approve --all --reviewed-by lead --stage-mr # Review & stage shared-tier MR branch
omnibus skills compare-scopes --company-dir ... --group-dir ... --personal-dir ...
omnibus metrics                                              # Empirical token savings & latency ledger
```

---

## 3. Central API Deployment & Central Sync

### 3.1 Running the FastAPI / Uvicorn Live API (`omnibus_engine.api.app:create_app`)

Install server dependencies first (`pip install -e ".[server]"`). Because `src/omnibus_engine/api/app.py` exposes an application factory (`create_app`), pass `--factory` when invoking `uvicorn` directly—or use `omnibus central serve`.

**Local Loopback Startup — POSIX (Bash):**

```bash
export OMNIBUS_API_TOKEN="change-me-strong-token"
export OMNIBUS_DATA_DIR="$HOME/.omnibus/data"
export OMNIBUS_INCLUDE_LOCAL_TIERS=1   # Optional: merge local tiers + Obsidian into /api/v1/graph/catalog
uvicorn omnibus_engine.api.app:create_app --factory --host 127.0.0.1 --port 8091
```

**Local Loopback Startup — Windows (PowerShell):**

```powershell
$env:OMNIBUS_API_TOKEN = "change-me-strong-token"
$env:OMNIBUS_DATA_DIR = Join-Path $HOME ".omnibus\data"
$env:OMNIBUS_INCLUDE_LOCAL_TIERS = "1"
uvicorn omnibus_engine.api.app:create_app --factory --host 127.0.0.1 --port 8091
```

> **Fail-Closed Non-Loopback Startup Guard:** Binding beyond loopback (`0.0.0.0`, `::`, or LAN IP) without at least one configured auth provider (`OMNIBUS_OIDC_ISSUER`, `OMNIBUS_K8S_TOKENREVIEW_ENABLED=true`, or `OMNIBUS_API_TOKEN`) fails closed immediately with `REFUSING_INSECURE_NON_LOOPBACK_STARTUP`. Anonymous loopback demos require an explicit opt-in (`OMNIBUS_ALLOW_INSECURE_LOCAL_ANON=1`) and are never allowed on non-loopback interfaces.

### 3.2 Storage Backends: SQLite WAL vs. Multi-Replica PostgreSQL

`create_store()` (`src/omnibus_engine/store/factory.py`) selects the storage engine automatically from environment variables or `--dsn`:

| Deployment Topology | Extra Dependencies | Environment Configuration | Concurrency Model |
| :--- | :--- | :--- | :--- |
| **Single-Node / Workstation (SQLite WAL)** | Included in core | `OMNIBUS_DATA_DIR=/var/lib/omnibus/data` (or `OMNIBUS_HOME`, or `OMNIBUS_STORE_DSN=/path/to/omnibus.db`) | SQLite WAL mode with `busy_timeout`, atomic JSON/file writes. |
| **Multi-Replica HA (`replicas >= 2`, PostgreSQL)** | `pip install -e ".[server,postgres]"` | `OMNIBUS_STORE_DSN="postgresql://omnibus:<secret>@pg.example.org:5432/omnibus"` *(also accepts Kubernetes CNPG alias `OMNIBUS_DATABASE_URL`)* | `SELECT ... FOR UPDATE`, `ON CONFLICT DO UPDATE`, `pg_try_advisory_lock` single-flight refresh locks, and shared rate-limit/event tables. |

Multi-worker server launch with PostgreSQL:

```bash
export OMNIBUS_BIND_HOST="0.0.0.0"
export OMNIBUS_STORE_DSN="postgresql://omnibus:${PG_PASSWORD}@pg.example.org:5432/omnibus"
export OMNIBUS_OIDC_ISSUER="https://idp.example.org/realms/engineering"
export OMNIBUS_OIDC_AUDIENCE="omnibus-api"
export OMNIBUS_AUTHZ_POLICY_FILE="/etc/omnibus/policy/authz-policy.json"
export OMNIBUS_ALLOWED_HOSTS="omnibus.example.org"
export OMNIBUS_ALLOWED_ORIGINS="https://opscryer.example.org,https://backstage.example.org"
omnibus central serve --host 0.0.0.0 --port 8091 --workers 2
```

### 3.3 Hardened Read-Only Container (`containers/Dockerfile.api`)

`containers/Dockerfile.api` builds a non-root `UID 1000:1000` multi-worker ASGI image designed for `readOnlyRootFilesystem: true` Kubernetes Pods (writing ephemeral runtime state only to `/tmp`, where `OMNIBUS_HOME=/tmp/omnibus-home/.omnibus`):

```bash
# Standard container build
docker build -f containers/Dockerfile.api -t omnibus-engine:2.0.0 .

# Air-gapped / offline wheelhouse build (zero internet access during image build)
docker build -f containers/Dockerfile.api \
  --build-arg PIP_FIND_LINKS=/tmp/wheelhouse \
  --build-arg PIP_NO_INDEX=1 \
  -t omnibus-engine:2.0.0-airgap .

# Run locally with read-only root filesystem, dropped capabilities, and tmpfs /tmp
docker run --rm -p 8091:8091 \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  -e OMNIBUS_BIND_HOST=0.0.0.0 \
  -e OMNIBUS_API_TOKEN="change-me-strong-token" \
  -e OMNIBUS_ALLOWED_HOSTS="127.0.0.1,localhost" \
  omnibus-engine:2.0.0
```

See [docs/SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md#84-hardened-kubernetes-deployment-snippet-oidc--tokenreview) for the full Kubernetes `Deployment` manifest with `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `/healthz`/`/readyz` probes, and `OIDC + TokenReview`.

### 3.4 HTTP API Endpoint Reference

Only `/healthz` and `/readyz` are unauthenticated; all `/api/*`, `/openapi.json`, and `/docs` routes require a verified Bearer token (`401 Unauthorized` otherwise). Mutating `POST` routes require server-verified writer RBAC (`403 Forbidden` for readers) and enforce a `64 KiB` body limit (`413`) plus `Host`/`Origin` validation.

| Endpoint | Method(s) | Auth / Role | Purpose |
| :--- | :--- | :--- | :--- |
| `/healthz` | `GET` | Unauthenticated | Liveness probe (`{"status": "ok"}`). |
| `/readyz` | `GET` | Unauthenticated | Readiness probe verifying backing store connectivity. |
| `/api/status` | `GET` | Reader | Store backend, task/MR/KG counts, and service health status. |
| `/api/v1/ask` | `GET`, `POST` | Reader | System-1 natural-language Q&A (`q` or `{"question", "limit"}`), MLS-clamped to caller clearance. |
| `/api/v1/graph/catalog` | `GET` | Reader | Unified `SpatialGraphContract v1` multi-source catalog (optional `?scope=&live=0|1`). |
| `/api/v1/opscryer/graph` | `GET` | Reader | OpsCryer cockpit spatial graph view filtered by caller clearance. |
| `/api/v1/backstage/entities` | `GET` | Reader | Zero-AI Backstage `v1alpha1` catalog export (`?format=json|yaml&namespace=default`). |
| `/api/v1/harvesters` | `GET` | Reader | Active registered harvester plugins and status. |
| `/api/v1/graph/sources` | `GET` | Reader | Configured graph sources; `POST /api/v1/graph/sources/refresh` (Writer) triggers refresh. |
| `/api/v1/config` | `GET` | Reader | Public/effective central sync policy metadata (`org_name`, `allowed_tiers`, OIDC config). |
| `/api/v1/lease` | `POST` | Reader | Issues short-lived HMAC-signed `AccessLease` clamped to `min(verified_user, host_max_rank)`. |
| `/api/v1/slice` | `GET` | Reader | Returns caller's MLS-filtered Knowledge Graph slice (downward-clamped via `verified.meet(requested)`). |
| `/api/v1/nodes`, `/api/v1/edges`, `/api/v1/nodes/delete` | `POST` | Writer | Server-validated graph mutations with anti-downgrade and dynamic event emission. |

### 3.5 Central Sync Client & OpsCryer Pairing

Connect a workstation to a central Omnibus server using OIDC device/PKCE authentication and encrypted-at-rest local caching:

```bash
# 1. Initialize central mode against your HTTPS Omnibus endpoint
omnibus init --url https://omnibus.example.org:8443

# 2. Authenticate via OIDC (or refresh an existing session) and pull your MLS-filtered slice
omnibus central login --url https://omnibus.example.org:8443
omnibus central sync
omnibus central cache-status

# 3. Query encrypted local cache (add --live to stream rank >= 40 enclave nodes in RAM only)
omnibus central query "Payments Service" --limit 10
omnibus central query "enclave-incident" --live

# 4. Revoke local OIDC session and purge encrypted cache on logout
omnibus central logout
```

*(Standalone file-backed Central MLS Sync server mode is also available via `omnibus central serve --graph /path/to/graph.json --policy /path/to/central-policy.json --host 0.0.0.0 --port 8443 --tls-cert /certs/tls.crt --tls-key /certs/tls.key` with `OMNIBUS_LEASE_SECRET` set.)*

**OpsCryer Environment Variable Pairing:**
- Set **`OPSCRYER_OMNIBUS_API_URL="http://127.0.0.1:8091"`** in the **OpsCryer** process so OpsCryer fetches `/api/v1/graph/catalog` from Omnibus.
- Set **`OMNIBUS_OPSCRYER_URL="http://127.0.0.1:8088"`** (or pass `--opscryer-url`) in the **Omnibus CLI** so `omnibus kg relations ... --open` and `omnibus kg link ... --open` generate deep links pointing to your OpsCryer cockpit.

---

## 4. Bell-LaPadula MLS Security Levels & Controls (`omnibus mls`)

Omnibus models sensitivity on the product lattice **`(rank 0-100, compartments)`** (`src/omnibus_engine/security/mls_lattice.py`):

- **No-Read-Up (Simple Security Property):** A subject dominates an object iff `subject.rank >= object.rank` **and** `object.compartments ⊆ subject.compartments`. Callers can voluntarily narrow queries downward (`verified.meet(requested)`) but can never escalate above their IdP/K8s clearance.
- **No-Write-Down (`*-property` & Monotonic Session Tainting):** `SessionTaintTracker` monotonically joins (`high_water = high_water.join(observed)`) every label read during an agent session and rejects writes to any lower-classified sink (`MLS_NO_WRITE_DOWN`).

| Rank Band | Label | Storage Mode | External Cloud LLM | Human Quorum Required to Lower |
| :--- | :--- | :--- | :--- | :--- |
| `0–9` | `public` | `plain` | Allowed | No |
| `10–19` | `internal` | `plain` | Allowed | No |
| `20–29` | `confidential` | `aead_envelope` | Allowed | No |
| `30–39` | `restricted` | `aead_envelope` | **Blocked** | **Yes** |
| `40–49` | `secret` | `remote_only_enclave` (RAM-only stream) | **Blocked** | **Yes** |
| `50–100` | `top_secret` | `remote_only_enclave` (RAM-only stream) | **Blocked** | **Yes** |

### Cryptographic Controls & `omnibus mls` Operations

- **AEAD Local Envelopes (`aes-256-gcm-hkdf-sha256-v2`):** Objects with `rank < 40` sealed into `AEADEnvelopeStore` or Central Sync local cache use a per-object 16-byte HKDF salt, 12-byte GCM nonce, and AAD binding `(object_id, security_label, scheme)`. Decrypted buffers are wiped in place (`zeroize_bytearray`) on lease revocation, and `omnibus central sync` auto-purges the cache on HTTP `401`/`403`.
- **Remote-Only Enclave (`rank >= 40`):** Refused from local disk persistence (`MLS_REMOTE_ONLY_ENCLAVE`); streamed strictly into zeroizable RAM buffers (`RemoteEnclaveStreamAdapter`).
- **M-of-N Human Declassification Capsules:** Lowering classified payloads requires `M` distinct verified **human** HMAC signatures (`approver_kind == "human"`; AI/service signatures are unconditionally rejected), SHA-256 payload pinning, expiry verification, DLP scan pass, and single-use replay protection.

```bash
# Check lattice dominance, storage mode, and external cloud policy
omnibus mls check --subject "restricted:secops" --object "confidential:secops"

# Lint a curated KG file for boundary violations, embedded credentials, and DLP leaks
omnibus mls lint ~/.omnibus/tiers/company-skills/curated-graph.json --tier company

# Issue & verify a signed AccessLease clamped to min(user, host)
export OMNIBUS_LEASE_SIGNING_KEY="replace-with-32-byte-signing-secret"
omnibus mls issue-lease --subject alice --user-clearance "restricted:ops" \
  --host-id laptop-01 --host-max "confidential:ops" --output /tmp/lease.json
omnibus mls verify-lease --lease-file /tmp/lease.json

# M-of-N human-only declassification capsule workflow (quorum = 2)
omnibus mls capsule-create --source "restricted:ops" --target "internal" \
  --payload-file /tmp/summary.txt --justification "Sanitized postmortem summary" \
  --quorum 2 --output /tmp/capsule.json

export APPROVER_A_KEY="approver-a-hmac-secret"
export APPROVER_B_KEY="approver-b-hmac-secret"
omnibus mls capsule-sign --capsule-file /tmp/capsule.json --approver-id alice --approver-secret-env APPROVER_A_KEY
omnibus mls capsule-sign --capsule-file /tmp/capsule.json --approver-id bob --approver-secret-env APPROVER_B_KEY
omnibus mls capsule-release --capsule-file /tmp/capsule.json --payload-file /tmp/summary.txt \
  --signer-key alice=APPROVER_A_KEY --signer-key bob=APPROVER_B_KEY --min-quorum 2
```

---

## 5. AI Client Integrations (MCP & Lifecycle Hooks)

Omnibus ships a single vendor-neutral core (`omnibus-mcp` stdio JSON-RPC server with bundled air-gapped SEP-1865 UI `ui://omnibus/app.html`, plus pure-stdlib `omnibus-hook` guardrails) and generates thin client configs in one command:

```bash
omnibus integrate antigravity   # Installs plugin bundle into ~/.gemini/config/plugins/omnibus
omnibus integrate claude-code   # Writes .mcp.json + .claude/settings.local.json (MCP + hooks)
omnibus integrate cursor        # Writes .cursor/mcp.json
omnibus integrate vscode        # Writes .vscode/mcp.json
omnibus integrate codex         # Writes omnibus-codex-mcp.toml
omnibus integrate mcp-json      # Writes generic mcp.json (Claude Desktop, Windsurf, Zed, etc.)
```

*(Append `--print-only` to inspect generated configs without writing files, or `--pin-python` to bind an explicit virtual environment interpreter.)*

### Direct MCP & Lifecycle Hook Entrypoints

- **Stdio MCP Server:** `omnibus-mcp` (or `omnibus mcp --data-dir <dir>`) exposes `omnibus_ask`, `omnibus_query`, `omnibus_relations`, `omnibus_sources`, `omnibus_status`, `omnibus_queue`, `omnibus_add_node`, `omnibus_add_edge`, `omnibus_observe`, `omnibus_harvest_obsidian`, `omnibus_browse_vault`, `omnibus_resolve_overrides`, `omnibus_metrics`, and `omnibus_open_inspector`.
- **Lifecycle Hooks (`~45 ms` p50 stdlib `python -S`):** `omnibus-hook <session-start|pre-tool-use|post-tool-use> --format auto|generic|claude-code|cursor|antigravity` mechanically enforces:
  - `RAW_KG_CONTEXT_BLOAT_GUARD` — blocks direct file reads of raw KG JSON blobs (`knowledge-graph.json`, `curated-graph.json`, `.ai/graphify/*.json`) and steers agents to bounded `omnibus_query` / `omnibus_ask`.
  - `TOOL_REPO_KG_WRITE_BLOCKED` — blocks writing organizational KG state inside code repositories.
  - `AUTO_MERGE_BLOCKED` — blocks shell invocations attempting to enable PR/MR auto-merge.
- **Safety Harness Guards (`src/omnibus_engine/security/harness_guard.py`):** Provides `ClusterBoundaryGuard` and `GitAndEgressGuard` for read-only cluster boundaries, protected-branch push denial, and SSRF egress validation.

---

## 6. Offline / Air-Gap Verification & Live Demo

Run both verification commands locally before committing or presenting to teammates (zero external network access required):

**POSIX (Bash):**

```bash
# 1. Full air-gapped CI gate (socket-trapped unit tests, integration tests, <= 700 LOC cap, SPDX, LF, OPSEC, plugin hygiene)
python scripts/ci_verify.py

# 2. Live colleague showcase with formatted executive summary table (zero mutation to ~/.omnibus)
python scripts/demo_quickstart.py --pretty

# 3. Machine-readable JSON showcase + empirical MCP/hook latency & token-savings benchmark
python scripts/demo_quickstart.py
python scripts/benchmark_mcp_and_hooks.py
```

**Windows (PowerShell):**

```powershell
python scripts/ci_verify.py
python scripts/demo_quickstart.py --pretty
python scripts/benchmark_mcp_and_hooks.py
```

---

## Related Documentation

- [README](../README.md) — Architecture overview, quickstart, and measured benchmarks.
- [60-Second Showcase Demo Walkthrough](DEMO_WALKTHROUGH.md) — Isolated demo, Obsidian Vault Browser, and OpsCryer pairing.
- [Harvester Plugins & System-1 Ask API](HARVESTER_PLUGINS_AND_ASK_API.md) — Multi-source `HarvesterPlugin` contract, third-party entry points, and `/api/v1/ask`.
- [Security Architecture](SECURITY_ARCHITECTURE.md) — Threat model, zero home-rolled crypto, IdP configs (Keycloak, Authentik, Okta), and hardened Kubernetes manifests.
- [Antigravity Plugin Packaging](../plugin/README.md) — Installing and updating the optional Antigravity plugin adapter.
- [Security Policy](../SECURITY.md) | [Contributing Guide](../CONTRIBUTING.md) | [Changelog](../CHANGELOG.md)
