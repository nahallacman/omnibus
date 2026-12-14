<!-- SPDX-License-Identifier: Apache-2.0 -->
# Omnibus Security Architecture

This document defines the security architecture, threat model, cryptographic guarantees, identity and authorization controls, Multi-Level Security (MLS) lattice invariants, repository isolation boundaries, Obsidian Data Loss Prevention (DLP) pipeline, and enterprise Identity Provider (IdP) configuration baselines for **Omnibus (`omnibus-engine` v2)**.

---

## 1. Architectural Overview & Trust Boundaries

Omnibus is a clearance-enforced Knowledge, Skill, and State Plane designed to run both locally on developer workstations (`127.0.0.1`) and as horizontally scaled multi-replica Kubernetes workloads (`replicas >= 2`). Every request crosses explicit, fail-closed trust boundaries before touching Knowledge Graph data or state storage.

```mermaid
flowchart LR
  subgraph Callers["Untrusted Callers & Clients"]
    CLI["Omnibus CLI / MCP Host"]
    UI["OpsCryer / Backstage UI"]
    POD["In-Cluster Workload Pod"]
  end

  subgraph Perimeter["HTTP Security Perimeter (api/app.py & api/auth.py)"]
    HOST["Host & CSRF Origin Guard<br/>+ 64 KiB Body Cap"]
    AUTH["Fail-Closed Bearer Verifier<br/>PyJWT OIDC JWKS | K8s TokenReview | Static"]
    RL["Store-Backed Sliding-Window<br/>Rate Limiter + Security Headers"]
  end

  subgraph Policy["Server-Side Policy & MLS Plane"]
    AUTHZ["AuthzPolicy (api/authz.py)<br/>IdP Groups -> MLS Clearance & Writer RBAC"]
    CLAMP["Downward-Only Clamping<br/>verified.meet(requested)"]
    MLS["Bell-LaPadula MLS Lattice<br/>(rank 0-100, compartments)"]
  end

  subgraph Data["Isolated Storage & Ingestion"]
    STORE["OmnibusStateStore<br/>SQLite WAL / PostgreSQL"]
    AEAD["AEAD Envelope Vault<br/>AES-256-GCM + HKDF (rank < 40)"]
    ENCLAVE["Remote Enclave Stream<br/>RAM-Only Zeroizable (rank >= 40)"]
    TIERS["External Tier Storage<br/>OMNIBUS_HOME (No Tool-Repo Writes)"]
    OBS["Obsidian Personal Harvester<br/>DLP Scrub + Private/ Exclusion"]
  end

  CLI --> HOST
  UI --> HOST
  POD --> HOST
  HOST --> AUTH --> RL --> AUTHZ --> CLAMP --> MLS
  MLS --> STORE
  MLS --> AEAD
  MLS --> ENCLAVE
  TIERS --> STORE
  OBS --> TIERS
```

### Core Security Principles

1. **Fail Closed Everywhere:** Missing authentication, malformed MLS labels, tampered AEAD ciphertexts, weak signing keys, non-HTTPS remote JWKS URLs, unknown `kid` headers, and non-loopback binds without authentication all terminate with explicit denial rather than downgrading privileges.
2. **Zero Home-Rolled Cryptography:** All asymmetric verification, authenticated encryption, and key derivation delegate strictly to audited libraries (`PyCA cryptography>=42` and `PyJWT[crypto]>=2.13.0`).
3. **Server-Derived Authorization Only:** Callers never self-assert their subject, writer privileges, or MLS clearance. Query and body clearance parameters can only narrow visibility downward via lattice `meet`.
4. **Code-vs-Data Separation:** Organizational Knowledge Graph data, encrypted session tokens, and personal Obsidian harvests are mechanically blocked from landing inside tracked source repositories.

---

## 2. Threat Model

### Protected Assets

- **Tiered Knowledge Graph & Operational Observations:** `company`, `group`, and `personal` nodes, edges, and runbooks carrying MLS `(rank, compartments)` labels.
- **High-Classification Enclave Objects (`rank >= 40`):** Crown-jewel topology, incident details, and restricted operational data that must never touch workstation disks.
- **Identity & Session Material:** Local OIDC tokens (`oidc-session.aead.json`), workstation master keys (`local.key`), delegated upstream tokens, and Kubernetes ServiceAccount tokens.
- **Tracked Source Repositories:** Tool and application Git repositories that must remain free of private organizational knowledge, credentials, or unreviewed AI auto-merges.

### Adversary Matrix & Mitigations

| Threat / Attack Vector | Target Surface | Enforced Control & Module |
| :--- | :--- | :--- |
| **JWT `alg: none` / HS256-with-RSA-pubkey confusion** | Bearer authentication | Explicit asymmetric allowlist (`RS256`, `PS256`, `ES256`, `EdDSA`), strict separation of HMAC vs. asymmetric keys, and PyJWT verification in `src/omnibus_engine/api/auth.py`. |
| **Weak RSA signing keys or rogue remote JWKS** | OIDC JWKS verification | Mandatory RSA `>= 2048` bits (`MIN_RSA_KEY_BITS`), `https://`-only remote JWKS/discovery URLs, and SSRF/IMDS host blocking (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::/32`, cloud metadata hostnames). |
| **Clearance escalation via query/body tampering (`?rank=100`)** | Read, catalog, ask, slice, lease routes | Server-derived `AuthzPolicy` + downward-only clamping `verified.meet(requested)` across every read and lease endpoint (`src/omnibus_engine/api/app.py`, `src/omnibus_engine/api/authz.py`). |
| **Unauthorized graph mutation by read-only user** | All `POST` mutation routes | `_require_writer(request)` checks server-verified `writer_groups` membership and returns `403 Forbidden` on every mutating route. |
| **Unauthenticated schema/metadata harvesting** | `/openapi.json`, `/docs`, `/redoc` | Middleware exempts only `/healthz` and `/readyz`; OpenAPI and interactive docs require valid bearer auth (`401 Unauthorized` + `WWW-Authenticate: Bearer`). |
| **Accidental exposed anonymous server (`0.0.0.0`)** | Server startup (`create_app`, `serve_api`) | Non-loopback bind without an active auth provider or with `allow_anonymous=True` raises `RuntimeError` immediately, including across multi-worker Uvicorn factories. |
| **DNS rebinding, cross-origin CSRF, oversized DoS** | HTTP middleware | Strict `Host` allowlist (`is_allowed_host_header`), RFC-3986 `Origin` check (`is_allowed_origin`), 64 KiB (`65536` bytes) mutating body cap (`413`), and sliding-window rate limiting (`429`). |
| **Local token theft / session file tampering** | Workstation `OMNIBUS_HOME` | AES-256-GCM encrypted `oidc-session.aead.json` bound to DPAPI (`dpapi-v1`) or `0600` keyfile (`file-0600-v1`), rejecting symlinks, `..` traversal, group/world-writable dirs, and `.git` repos. |
| **Bell-LaPadula write-down / AI data exfiltration** | Session outputs & KG tier commits | Monotonic `SessionTaintTracker`, `enforce_graph_boundary_gate`, and human-only M-of-N `DeclassificationCapsuleGate` (AI signers unconditionally rejected). |
| **Personal notes or secrets leaking into shared Git repos** | Obsidian harvester & AI tool hooks | Personal-tier pinning, default `Private/` + `.obsidian/` + `.trash/` exclusion, symlink escape rejection, deterministic DLP redaction, and `TOOL_REPO_KG_WRITE_BLOCKED` hooks. |

---

## 3. Zero Home-Rolled Cryptography Guarantee

Omnibus enforces a strict policy against custom cryptographic implementations:

- **Single Audited Primitive Surface (`src/omnibus_engine/platform/crypto.py`):** Exports exclusively primitives from **`PyCA cryptography>=42`** (`AESGCM`, `HKDF`, `hashes`, `rsa`, `ec`, `ed25519`, `padding`, `serialization`, `InvalidSignature`, `InvalidTag`). There are **zero** custom RSA implementations, **zero** custom HKDF routines, and **zero** `ctypes` OpenSSL fallbacks. If `cryptography` is absent, module import fails closed immediately.
- **Audited JWT & JWKS Stack (`PyJWT[crypto]>=2.13.0,<3`):** All JWT parsing, signature verification, and remote JWKS key retrieval/caching (`PyJWKClient`) are delegated to `PyJWT[crypto] >= 2.13.0` (incorporating fixes for `CVE-2026-101917`, `CVE-2026-48525`, `GHSA-xgmm-8j9v-c9wx`, and `GHSA-993g-76c3-p5m4`).
- **Hardened Verification Defaults (`OIDCTokenVerifier`):**
  - Default permitted algorithms: `("RS256", "PS256", "ES256", "EdDSA")`.
  - Mixing symmetric (`HS*`) and asymmetric algorithms in the same verifier raises `ValueError`.
  - `alg: none` is rejected at both verifier construction and token inspection.
  - RSA public keys below `2048` bits (`MIN_RSA_KEY_BITS`) are rejected regardless of source (PEM, in-memory JWK, or remote JWKS).
  - A fresh `decode_options` dictionary (`require: ["exp", "sub"]`, `verify_signature`, `verify_exp`, `verify_nbf`, `verify_iss`, `verify_aud`) is instantiated on every `verify()` call to eliminate mutable options-dict reuse bugs.
  - Blank or whitespace-only `sub` claims are rejected fail-closed (`PermissionError`).
- **Authenticated Encryption & Memory Hygiene (`src/omnibus_engine/security/aead_envelopes.py`):**
  - Envelope scheme: `aes-256-gcm-hkdf-sha256-v2` with a random 16-byte HKDF salt and random 12-byte GCM nonce per object.
  - Additional Authenticated Data (AAD) binds `object_id`, canonical `security_label`, and `scheme` so an attacker cannot relabel ciphertext to a lower classification rank without invalidating the GCM authentication tag.
  - Ephemeral Data Encryption Keys (DEKs) and decrypted RAM buffers use mutable `bytearray` objects wiped in place (`zeroize_bytearray`) on `finally` / `revoke_lease` / `zeroize_all`.

---

## 4. Authentication, Workload Identity & Encrypted Sessions

### 4.1 Pluggable Bearer Modes (`api/auth.py`)

`verify_live_api_bearer` evaluates configured providers in deterministic order (`OMNIBUS_LIVE_API_AUTH_MODES` or automatic discovery from environment):

1. **OIDC Discovery & JWKS (`oidc_jwks`):**
   - Resolves `jwks_uri` automatically from `<OMNIBUS_OIDC_ISSUER>/.well-known/openid-configuration` (or explicit `OMNIBUS_OIDC_JWKS_URI`).
   - Enforces strict `https://` for remote issuers and JWKS URIs (optional custom trust bundle via `OMNIBUS_OIDC_CA_FILE`), with SSRF/IMDS host blocking.
   - Extracts normalized string groups/roles from standard OIDC `groups`, `roles`, and Keycloak `realm_access.roles` claims (ignoring non-string or blank values).
   - Caches remote JWKS keys with bounded TTL (`lifespan`, default 300s) for zero-downtime key rotation.
2. **Kubernetes `TokenReview` (`k8s_tokenreview`):**
   - Calls `POST /apis/authentication.k8s.io/v1/tokenreviews` (`authentication.k8s.io/v1`) over TLS using the pod's mounted CA (`/var/run/secrets/kubernetes.io/serviceaccount/ca.crt`) and reviewer token.
   - Pins requested `spec.audiences` (`OMNIBUS_K8S_TOKENREVIEW_AUDIENCE`, default `omnibus-live-api`) and optionally restricts subjects via `OMNIBUS_K8S_ALLOWED_SUBJECTS`.
   - Caches positive verdicts by SHA-256 digest of the token (bounded TTL 30s, max 256 entries) so plaintext tokens are never stored as cache keys.
   - Refuses non-HTTPS remote Kubernetes API server URLs.
3. **Static Operator Bearer (`static_token`):**
   - Optional bootstrap/break-glass token (`OMNIBUS_API_TOKEN` / `OMNIBUS_LIVE_API_TOKEN`) checked strictly with `hmac.compare_digest`.
   - Clearance and writer privilege for static tokens can be explicitly restricted via `static_token_clearance` and `static_token_writer` in `OMNIBUS_AUTHZ_POLICY_FILE`.

### 4.2 Encrypted-at-Rest Local OIDC Sessions (`workflows/oidc_login.py` & `platform/keystore.py`)

Interactive CLI logins use RFC-7636 Authorization Code + PKCE (`S256`) and persist tokens exclusively in `<OMNIBUS_HOME>/oidc-session.aead.json`:

- **Master Key Wrapping (`local.key`):**
  - On Windows: protected with native OS **DPAPI** (`CryptProtectData` / `CryptUnprotectData`, scheme `dpapi-v1`).
  - On POSIX (Linux/macOS): stored atomically with `O_CREAT | O_EXCL | O_NOFOLLOW` and `0600` permissions inside a `0700` user-owned directory (scheme `file-0600-v1`), or overridden via `OMNIBUS_LOCAL_CACHE_KEY`.
- **Envelope Encryption:** `save_secret_json` encrypts the JSON session payload with `AESGCM` using a fresh 12-byte random nonce and purpose-bound AAD (`omnibus-secret/v1|oidc-session`).
- **Tamper Evidence:** Any single-bit modification of the ciphertext, nonce, or purpose triggers `InvalidTag`; `load_oidc_session` fails closed and returns `None`.
- **Filesystem Trust Checks (`validate_omnibus_home_path`):** Refuses relative paths, `..` traversal, null bytes, symlinks anywhere along the path, enclosing `.git` repositories, foreign UID ownership, and group/world-writable directories (`0o022`).

### 4.3 HTTP Perimeter & Non-Loopback Startup Guard (`api/app.py`)

- **Fail-Closed Startup:** Binding to any non-loopback address (`0.0.0.0`, `::`, or LAN IP) without an active authentication provider—or with `allow_anonymous=True`—raises `RuntimeError("REFUSING_INSECURE_NON_LOOPBACK_STARTUP: ...")`. `serve_api` propagates `OMNIBUS_BIND_HOST` into multi-worker Uvicorn factories so worker processes enforce the exact same check.
- **Minimal Unauthenticated Surface:** Only `GET /healthz` and `GET /readyz` bypass bearer auth. `/openapi.json`, `/docs`, `/redoc`, and all `/api/*` endpoints return `401 Unauthorized` without a verified credential.
- **Mandatory Response Headers:** Every HTTP response (including 401/403/413/429 errors) includes:
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Cache-Control: no-store`
  - `Referrer-Policy: no-referrer`
- **CSRF, DNS-Rebinding & DoS Controls:** `Host` header validation (`OMNIBUS_ALLOWED_HOSTS`), strict RFC-3986 `Origin` validation on `POST`/`PUT`/`PATCH`/`DELETE` (`OMNIBUS_ALLOWED_ORIGINS`), 64 KiB body limit (`MAX_POST_BODY_BYTES = 65536`), and per-subject + client-IP sliding-window rate limiting stored in `OmnibusStateStore`.

---

## 5. Bell-LaPadula MLS Lattice, RBAC & Downward Clamping

### 5.1 Lattice Mathematics (`security/mls_lattice.py`)

Every object and verified principal holds a `SecurityLabel(rank, compartments)` in the product lattice $([0, 100], \le) \times (\mathcal{P}(C), \subseteq)$:

- **Dominance (`A.dominates(B)`):** `A.rank >= B.rank` **and** `B.compartments.issubset(A.compartments)`.
- **Least Upper Bound (`A.join(B)`):** `(max(A.rank, B.rank), A.compartments | B.compartments)` — used to combine multiple IdP group clearances and monotonically raise session taint.
- **Greatest Lower Bound (`A.meet(B)`):** `(min(A.rank, B.rank), A.compartments & B.compartments)` — used for downward-only caller narrowing and host-bounded leases.
- **Fail-Closed Visibility Filter (`apply_visibility_filter`):** Objects with malformed or unknown MLS label carriers are excluded rather than downgraded to public. Dangling edges referencing invisible nodes are stripped from every graph and catalog response.

### 5.2 Server-Side Authorization & Downward-Only Clamping (`api/authz.py`)

`AuthzPolicy` (loaded from `OMNIBUS_AUTHZ_POLICY_FILE`) maps verified IdP/K8s groups to:

1. **Effective Clearance:** Lattice `join` of `default_clearance` and all matching `group_clearances`. Unauthenticated results always fail closed to `SecurityLabel(0, frozenset())` and `is_writer = False`.
2. **Writer RBAC:** `is_writer = bool(verified_groups & writer_groups)`. Every mutating endpoint enforces `_require_writer(request)` (`403 Forbidden` for read-only principals):
   - `POST /api/v1/nodes`
   - `POST /api/v1/edges`
   - `POST /api/v1/nodes/delete`
   - `POST /api/v1/scopes`
   - `POST /api/v1/graph/dynamic-event`
   - `POST /api/v1/graph/sources/refresh` and `POST /api/v1/graph/refresh`
   - `POST /api/v1/telemetry/refresh`
3. **Downward-Only Clearance Clamping:** On every read, query, export, slice, and lease endpoint (`/api/v1/opscryer/graph`, `/api/v1/graph/catalog`, `POST /api/v1/ask`, `/api/v1/backstage/entities`, `/api/v1/slice`, and `POST /api/v1/lease`), optional caller-supplied `rank` / `compartments` are clamped via `verified.meet(requested)`:
   - Passing `?rank=100&compartments=crown-jewel` as a `rank=10, compartments={"platform"}` user evaluates to `(10, frozenset())` — zero escalation.
   - Passing `?rank=0` or `{"user_rank": 0}` as a `rank=40` user voluntarily narrows visibility downward to public rank `0`.
   - `POST /api/v1/lease` always binds `subject` to the verified token `sub` (ignoring caller-supplied `subject`) and further clamps the lease against `host_rating.max_label`.

### 5.3 Classification Rank Bands, Storage Modes & Declassification

| Rank Band | Label | Storage Mode | External Cloud LLM | Lowering Requires Human Quorum |
| :--- | :--- | :--- | :--- | :--- |
| `0–9` | `public` | `plain` | Allowed | No |
| `10–19` | `internal` | `plain` | Allowed | No |
| `20–29` | `confidential` | `aead_envelope` | Allowed | No |
| `30–39` | `restricted` | `aead_envelope` | **Blocked** | **Yes** |
| `40–49` | `secret` | `remote_only_enclave` | **Blocked** | **Yes** |
| `50–100` | `top_secret` | `remote_only_enclave` | **Blocked** | **Yes** |

- **Monotonic Session Tainting (`SessionTaintTracker`):** Observing any higher-ranked object raises the session high-water mark via `join`. Writing to a lower-classified sink raises `MLSViolationError` (`MLS_NO_WRITE_DOWN`).
- **M-of-N Human Declassification Capsules (`DeclassificationCapsuleGate`):** Lowering classified data requires `M` distinct verified **human** signatures (`approver_kind == "human"`; AI/service signatures are unconditionally ignored), exact SHA-256 payload pinning, expiry checks, DLP scan pass, and single-use `capsule_id` replay protection.

---

## 6. Tool-Repository Write Blocking & Boundary Linting

Omnibus enforces strict physical separation between **tool/application source code** and **organizational knowledge state** across three independent layers:

1. **Storage Layer (`src/omnibus_engine/platform/tier_storage.py`):**
   - `assert_external_kg_write_target` blocks any Knowledge Graph write, provision, or tier bind targeting a symlink or any path enclosed by a tool repository (`omnibus`, `opscryer`, `meshworks`, or `OMNIBUS_ROOT`), raising `ToolRepoWriteBlockedError("TOOL_REPO_KG_WRITE_BLOCKED: ...")`.
   - External tiers live under `OMNIBUS_HOME/tiers/{company,group,personal}-skills/` (or explicitly bound external Git directories).
2. **AI Host Lifecycle Hooks (`src/omnibus_engine/mcp/hooks.py`):**
   - `omnibus-hook pre-tool-use` runs pure-stdlib sub-10ms policy checks across Antigravity, Claude Code, Cursor, and generic MCP hosts:
     - `RAW_KG_CONTEXT_BLOAT_GUARD`: denies direct file reads of `knowledge-graph.json`, `curated-graph.json`, and `.ai/graphify/*.json` (steering agents to bounded `omnibus_query` / `omnibus_status`).
     - `TOOL_REPO_KG_WRITE_BLOCKED`: denies direct writes to raw KG files inside any repository containing `pyproject.toml` or `package.json`.
     - `AUTO_MERGE_BLOCKED`: denies shell invocations attempting to enable pull/merge request auto-merge.
3. **Tier Boundary Linter & Agent Harness Guards (`security/boundary_linter.py`, `security/harness_guard.py`):**
   - `enforce_graph_boundary_gate` enforces Bell-LaPadula No-Write-Down across tiers (`company=10 < group=20 < personal=30`), blocks embedded `user:pass@` Git URLs, requires indirect Vault/env references (`vault://`, `secret-ref://`, `k8s-secret://`, `env://`) for sensitive keys, and fails on DLP credential matches.
   - `ClusterBoundaryGuard` and `GitAndEgressGuard` block destructive `kubectl`/`helm` verbs, Secrets/ClusterRoleBinding access, force-pushes or pushes to protected branches, and outbound SSRF targets.

---

## 7. Obsidian Vault DLP Redaction & `Private/` Exclusion

Local Obsidian Markdown harvesting (`src/omnibus_engine/harvesters/obsidian.py`) is deterministic, zero-AI (`ai_invoked: false`), and hard-pinned to the **`personal` tier**:

- **Personal-Tier Isolation:** Every vault root, folder, note node, and wikilink edge is stamped with `tier: "personal"` and `provenance_tier: "personal"`. Re-harvests (`merge_obsidian_harvest`) replace only nodes belonging to the same `vault_slug` inside the local `personal` graph—never touching `group` or `company` repositories.
- **Default Directory Exclusions (`DEFAULT_OBSIDIAN_EXCLUDE_DIRS`):** Automatically skips `.obsidian`, `.trash`, `.git`, `Private`, `private`, and `node_modules` (extensible via `--exclude`).
- **Symlink & Vault-Escape Defense:** `_walk_vault_markdown` refuses all symlinks, broken links, and any resolved target outside `vault_root` (`is_relative_to(vault_root)`), recording a warning and incrementing `skipped_symlinks`.
- **Safe Metadata & URL Sanitization:**
  - YAML frontmatter is parsed exclusively with `yaml.safe_load`.
  - `primary_url` / `url` accepts only `http://` or `https://` with a non-empty host (blocking `javascript:`, `file:`, and `data:` schemes) and strips embedded `user:pass@` credentials via `sanitize_git_url`.
  - Optional frontmatter `mls_rank` (clamped to `[0, 100]`, rejecting booleans) and `compartments` attach Bell-LaPadula labels directly to harvested personal notes.
- **Automatic DLP Secret Redaction (`_redact_secrets`):** Runs over the full Markdown body (after stripping fenced code blocks) **before** extracting summaries or titles so multi-line secrets cannot leak partial lines. Redacts:
  - PEM private key blocks (`[REDACTED_PRIVATE_KEY]`)
  - GitLab and GitHub personal access tokens (`[REDACTED_TOKEN]`)
  - LLM / API secret keys (`[REDACTED_KEY]`)
  - AWS IAM access key IDs (`[REDACTED_AWS_KEY]`)
  - Chat workspace tokens (`[REDACTED_TOKEN]`)
  - HTTP `Authorization: Bearer ...` headers (`Bearer [REDACTED]`)
  - Embedded URI credentials (`scheme://user:pass@host` -> `scheme://host`)

---

## 8. Enterprise IdP Integration Examples

All examples below use generic placeholder hostnames (`example.org`) and standard OIDC Discovery (`/.well-known/openid-configuration`). Pair any IdP below with a shared server-side `authz-policy.json`:

```json
{
  "default_clearance": { "rank": 0, "compartments": [] },
  "group_clearances": {
    "developers": { "rank": 10, "compartments": ["platform"] },
    "sre-oncall": { "rank": 30, "compartments": ["platform", "infra"] },
    "security-enclave": { "rank": 40, "compartments": ["platform", "crown-jewel"] }
  },
  "writer_groups": ["platform-writers", "sre-admins"],
  "static_token_clearance": { "rank": 20, "compartments": ["platform"] },
  "static_token_writer": false
}
```

### 8.1 Keycloak (OIDC Realm Client)

1. **Create Client:** In Realm `engineering`, create confidential or PKCE public client `omnibus-api` (Standard Flow enabled, Direct Access Grants disabled).
2. **Audience Protocol Mapper:** Add an **Audience** mapper to `omnibus-api` (`Included Custom Audience: omnibus-api`, `Add to access token: ON`).
3. **Groups / Roles Mapping:** Enable **Group Membership** mapper (`Token Claim Name: groups`, `Full group path: OFF`) and/or standard `realm_access.roles`.
4. **Omnibus Server Environment:**

```bash
export OMNIBUS_BIND_HOST="0.0.0.0"
export OMNIBUS_ALLOWED_HOSTS="omnibus.example.org"
export OMNIBUS_ALLOWED_ORIGINS="https://opscryer.example.org,https://backstage.example.org"
export OMNIBUS_LIVE_API_AUTH_MODES="oidc_jwks,k8s_tokenreview"
export OMNIBUS_OIDC_ISSUER="https://keycloak.example.org/realms/engineering"
export OMNIBUS_OIDC_AUDIENCE="omnibus-api"
export OMNIBUS_OIDC_ALGORITHMS="RS256,ES256"
export OMNIBUS_OIDC_CA_FILE="/etc/omnibus/certs/idp-ca.crt"
export OMNIBUS_AUTHZ_POLICY_FILE="/etc/omnibus/policy/authz-policy.json"
```

*(Omnibus automatically discovers `https://keycloak.example.org/realms/engineering/protocol/openid-connect/certs` via `/.well-known/openid-configuration`.)*

### 8.2 Authentik (OAuth2 / OIDC Provider)

1. **Create Provider & Application:** Under **Applications -> Providers**, create an **OAuth2/OpenID Provider** (`omnibus-api`) with:
   - **Signing Key:** RSA 2048+ or ECDSA P-256 certificate (never HS256).
   - **Client ID:** `omnibus-api` (Confidential or Public with PKCE required).
   - **Scopes:** `openid`, `profile`, `email`, plus a custom Scope Mapping emitting user group names in the `groups` array claim.
   - **Issuer Mode:** Per-provider (`https://auth.example.org/application/o/omnibus-api/`).
2. **Omnibus Server Environment:**

```bash
export OMNIBUS_BIND_HOST="0.0.0.0"
export OMNIBUS_ALLOWED_HOSTS="omnibus.example.org"
export OMNIBUS_ALLOWED_ORIGINS="https://opscryer.example.org"
export OMNIBUS_LIVE_API_AUTH_MODES="oidc_jwks"
export OMNIBUS_OIDC_ISSUER="https://auth.example.org/application/o/omnibus-api"
export OMNIBUS_OIDC_JWKS_URI="https://auth.example.org/application/o/omnibus-api/jwks/"
export OMNIBUS_OIDC_AUDIENCE="omnibus-api"
export OMNIBUS_OIDC_ALGORITHMS="RS256,ES256"
export OMNIBUS_AUTHZ_POLICY_FILE="/etc/omnibus/policy/authz-policy.json"
```

> **Note:** Check the exact `iss` value emitted by your Authentik provider in `/.well-known/openid-configuration` (if Authentik emits a trailing slash in `iss`, configure `Issuer Mode: Global` or align the issuer string so strict RFC-8414 `iss` matching passes).

### 8.3 Okta (Custom Authorization Server)

1. **Custom Authorization Server:** Under **Security -> API -> Authorization Servers**, create server `omnibus` with **Audience** set to `https://omnibus.example.org` (or `omnibus-api`).
2. **Groups Claim:** Add a `groups` claim to **Access Token** (`Matches regex: .*` or prefix filter such as `^omnibus-.*`).
3. **OIDC Application:** Register an OIDC app using Authorization Code + PKCE (`S256`) and assign the target engineering groups.
4. **Omnibus Server Environment:**

```bash
export OMNIBUS_BIND_HOST="0.0.0.0"
export OMNIBUS_ALLOWED_HOSTS="omnibus.example.org"
export OMNIBUS_ALLOWED_ORIGINS="https://backstage.example.org"
export OMNIBUS_LIVE_API_AUTH_MODES="oidc_jwks"
export OMNIBUS_OIDC_ISSUER="https://corp.okta.example.org/oauth2/aus0123456789abcdef"
export OMNIBUS_OIDC_AUDIENCE="omnibus-api"
export OMNIBUS_OIDC_ALGORITHMS="RS256"
export OMNIBUS_AUTHZ_POLICY_FILE="/etc/omnibus/policy/authz-policy.json"
```

*(Omnibus automatically discovers `https://corp.okta.example.org/oauth2/aus0123456789abcdef/v1/keys` via `/.well-known/openid-configuration`.)*

### 8.4 Hardened Kubernetes Deployment Snippet (OIDC + `TokenReview`)

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: omnibus-api
  namespace: platform
spec:
  replicas: 2
  selector:
    matchLabels:
      app: omnibus-api
  template:
    metadata:
      labels:
        app: omnibus-api
    spec:
      serviceAccountName: omnibus-api
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        runAsGroup: 1000
        fsGroup: 1000
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: omnibus-api
          image: registry.example.org/platform/omnibus-engine:2.0.0
          ports:
            - containerPort: 8091
              name: http
          env:
            - name: OMNIBUS_BIND_HOST
              value: "0.0.0.0"
            - name: OMNIBUS_ALLOWED_HOSTS
              value: "omnibus.example.org"
            - name: OMNIBUS_LIVE_API_AUTH_MODES
              value: "oidc_jwks,k8s_tokenreview"
            - name: OMNIBUS_OIDC_ISSUER
              value: "https://keycloak.example.org/realms/engineering"
            - name: OMNIBUS_OIDC_AUDIENCE
              value: "omnibus-api"
            - name: OMNIBUS_K8S_TOKENREVIEW_ENABLED
              value: "true"
            - name: OMNIBUS_K8S_TOKENREVIEW_AUDIENCE
              value: "omnibus-live-api"
            - name: OMNIBUS_K8S_ALLOWED_SUBJECTS
              value: "system:serviceaccount:platform:opscryer,system:serviceaccount:platform:backstage"
            - name: OMNIBUS_AUTHZ_POLICY_FILE
              value: "/etc/omnibus/policy/authz-policy.json"
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          livenessProbe:
            httpGet:
              path: /healthz
              port: http
          readinessProbe:
            httpGet:
              path: /readyz
              port: http
          volumeMounts:
            - name: policy
              mountPath: /etc/omnibus/policy
              readOnly: true
            - name: tmp
              mountPath: /tmp
      volumes:
        - name: policy
          configMap:
            name: omnibus-authz-policy
        - name: tmp
          emptyDir: {}
```

---

## 9. Verification & Continuous Security Testing

Run the offline verification suite before any merge or release:

```bash
python scripts/ci_verify.py
```

Key security invariants verified automatically on every run (100% air-gapped inside `meshworks.airgap.enforce_airgap_socket_trap()`):

- **Cryptographic & OIDC Adversarial Matrix (`tests/unit/test_industrial_auth_and_security.py`):** RS256, ES256, and EdDSA positive verification; negative fail-closed tests for expired `exp`, future `nbf`, wrong `iss`, wrong `aud`, `alg: none`, HS256/RSA public-key confusion, unknown `kid`, cross-key algorithm mismatch, blank `sub`, missing `exp`, weak 1024-bit RSA rejection, non-HTTPS JWKS, and IMDS SSRF URLs.
- **FastAPI RBAC, Clamping & Perimeter Suite:** Reader-only `200` on read/catalog/ask/backstage/slice endpoints, `403` on every mutating route, zero rank/compartment escalation under `?rank=100&compartments=crown-jewel`, downward lease clamping, `401` on unauthenticated `/openapi.json` and `/docs`, non-loopback `0.0.0.0` startup refusal without auth, mandatory security headers, Host/Origin CSRF rejection, and 64 KiB body cap (`413`).
- **AEAD Session Integrity:** Verifies `oidc-session.aead.json` never persists plaintext tokens and fails closed on ciphertext tampering.
- **Clean-Room OPSEC & Hygiene Gate (`scripts/ci_verify.py`):** Verifies zero private domain/LAN IP/credential leaks, strict `LF` line endings, `<= 700` LOC per production module, and 100% Apache-2.0 SPDX headers.
