<!-- SPDX-License-Identifier: Apache-2.0 -->
# Security Policy

## Supported Versions

| Version | Security Support | Notes |
| :--- | :--- | :--- |
| `2.2.x` | Supported | Active release series receiving security fixes, hardened MCP/MLS security modes, and dependency updates |
| `2.0.x – 2.1.x` | Upgrade recommended | Upgrade to `2.2.x` for hardened OIDC, Tier 2 bootstrap, `OMNIBUS_SECURITY_MODE=secure`, and `PyJWT[crypto]>=2.14.0` fixes |
| `< 2.0` | Unsupported | End of life |

## Reporting a Vulnerability

- **Reporting Contact:** Submit private reports via GitHub Security Advisories at [https://github.com/nahallacman/omnibus/security/advisories/new](https://github.com/nahallacman/omnibus/security/advisories/new). Please do **not** open public unredacted issues containing live credentials, internal topology, or exploit payloads.
- **Response Timeline:**
  - **48 hours:** Acknowledgment of receipt.
  - **7 days:** Initial triage, severity classification, and remediation plan.
  - **Coordinated Disclosure:** Patches and advisory publication are coordinated with the reporter once a fix is verified.

## Zero Custom Cryptography & Industry-Standard Identity

Omnibus **never rolls custom JWT parsers, custom RSA/HKDF cryptography, or a custom Identity Provider**:

- **OIDC / JWT Verification (`PyJWT[crypto]>=2.14.0`):** Delegates all JWT decoding, signature verification, and remote JWKS key caching/rotation (`PyJWKClient`) to audited `PyJWT[crypto]` (`>=2.14.0`): `2.13.0` fixed `CVE-2026-48526` (`GHSA-xgmm-8j9v-c9wx`) and `CVE-2026-48525`, and `2.14.0` fixed `CVE-2026-101917` (requiring `PyJWT[crypto]>=2.14.0`). Asymmetric algorithms only by default (`RS256`, `PS256`, `ES256`, `EdDSA`), strict RSA `>= 2048`-bit enforcement, `alg: none` and HS256/RSA algorithm-confusion rejection, fresh per-call decode options, and standard OIDC Discovery (`/.well-known/openid-configuration`) for **Keycloak, Authentik, Okta, Microsoft Entra ID, Auth0, Dex, and SPIFFE/SPIRE**.
- **Workload Identity:** Native **Kubernetes `TokenReview` (`authentication.k8s.io/v1`)** with audience and `OMNIBUS_K8S_ALLOWED_SUBJECTS` pinning.
- **Audited Cryptography Only (`PyCA cryptography>=42`):** Zero hand-rolled RSA, HKDF, or `ctypes` OpenSSL fallbacks ([src/omnibus_engine/platform/crypto.py](src/omnibus_engine/platform/crypto.py)). Local OIDC sessions (`oidc-session.aead.json`) and cached slices (`rank < 40`) are encrypted at rest with **AES-256-GCM + HKDF-SHA256** tied to DPAPI/`0600` keystores; `rank >= 40` streams in memory only.
- **Server-Derived MLS Clearance & Fail-Closed Perimeter:** Every HTTP route derives MLS `(rank, compartments)` and `writer` RBAC strictly from verified IdP/K8s claims via [src/omnibus_engine/api/authz.py](src/omnibus_engine/api/authz.py). Query/body clearance parameters can **only narrow downward** (`verified.meet(requested)`), never escalate. Non-loopback binds refuse anonymous startup unconditionally; mutating routes require explicit writer group membership (`403 Forbidden`); all responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, and `Referrer-Policy: no-referrer`.
- **Security Modes (`OMNIBUS_SECURITY_MODE=standard|secure`):** `standard` (default) enforces MLS overwrite protection (`MLS_CLEARANCE_DENIED`) with standard `"created"`, `"updated"`, and `"removed"` developer feedback. Opt-in `OMNIBUS_SECURITY_MODE=secure` hides insertion, removal, and write-queue existence-oracle side channels by returning opaque `WRITE_REJECTED` denials, uniform `"upserted"` actions, and omitting existence booleans.
- **MCP Schema Validation, Nonce Framing & Egress Capabilities:** Every MCP tool call undergoes centralized `inputSchema` validation before dispatch, untrusted harvested excerpts are wrapped in per-call nonce framing to mitigate indirect prompt injection, and outbound connector requests bind explicit `(provider, host, token)` egress capabilities so credentials cannot be replayed across hosts or providers.
- **Tool-Repository Separation & Obsidian DLP:** Workspace KG mutations fail closed (`TOOL_REPO_KG_WRITE_BLOCKED`) if targeting code repositories. Local Obsidian vault and Git-layer doc harvesting refuses symlink escapes, excludes `.obsidian`/`.trash`/`Private`/`.git`, and auto-redacts tokens, API keys, and private key blocks.
- **Zero-Secret Source Registry & Corporate CA Support:** Multi-source configurations (`sources.json`) fail closed (`SOURCE_SECRET_REJECTED`) on raw credential keys (`token`, `password`, `secret`, `api_key`, `private_key`), requiring `token_env` indirection instead. Authenticated HTTP harvesters enforce TLS `>= 1.2`, SSRF IP/host blocking, and honor standard corporate CA bundles via `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE`.
- **Honest Client Hook Boundary (`PreToolUse`) & Opt-In Governance:** User-installed AI host hooks (`omnibus-hook`) provide fast context-hygiene guardrails (preventing raw Knowledge Graph JSON reads and accidental writes into code repos). In public Tier 2 distributions, `PreToolUse` matches file tools only (not shell `run_command`), and optional side-task delegation / auto-merge guards are **disabled by default** unless explicitly opted in via workspace `.ai/harness.yaml` or `OMNIBUS_GOVERNANCE_MODE=strict`. Because client-side user/workspace hooks in hosts such as Antigravity fail open on execution error or timeout, hard security confinement is always enforced structurally by Omnibus's server-side MLS `authz.py`, external tool-repo write guards, host native `permissionGrants` (`Deny > Ask > Allow`), and remote Git branch protection—never by a client hook alone. See [PRIVACY.md](PRIVACY.md) for data-handling disclosures.
