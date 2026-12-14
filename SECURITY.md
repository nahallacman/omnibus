<!-- SPDX-License-Identifier: Apache-2.0 -->
# Security Policy

## Reporting a Vulnerability

Please report security issues responsibly through a GitHub Security Advisory or direct maintainer contact rather than opening public unredacted issues with live credentials, internal topology, or exploit payloads.

## Zero Custom Cryptography & Industry-Standard Identity

Omnibus **never rolls custom JWT parsers, custom RSA/HKDF cryptography, or a custom Identity Provider**:

- **OIDC / JWT Verification (`PyJWT[crypto]>=2.13.0`):** Delegates all JWT decoding, signature verification, and remote JWKS key caching/rotation (`PyJWKClient`) to audited `PyJWT[crypto]` (`>=2.13.0`, patched against `CVE-2026-101917`, `CVE-2026-48525`, `GHSA-xgmm-8j9v-c9wx`, and `GHSA-993g-76c3-p5m4`). Asymmetric algorithms only by default (`RS256`, `PS256`, `ES256`, `EdDSA`), strict RSA `>= 2048`-bit enforcement, `alg: none` and HS256/RSA algorithm-confusion rejection, fresh per-call decode options, and standard OIDC Discovery (`/.well-known/openid-configuration`) for **Keycloak, Authentik, Okta, Microsoft Entra ID, Auth0, Dex, and SPIFFE/SPIRE**.
- **Workload Identity:** Native **Kubernetes `TokenReview` (`authentication.k8s.io/v1`)** with audience and `OMNIBUS_K8S_ALLOWED_SUBJECTS` pinning.
- **Audited Cryptography Only (`PyCA cryptography>=42`):** Zero hand-rolled RSA, HKDF, or `ctypes` OpenSSL fallbacks ([src/omnibus_engine/platform/crypto.py](src/omnibus_engine/platform/crypto.py)). Local OIDC sessions (`oidc-session.aead.json`) and cached slices (`rank < 40`) are encrypted at rest with **AES-256-GCM + HKDF-SHA256** tied to DPAPI/`0600` keystores; `rank >= 40` streams in memory only.
- **Server-Derived MLS Clearance & Fail-Closed Perimeter:** Every HTTP route derives MLS `(rank, compartments)` and `writer` RBAC strictly from verified IdP/K8s claims via [src/omnibus_engine/api/authz.py](src/omnibus_engine/api/authz.py). Query/body clearance parameters can **only narrow downward** (`verified.meet(requested)`), never escalate. Non-loopback binds refuse anonymous startup unconditionally; mutating routes require explicit writer group membership (`403 Forbidden`); all responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, and `Referrer-Policy: no-referrer`.
- **Tool-Repository Separation & Obsidian DLP:** Workspace KG mutations fail closed (`TOOL_REPO_KG_WRITE_BLOCKED`) if targeting code repositories. Local Obsidian vault and Git-layer doc harvesting refuses symlink escapes, excludes `.obsidian`/`.trash`/`Private`/`.git`, and auto-redacts tokens, API keys, and private key blocks.
- **Zero-Secret Source Registry & Corporate CA Support:** Multi-source configurations (`sources.json`) fail closed (`SOURCE_SECRET_REJECTED`) on raw credential keys (`token`, `password`, `secret`, `api_key`, `private_key`), requiring `token_env` indirection instead. Authenticated HTTP harvesters enforce TLS `>= 1.2`, SSRF IP/host blocking, and honor standard corporate CA bundles via `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE`.
- **Honest Client Hook Boundary (`PreToolUse`):** User-installed AI host hooks (`omnibus-hook`) provide fast context-hygiene and governance guardrails, but client-side user/workspace hooks in hosts such as Antigravity fail open on execution error or timeout. Hard security confinement is therefore enforced structurally by Omnibus's server-side MLS `authz.py`, external tool-repo write guards, host native `permissionGrants` (`Deny > Ask > Allow`), and remote Git branch protection—never by a client hook alone.
