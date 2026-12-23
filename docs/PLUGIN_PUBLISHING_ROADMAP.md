<!-- SPDX-License-Identifier: Apache-2.0 -->
# Omnibus Antigravity Plugin Publishing Roadmap (Tier 1 → Tier 2 → Tier 3)

This document defines the concrete engineering and release blueprint for distributing the **Omnibus** (`omnibus-engine`) Antigravity plugin across three progressive maturity tiers—from immediate work/team/air-gap readiness today (**Tier 1**) through zero-preinstall public GitHub + PyPI distribution (**Tier 2**) to official Google Antigravity Marketplace submission (**Tier 3**).

All three tiers preserve Omnibus's core architectural invariant: **zero vendor lock-in**. The plugin remains a thin packaging adapter around the vendor-neutral `omnibus-engine` Python package (`omnibus` CLI, `omnibus-mcp` stdio MCP server, `omnibus-hook` multi-host policy runner, and `ui://omnibus/app.html` SEP-1865 UI).

---

## Tier Progression Matrix

| Dimension | Tier 1 (Complete) | Tier 2 (Implemented — Ready to Activate) | Tier 3 (Official Marketplace) |
| :--- | :--- | :--- | :--- |
| **Target Audience** | Work laptops, engineering teams, air-gapped networks | Public Antigravity users via GitHub + PyPI | All Antigravity App, IDE, and CLI users via Agent Marketplace |
| **Install Experience** | `pip install omnibus-engine` + `omnibus integrate antigravity --pin-python` (or `agy plugin install ./plugin`) | Single command: `agy plugin install https://github.com/nahallacman/omnibus-plugin` (zero manual `pip install`) | One-click Marketplace card (`agy plugin install omnibus`) |
| **Distribution Surface** | Wheel-bundled `omnibus_engine/plugin_bundle/` + `plugin/marketplace.template.json` | PyPI Trusted Publishing (OIDC) + tag-synced root plugin distribution (`scripts/build_plugin_dist.py` → `nahallacman/omnibus-plugin`) | Official `antigravity-plugins-official` / partner catalog submission |
| **Runtime Bootstrap** | Active Python venv pinned by `omnibus integrate antigravity --pin-python` | Latency-aware hybrid: `agy-node` (`scripts/launch_python.cjs`) launches `scripts/bootstrap_mcp.py` to warm `$PLUGIN_DATA/venv`; `scripts/run_hook.py` executes `<venv>/python -S` directly | Same hybrid bootstrap, cross-OS verified on clean Windows, macOS, and Linux machines |
| **Hook Cold-Start Latency** | `~25–45 ms` p50 (`python -S`) | `~25–45 ms` p50 (cached `$PLUGIN_DATA/venv`, zero `uvx` per tool call) | `~25–45 ms` p50, fail-open while first-run venv warms |
| **Air-Gap / Corporate Proxy** | Native offline wheelhouse & internal Git mirrors (`<ORG_GIT_HOST>`) | Honors `OMNIBUS_OFFLINE=1`, `PIP_INDEX_URL`, `PIP_FIND_LINKS`, `UV_INDEX_URL`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` | Documented offline/enterprise fallback + zero phone-home telemetry |

---

## Tier 1 — Team, Work & Air-Gap Ready (Complete Today)

Tier 1 eliminates every packaging and corporate-deployment blocker without requiring external PyPI or public Marketplace approval.

### 1.1 Wheel & Sdist Self-Containment (`src/omnibus_engine/plugin_bundle/`)
Previously, `pyproject.toml` only shipped `src/omnibus_engine/`, causing `omnibus integrate antigravity` to raise `FileNotFoundError` whenever installed from a built wheel (`pip`, `pipx`, `uvx`, or containers) without the repo root on disk.

Tier 1 fixes this permanently with zero drift:
- **Synced Package Mirror:** `src/omnibus_engine/plugin_bundle/` mirrors `plugin/` (plus `# SPDX-License-Identifier: Apache-2.0` `__init__.py`).
- **Wheel & Sdist Inclusion:** Both `pyproject.toml` (`[tool.setuptools.package-data]`) and `MANIFEST.in` include `*.json`, `*.md`, `assets/*`, `rules/*`, `agents/*`, and `skills/*/*` under `omnibus_engine.plugin_bundle`.
- **Automatic Fallback Resolution:** `src/omnibus_engine/cli/cmd_integrations.py` resolves `_resolve_default_plugin_dir()` by preferring `OMNIBUS_ROOT / "plugin"` in editable checkouts and falling back to `Path(__file__).resolve().parents[1] / "plugin_bundle"` inside installed wheels.
- **Clean Install Copy:** `shutil.copytree(..., ignore=shutil.ignore_patterns("__init__.py", "__pycache__", "*.pyc", "*.pyo"))` strips Python package metadata so `~/.gemini/config/plugins/omnibus/` contains pure Antigravity plugin files only.
- **Zero-Drift Release Sync:** `scripts/sync_release_version.py` (invoked automatically by `.release-it.json` `hooks["after:bump"]` and standalone via `--sync-plugin-bundle`) updates `plugin/marketplace.template.json` and mirrors `plugin/` into `src/omnibus_engine/plugin_bundle/` with strict LF endings. `--check` fails closed on any byte drift.

### 1.2 Native Root Hook Manifest Requirement
Antigravity's native plugin loader strictly discovers lifecycle hooks at `<plugin_dir>/hooks.json` at the plugin root (not `hooks.template.json` or `hooks/hooks.json`).
- **Via `omnibus integrate antigravity --pin-python`:** Automatically materializes `<plugin_dir>/hooks.json` with pinned `python -S` stdlib hook commands and pins `mcp_config.json` to the active interpreter.
- **Via direct `agy plugin install ./plugin`:** Before packaging a checkout for direct native install (or prior to tagging a Tier 2 root plugin distribution), copy `plugin/hooks.template.json` to the root hook manifest (`plugin/hooks.json`) and run `python3 scripts/sync_release_version.py --sync-plugin-bundle` so both `plugin/` and `src/omnibus_engine/plugin_bundle/` include the active root hook manifest in byte-for-byte parity.

### 1.3 Team Marketplace & Workspace Distribution
Teams distribute Omnibus internally using either:
1. **Team Marketplace Catalog (`.agents/plugins/marketplace.json`):** Copy [`plugin/marketplace.template.json`](../plugin/marketplace.template.json) into your organization's shared plugin catalog repo, replacing `<ORG_GIT_HOST>` with your internal Git server (or pointing at `https://github.com/nahallacman/omnibus.git`) and pinning `source.ref` to a release tag (`v2.1.0`).
2. **Workspace Plugin Config (`.agents/plugins.json`):** Register a shared internal clone via `entries` / `inherits` alongside pinned Python wheels from an internal artifact registry.

### 1.4 Strict Offline CI Gate (`scripts/ci_verify.py`)
`verify_plugin_and_public_hygiene()` mirrors `agy plugin validate --strict` offline on every PR and release:
- Strict allowed top-level keys in `plugin/plugin.json`, kebab-case `name`, valid relative `logo`, `1..3` `suggestedPrompts`, and exact version parity with `pyproject.toml`.
- Strict Antigravity protojson hook schema validation: valid event names (`SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `PostInvocation`, `Stop`), grouped `{matcher, hooks}` with valid regexes on `PreToolUse`/`PostToolUse`, flat handler arrays on `SessionStart`/`PreInvocation`/`PostInvocation`/`Stop`, `"type": "command"`, non-empty `"command"`, positive integer `"timeout"`, and parity if both live and template hook files exist.
- `plugin/mcp_config.json` namespacing check (`omnibus` or `omnibus-*` / `omnibus_*` server keys only) and non-empty `command` / `url`.
- `plugin/marketplace.template.json` schema and version/tag parity check + zero OPSEC leaks.
- Byte-for-byte parity between `plugin/` and `src/omnibus_engine/plugin_bundle/`, SEP-1865 framing/theme/resize + air-gap CSP verification on `omnibus-app.html`, jargon-free MCP `TOOL_DEFINITIONS` schemas, root `SECURITY.md`, and `NOTICE.md` third-party dependency license disclosures (`cryptography`, `PyJWT`, `PyYAML`, `LGPL-3.0`).

---

## Tier 2 — Public 1-Command Self-Install (GitHub + PyPI)

Tier 2 enables any Antigravity user to install Omnibus with a single command and zero manual `pip install`, while preserving fast hook latency and corporate mirror support. All Tier 2 workflows, runtime shims, and builders are implemented in-repo and verified offline on every CI run.

### 2.1 Automated PyPI Trusted Publishing (OIDC — Zero Stored Tokens)
[`.github/workflows/publish-pypi.yml`](../.github/workflows/publish-pypi.yml) triggers automatically on pushed `v*.*.*` release tags (plus `workflow_dispatch` for dry runs):

1. **Preflight, Build & Clean-Wheel Smoke Job (`ubuntu-latest`, Python 3.11):**
   - Verifies tag/version parity (`pyproject.toml`, `plugin/plugin.json`, `plugin/marketplace.template.json`, `src/omnibus_engine/__init__.py`, and `src/omnibus_engine/plugin_bundle/` via `scripts/sync_release_version.py --check`), runs `scripts/ci_verify.py`, and verifies the pushed tag `vX.Y.Z` matches `pyproject.toml`.
   - Builds sdist + wheel via `python -m build` and validates package metadata with `twine check --strict dist/*`.
   - **Clean-Wheel Smoke Test, `pip-audit` & CycloneDX SBOM:** Creates an isolated `venv` in `/tmp`, installs `dist/*.whl` outside the git checkout, verifies `omnibus --version`, runs `omnibus integrate antigravity --target /tmp/smoke-plugin --pin-python`, audits installed third-party runtime dependencies with `pip-audit --strict`, emits a CycloneDX JSON SBOM (`cyclonedx-py` → `release-sbom` artifact), and runs an offline Tier 2 dist build + `bootstrap_mcp.py` smoke test using `--find-links` + `OMNIBUS_OFFLINE=1`.
2. **Publish Job (GitHub OIDC Trusted Publisher):**
   - Requires `permissions: { id-token: write }` and protected GitHub Environment `pypi`.
   - Uses SHA-pinned `pypa/gh-action-pypi-publish` with PEP 740 attestations — zero long-lived PyPI API tokens in GitHub Secrets.
   - Optional `meshworks` (`>=2.0,<3.0`) remains an opt-in companion installed from GitHub (`pip install git+https://github.com/nahallacman/meshworks.git`) or an internal wheelhouse rather than a required PyPI dependency, so standalone `pip install omnibus-engine` resolves cleanly from standard PyPI packages alone.

### 2.2 Dedicated Root-Level Plugin Distribution Builder & Sync Workflow
Because `agy plugin install https://github.com/nahallacman/<repo>` expects `plugin.json` at the repository root (rather than `plugin/plugin.json`), [`scripts/build_plugin_dist.py`](../scripts/build_plugin_dist.py) and [`.github/workflows/publish-plugin-dist.yml`](../.github/workflows/publish-plugin-dist.yml) build, validate, and publish a clean root-level distribution snapshot on every `v*.*.*` tag:

- **Builder CLI:** `python3 scripts/build_plugin_dist.py --output /tmp/omnibus-plugin-dist --clean` builds and runs strict offline validation (schema, protojson hooks, zero hardcoded paths, zero CRLF, zero OPSEC leaks, AST + SPDX checks on shims) without touching tracked `plugin/`.
- **Target & Release Integrity Gates:** Dedicated companion repository `https://github.com/nahallacman/omnibus-plugin` (preferred for clean `agy plugin install https://github.com/nahallacman/omnibus-plugin` discovery and GitHub topics `agy-plugin`, `antigravity-plugin`). When `secrets.PLUGIN_DIST_TOKEN` is configured, tag pushes wait on a **PyPI wheel-live propagation gate** (polling `https://pypi.org/pypi/omnibus-engine/<version>/json` until a matching `bdist_wheel` is live so the companion plugin repo never pins an unpublished release), enforce **immutable tag verification** (verifying any existing remote `vX.Y.Z` tag tree SHA matches `HEAD^{tree}` and failing closed rather than ever force-rewriting tags), and push via ephemeral mode-`0700` `GIT_ASKPASS`. When the secret is omitted, the workflow still builds, validates, and uploads the versioned tarball + SHA-256 checksum artifact cleanly.
- **Contents materialized at root:**
  - `plugin.json`, `README.md`, `assets/logo.svg`, `rules/AGENTS.md`, `agents/omnibus-curator.md`, `skills/omnibus-kg/SKILL.md`, `skills/omnibus-obsidian/SKILL.md` (copied verbatim from `plugin/`), plus `LICENSE`, `NOTICE.md`, `PRIVACY.md`, and `SECURITY.md`.
  - Root `mcp_config.json` wired to bundled cross-OS `agy-node` + `${PLUGIN_ROOT}/scripts/launch_python.cjs` + `${PLUGIN_ROOT}/scripts/bootstrap_mcp.py` (with `--launcher agy-node|node|python3` override; probes Python `>= 3.11` and skips Windows Store stubs).
  - Root lifecycle hook manifest (`hooks.json`) materialized from `plugin/hooks.template.json` with narrowed `PreToolUse` and `PostToolUse` scope (file read/write tools only; `run_command` stripped from both `PreToolUse` and `PostToolUse`) wired to `agy-node scripts/launch_python.cjs -S scripts/run_hook.py <event> --format antigravity`.
  - Runtime shims [`scripts/plugin_dist/launch_python.cjs`](../scripts/plugin_dist/launch_python.cjs), [`scripts/plugin_dist/bootstrap_mcp.py`](../scripts/plugin_dist/bootstrap_mcp.py), and [`scripts/plugin_dist/run_hook.py`](../scripts/plugin_dist/run_hook.py) copied to `scripts/`.

### 2.3 Zero-Preinstall Self-Contained Runtime Bootstrap (Latency-Aware Hybrid Pattern)

Running `uvx omnibus-engine==X.Y.Z omnibus-hook ...` on every `PreToolUse` / `PostToolUse` / `PreInvocation` call introduces unacceptable cold-start latency on the agent's critical loop. Instead, Tier 2 splits **cold environment provisioning** from **hot-path hook execution** using Antigravity's plugin-scoped `$PLUGIN_DATA` persistent directory:

```mermaid
sequenceDiagram
    participant AGY as Antigravity Host
    participant MCP as scripts/bootstrap_mcp.py<br/>(spawned once per session)
    participant DATA as $PLUGIN_DATA/venv<br/>(pinned to plugin.json version)
    participant HOOK as scripts/run_hook.py<br/>(hot-path per tool/turn)

    AGY->>MCP: Spawn stdio MCP server (PLUGIN_ROOT, PLUGIN_DATA)
    alt .ready-X.Y.Z missing or stale
        MCP->>DATA: Atomic venv bootstrap (uv or stdlib venv+pip)<br/>honors OMNIBUS_OFFLINE / PIP_INDEX_URL / PIP_FIND_LINKS
        MCP->>DATA: Write atomic .ready-X.Y.Z JSON stamp
    end
    MCP->>DATA: exec <venv_python> -m omnibus_engine.mcp.server

    AGY->>HOOK: PreToolUse / PreInvocation / SessionStart (stdin JSON)
    alt .ready-X.Y.Z present & path confined to $PLUGIN_DATA/venv
        HOOK->>DATA: exec <venv_python> -S <site-packages>/omnibus_engine/mcp/hooks.py (~25-45ms)
        DATA-->>AGY: Strict protojson stdout decision
    else First-run bootstrap still warming
        HOOK-->>AGY: Fail open {} cleanly (zero tool interruption)
    end
```

Key design invariants of the Tier 2 hybrid bootstrap:
1. **Version-Pinned Isolation & Atomic Stamp:** The cached environment lives under `$PLUGIN_DATA/venv` with an atomically renamed `.ready-<version>` JSON stamp (`version`, `python`, `hooks_py`, `bootstrap_mode`, `created_at`) matching `plugin.json`'s `version`. Upgrading the plugin cleanly refreshes the environment without polluting the user's system Python.
2. **Strict MCP Stdio Purity:** All `uv`, `venv`, and `pip` installer output during cold boot is redirected to `stderr` (`stdout=sys.stderr`) so zero non-JSON-RPC bytes ever leak onto the MCP `stdout` transport.
3. **Corporate Proxy & Air-Gap Respect:** The bootstrapper never hardcodes `pypi.org`. It honors standard `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`, `PIP_FIND_LINKS`, `UV_INDEX_URL`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `OMNIBUS_WHEELHOUSE`, `OMNIBUS_SOURCE_PATH`, and `OMNIBUS_OFFLINE=1` (failing cleanly with an actionable hint if offline and no local wheelhouse or preinstalled `omnibus-mcp` is available).
4. **Preinstalled Binary Fast Path:** If `omnibus-mcp` / `omnibus-hook` is already installed on `PATH` (e.g., corporate workstation image or Tier 1 install), the shim detects it immediately, records the fast-path stamp, and skips creating a duplicate venv.
5. **Hot-Path Hook Speed (`python -S`) & Path Confinement:** Once `.ready-<version>` exists, `scripts/run_hook.py` runs under pure-stdlib `python -S`, validates that the cached interpreter and `hooks_py` stay strictly confined inside `$PLUGIN_DATA/venv` (or an explicit `PATH` binary fast path), and invokes `<venv_python> -S <hooks.py>` directly—avoiding `uvx` process/resolver overhead on every tool call.
6. **Lock-Safe Concurrent Startup:** An atomic lockfile (`$PLUGIN_DATA/.bootstrap.lock`) with stale-lock recovery prevents concurrent Antigravity windows from racing during initial venv creation.

### 2.4 One-Time PyPI & GitHub Activation Checklist (~5 Minutes)

Once a release commit is merged to `main` and tagged (`v2.2.0+`), complete these one-time browser configuration steps to turn on fully automated Tier 2 publishing:

1. **Register PyPI Trusted Publisher (Pending Publisher — zero API tokens):**
   - Open `https://pypi.org/manage/account/publishing/` → **Add a new pending publisher**.
   - **PyPI Project Name:** `omnibus-engine`
   - **Owner:** `nahallacman`
   - **Repository name:** `omnibus`
   - **Workflow name:** `publish-pypi.yml`
   - **Environment name:** `pypi`
2. **Create Protected GitHub Environment `pypi`:**
   - Open `https://github.com/nahallacman/omnibus/settings/environments` → **New environment** → name it `pypi`.
   - Under **Deployment branches and tags**, restrict to **Selected branches and tags** and add tag rule `v*.*.*` (optionally add yourself as a required reviewer).
3. **Create Companion Public Root-Plugin Repo `nahallacman/omnibus-plugin` (Optional for 1-Command `agy plugin install`):**
   - Create an empty public GitHub repo `https://github.com/nahallacman/omnibus-plugin` (topics: `agy-plugin`, `antigravity-plugin`, `mcp`, `knowledge-graph`).
   - Mint a fine-grained GitHub PAT scoped **only** to `nahallacman/omnibus-plugin` with `Contents: Read and write` and save it as Actions secret `PLUGIN_DIST_TOKEN` on `nahallacman/omnibus`.
   - *(If omitted, `.github/workflows/publish-plugin-dist.yml` still builds, validates, and uploads the versioned `omnibus-plugin-vX.Y.Z` artifact cleanly without failing.)*
4. **Push Tagged Release to GitHub & Verify End-to-End:**
   - Push `main` and the `release-it` tag (`git push github main v2.2.0`).
   - Confirm both **Publish to PyPI (OIDC)** and **Publish Plugin Distribution** workflows pass green on GitHub Actions.
   - Verify 1-command zero-preinstall install on a clean machine: `agy plugin install https://github.com/nahallacman/omnibus-plugin`.

---

## Tier 3 — Official Google Antigravity Marketplace Submission

Tier 3 prepares Omnibus for public listing in the official Agent Marketplace (`antigravity.google/docs`).

### 3.1 Privacy, Security & Data-Handling Disclosures
Every claim below is mechanically enforced in code and verified offline by `scripts/ci_verify.py`:
- **Local-First State Only:** Knowledge Graph tiers, SQLite WAL state, and metrics live locally under `~/.omnibus` (`OMNIBUS_HOME`) and Antigravity's `$PLUGIN_DATA`. Central sync (`omnibus central sync`) is strictly opt-in and never enabled by default.
- **Zero Phone-Home Telemetry:** Omnibus transmits zero usage analytics, crash dumps, or beacon requests. All unit tests execute under an outbound socket/DNS air-gap trap (`enforce_airgap_socket_trap()`), and the SEP-1865 UI HTML (`omnibus-app.html`) is verified free of external `http://` / `https://` URLs.
- **Explicit Consent & Harvester Boundaries:** Local Obsidian vaults and Git repositories are only indexed when explicitly registered by the user. Obsidian notes are pinned to the local `personal` tier (never promoted into shared `group`/`company` repos), exclude `.obsidian`, `.trash`, `.git`, `Private`, and `private` by default, refuse symlink escapes, and scrub detected tokens/private keys (`[REDACTED_TOKEN]`).
- **Fail-Closed Governance & Zero Plaintext Credentials:** `sources.json` stores `token_env` variable names only (never raw secrets). Shared-tier Git updates stage isolated worktree MRs with `auto_merge: false` and passive-diff enforcement. Bell-LaPadula `(rank, compartments)` MLS clearance filtering enforces read/write dominance.

### 3.2 Cross-OS Clean-Machine Verification Matrix
Before submitting to the Marketplace, run the full clean-profile acceptance matrix on **Windows 11 (x64)**, **macOS (Apple Silicon)**, and **Linux (Ubuntu 24.04 x64)** with zero preinstalled `omnibus-engine`:

1. Install cleanly: `agy plugin install https://github.com/nahallacman/omnibus-plugin` (zero manual Python or `pip` commands).
2. Confirm discovery: `agy plugin list` shows `omnibus` enabled; `/mcp` lists `omnibus` with all 15 `omnibus_*` tools connected (each declaring MCP `annotations`).
3. Verify all 3 zero-setup `suggestedPrompts` from `plugin.json`:
   - Open `omnibus_open_inspector` and verify the SEP-1865 side pane renders cleanly in light and dark themes with zero CSP console errors.
   - Check KG status and list available harvester plugins via `omnibus_status` and `omnibus_sources`.
   - Discover local Obsidian vaults or add a Markdown folder via `omnibus_browse_vault` / `omnibus_sources`.
4. Verify lifecycle hooks: `SessionStart` injects `[Omnibus Active]` summary; `PreToolUse` blocks raw reads of `knowledge-graph.json` with a clear `omnibus_query` redirect; p50 hook execution stays `< 100 ms`.
5. Verify clean uninstall: disable and uninstall via Customizations UI or `agy plugin uninstall`, confirming zero orphaned MCP server processes or broken hook errors.

### 3.3 Marketplace Submission Checklist
- [ ] `plugin.json` contains strictly allowed schema fields (`name`, `displayName`, `version`, `description`, `logo`, `author`, `homepage`, `repository`, `suggestedPrompts`).
- [ ] Square `>= 128x128` transparent SVG logo (`assets/logo.svg`) verified legible on both light and dark Marketplace themes with `>= 10%` margin.
- [ ] `agy plugin validate --strict` passes with zero errors and zero warnings on the tagged distribution snapshot.
- [ ] `LICENSE` (Apache-2.0), `NOTICE.md`, `PRIVACY.md`, `SECURITY.md`, `CHANGELOG.md`, and public GitHub issue tracker live and current.
- [ ] PyPI Trusted Publishing releases (`omnibus-engine`) and `omnibus-plugin` tags automated via `release-it` + GitHub Actions.
- [ ] Cross-OS clean-machine smoke matrix logs attached to the Marketplace intake submission at `https://antigravity.google/docs`.
