<!-- SPDX-License-Identifier: Apache-2.0 -->
# Omnibus — Operator Setup & Daily Workflow Guide

Concise operational runbook for bootstrapping the Omnibus control plane (`org/omnibus`), running daily task/MR/standup loops, dispatching visible Herdr subagent waves, and promoting verified local `k3d` stacks to Production Cluster via GitOps.

---

## 1. Workstation Bootstrap & Crash-Proof Launcher (`omnibus`)

`omnibus` (symlinked to `~/.local/bin/brain`) is the singleton, crash-proof orchestrator entrypoint. It enforces terminal restoration (`EXIT INT TERM HUP`, zero `exec` calls), verifies a live Vertex AI Application Default Credentials (ADC) access token (`quota_project_id=your-gcp-project`) in the outer shell before attaching to Herdr, warms the Tier 1 `RamCache`, and attaches to an existing `omnibus` tab instead of spawning duplicates.

| Task | Exact Command | Behavior |
|---|---|---|
| **Start / focus singleton Omnibus** | `omnibus` | Focuses active Herdr `omnibus` tab across `default`/`omnibus` sessions, or boots a fresh System 1 `agy` tab (`gemini-4-carbon-high`). |
| **Resume prior conversation** | `omnibus --resume` | Launches/focuses `agy --continue` with refreshed `RamCache`. |
| **Pre-flight health check** | `omnibus doctor` | Verifies live Vertex ADC token, GPG unlock state, Herdr sessions, `RamCache`, and prints resolved launch command without launching. |
| **Unlock & cache GPG key only** | `gpg --clearsign </dev/null` | Runs `gpg --clearsign </dev/null` + `gpg-connect-agent`, caches signing passphrase, and exits `0` immediately. |
| **Secondary engine (On-Prem LLM)** | `omnibus launch --engine local` | Launches Oh My Pi (`omp --model nemotron`) with the compiled System 1 bootstrap prompt. |
| **Run without Herdr TUI** | `omnibus launch --direct` | Runs the orchestrator directly in the current terminal with `stty sane` cleanup on exit. |
| **Inspect System 1 prompt** | `omnibus reinit --print-bootstrap` | Prints the deterministic System 1 bootstrap prompt (`--json` emits the structured JSON bundle). |
| **Export `agy` + harness env** | `eval "$(brain agy env)"` | Exports Vertex AI env vars (`GOOGLE_CLOUD_PROJECT=your-gcp-project`) and prepends `harness/bin` to `PATH`. |

### First-Time Workstation Setup

```bash
# 1. Bootstrap CLI symlinks (brain, herdr) and data/ schemas
cd ~/dev/omnibus
./setup.sh

# 2. Authenticate Vertex AI ADC & GitLab CLI once
gcloud auth application-default login
gcloud auth application-default set-quota-project your-gcp-project
GODEBUG=netdns=cgo /usr/bin/glab auth login --hostname gitlab.example.com

# 3. Cache GPG signing key & verify pre-flight readiness
brain doctor
```

---

## 2. Daily Operator Workflows

All persistent orchestrator state lives in `~/dev/omnibus/data/*.json` (mirrored to `/dev/shm/herdr_ramcache/<sha256[:12]>/`) and never inside target project repositories.

### Daily Command Reference

| Workflow Step | Command | Notes |
|---|---|---|
| **Workspace overview** | `omnibus status` | Displays task counts by state, tracked MRs, indexed repos, and `RamCache` hit metrics. |
| **Compact KG context** | `omnibus graph brief` | Emits `<350`-token enterprise topology brief (`omnibus graph node <id>` / `omnibus graph project <repo>` for `~80–100` token slices). |
| **Sync live GitLab MRs** | `omnibus mr sync` | Polls GitLab API (`--repo <group/slug>` for single project) and updates `data/mrs.json`. |
| **Review actionable MRs** | `omnibus mr list --status action_needed` | Filters tracked MRs requiring author rebase, CI fixes, or review responses. |
| **Queue scope-locked task** | `omnibus task add --project <repo> --title "<title>" --scope "<dir/>" --verify "<test_cmd>" --priority P1 --status ready` | Locks allowed file diff scope (`locked_scope`) and verification gate (`--verify`). |
| **Log attempt or win** | `omnibus log "<summary>" --status tried --project <repo> --notes "<finding>"` | Records `tried`, `done`, `in_progress`, or `blocked` entries into `data/daily_log.json`. |
| **Morning standup** | `omnibus standup --short` | 4-bullet verbal readout (auto-expands Fri–Mon on Mondays); `omnibus standup --no-tokens` writes shareable `docs/STANDUP.md`. |
| **Token telemetry** | `omnibus tokens --today` | Private per-day, per-tool (`antigravity-cli` vs `omp`), per-model token table (`--days 7` for weekly window). |
| **Plan disjoint waves** | `omnibus swarm waves` | Groups `ready` tasks into non-overlapping waves so concurrent agents never collide on a repo/scope. |
| **Return-to-Truth gate** | `omnibus reconcile <task_id>` | Audits `git diff` against `locked_scope` and executes `--verify` before allowing `omnibus task complete <task_id>`. |

### Subagent & Unit-Test Isolation Rule

Whenever running `unittest` or subagents inside an isolated worktree (`~/dev/omnibus-wt/<track>`), isolate `RamCache`, `OMNIBUS_HOME`, and `PYTHONPATH` so test runs never mutate `~/dev/omnibus/data/*.json`:

```bash
env -u PYTHONPATH \
  OMNIBUS_RAMCACHE_DIR="/tmp/ramcache-wave4-t4" \
  OMNIBUS_HOME="/tmp/omnibus-home-wave4-t4" \
  python3 -m unittest discover -s tests -p "test_*.py"
```

---

## 3. Visible Herdr TUI Orchestration vs Headless `hc`

Omnibus dispatches parallel worktrees into **visible Herdr TUI tabs** by default so operators can inspect live streaming output, steer agents, or take over panes interactively.

| Mechanism | Binary & Transport | Creates Visible TUI Tab? | When to Use |
|---|---|---|---|
| **Visible Herdr TUI (Default)** | `/home/linuxbrew/.linuxbrew/bin/herdr` over `$HERDR_SOCKET_PATH` (`$HERDR_WORKSPACE_ID`) | **Yes** (`tab create`, `pane run`, `pane read`) | Interactive multi-repo swarm waves, live supervision, and singleton Omnibus tab. |
| **Headless Herdr Core (`hc`)** | `~/.local/bin/hc` (`herdr-core` daemon) | **No** (`hc run --bg --name <id>`) | Background non-interactive batch jobs when no TUI session is attached. |

### Spawning a Scope-Locked Subagent in a Visible Herdr Tab

Because `/home/linuxbrew` sits outside default CLI workspace sandboxes, pass `--add-dir /home/linuxbrew` alongside the isolated git worktree path:

```bash
HERDR_CLI="${HERDR_BIN_PATH:-/home/linuxbrew/.linuxbrew/bin/herdr}"
WT="~/dev/omnibus-wt/example-task"

# 1. Create isolated git worktree off origin/main
git -C ~/dev/omnibus fetch origin
git -C ~/dev/omnibus worktree add -b feat/example-task "$WT" origin/main

# 2. Open visible Herdr tab and capture pane ID
"$HERDR_CLI" tab create --label "TASK-099 Example Task" --cwd "$WT" --focus
"$HERDR_CLI" tab list

# 3. Launch primary Antigravity (agy) subagent with harness & isolated worktree
"$HERDR_CLI" pane run <pane_id> \
  "eval \"\$(brain agy env)\" && ~/.local/bin/agy --model gemini-4-carbon-high --dangerously-skip-permissions --add-dir /home/linuxbrew --add-dir \"$WT\" --prompt-interactive \"\$(brain task prompt TASK-099)\""

# 4. Monitor progress & enforce Return-to-Truth on completion
"$HERDR_CLI" pane read <pane_id>
brain reconcile TASK-099 && brain task complete TASK-099
```

---

## 4. Zero-Copy 3-Tool Ecosystem Architecture

the organization's operations and orchestration suite is strictly separated into three standalone product repositories plus thin downstream Backstage wrappers — eliminating loose `.py` file copy-pasting across repositories (see [ADR-001](ARCHITECTURE_DECISIONS.md#adr-001-3-tool-separation--zero-copy-immutable-harbor-oci-image-layering)):

| Layer / Tool | Canonical GitLab Repo & ID | Runtime Port & Harbor Image | Responsibility & Boundary Invariant |
|---|---|---|---|
| **1. Omnibus** *(Control Plane & Live KG)* | `org/omnibus` | `:8091` (`serve-api`), `:8089` (`serve`)<br/>`registry.example.invalid/org/omnibus` | Authoritative `SpatialGraphContract v1` Knowledge Graph, Backstage `v1alpha1` catalog exporter, safety harness (`omnibus_engine/harness_guard.py`), and Zero-AI telemetry (`"ai_invoked": false`). |
| **2. OpsCryer** *(Standalone SOC Product)* | `org/opscryer` | `:8088`<br/>`registry.example.invalid/org/opscryer` | Read-only Spatial Operations Cockpit HUD. Zero LLM calls, zero shell execution. Consumed by `org/backstage/opscryer-plugin` via thin OCI image layering / SHA-256 manifest rather than source forks. |
| **3. Meshworks** *(Standalone Dispatcher & Triage)* | `org/meshworks` | `:8094` / library CLI | Disjoint Workload Dispatcher (`locked_scopes`) and `<500ms` deterministic DNS/TCP preflight deflection (`pb-onprem-ci-network-isolation`). Consumed via thin `bridge/` adapters. |
| **Backstage 2.0 Portal** *(Host Shell)* | `org/backstage/portal` | `:3000` / `:7007`<br/>`registry.example.invalid/org/backstage-portal` | Embeds OpsCryer (`/opscryer`) via `OPSCRYER_FRAME_ANCESTORS` CSP and feeds live metadata through origin-scoped `OPSCRYER_HOST_SNAPSHOT` `postMessage` (`ETag`-cached, zero tokens in iframe). |

---

## 5. Local `k3d-local` Verification → Cluster GitOps Promotion

> [!IMPORTANT]
> **Zero Direct Production Cluster Mutation:** `cluster` (`prod-k8s-cluster`, `198.51.100.176:6443`) is 100% GitOps-managed by ArgoCD (`platform/cluster-gitops`). Never run `kubectl apply`, `kubectl delete`, or `helm upgrade/install` against `prod-k8s-cluster` — the active [Safety Harness](HARNESS_SECURITY_REFERENCE.md) blocks non-local contexts with `exit 126`.

```mermaid
flowchart LR
    A["1. Local k3d Verify<br/>(k3d-local)"] --> B["2. Chart & PSP Gate<br/>(helm lint + kubeconform)"]
    B --> C["3. Tag & GoldenPath CI<br/>(Harbor Push + Cosign Sign)"]
    C --> D["4. Cluster GitOps MR<br/>(platform/cluster-gitops)"]
    D --> E["5. ArgoCD Sync<br/>(*.example.invalid)"]
```

### Step-by-Step Promotion Checklist

1. **Verify Locally on `k3d-local`:**
   ```bash
   # Read-only inspection (allowed by default readonly harness policy)
   kubectl --context k3d-local get pods -n backstage-local

   # Opt-in local chart deployment strictly on k3d-local
   OMNIBUS_K8S_ALLOW_LOCAL_MUTATION=1 helm --kube-context k3d-local \
     upgrade --install backstage-stack ./charts/backstage-stack -n backstage-local --create-namespace
   ```
2. **Validate Manifests & Cluster OPA Gatekeeper PSP Compliance Offline:**
   Every container targeting Production Cluster must set `runAsNonRoot: true`, non-zero `runAsUser` (e.g., `1000`), `readOnlyRootFilesystem: true` (with `/tmp` `emptyDir`), `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, and omit `Ingress.spec.tls` (served by Production Cluster's wildcard `ingress-nginx/tls-secret`; see `cluster-gitops` admission policies):
   ```bash
   helm lint ./<chart> -f ./<chart>/values.yaml -f ./<chart>/values-prod.yaml
   helm template <release> ./<chart> -f ./<chart>/values-prod.yaml -n <ns> | kubeconform -strict -summary
   ```
3. **Publish Cosign-Signed Immutable Digest via GitLab Tag Pipeline:**
   Push a GPG-signed git tag (`vX.Y.Z`) to GitLab so GoldenPath CI (`build-image@3.0.1` → `copy-image@3.0.0` → `sign-image@2.0.1`) publishes and signs `registry.example.invalid/org/<service>:<pipeline_id>@sha256:<digest>`. Never push local workstation `docker build` images to Harbor.
4. **Open Cluster GitOps Merge Request (`platform/cluster-gitops`):**
   Pin the signed `@sha256:<digest>` in `values-prod.yaml` (passing `-f values.yaml -f values-prod.yaml` via `source.plugin.env` `helm_args` for `argocd-vault-plugin-helm`), validate `kubectl kustomize argocd >/dev/null`, and open a Merge Request against `platform/cluster-gitops` (`main`).

---

## Related Documentation

- [Architecture Decisions (ADRs)](ARCHITECTURE_DECISIONS.md) — Rationale for 3-tool separation, `ETag` + `postMessage` bridge, Zero-AI stdlib runtime, `RamCache`, and MLS siloing.
- [Troubleshooting Playbook](TROUBLESHOOTING.md) — 1-command diagnostics and fixes for Docker subnet collisions, `herdr` sockets, CSP framing, `glab` credentials, ADC, and GPG signing.
- [Harness Security Reference](HARNESS_SECURITY_REFERENCE.md) — `ClusterBoundaryGuard`, `GitAndEgressGuard`, verb policies, and zero-packet canary tests.
- [Secure Agent Harness (`awl`) Research](AWL_SECURE_HARNESS_RESEARCH.md) — Evaluation of `AstralDrift/awl`, `bubblewrap`, and OS-enforced subagent sandboxing.
