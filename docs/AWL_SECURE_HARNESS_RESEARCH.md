<!-- SPDX-License-Identifier: Apache-2.0 -->
# Secure Agent Harness Evaluation (`TASK-034`): `AstralDrift/awl` & OS-Enforced Sandboxing

Architectural evaluation comparing Omnibus's `harness/bin` `PATH`-shim boundary (`TASK-027`) against kernel-, namespace-, and container-enforced sandboxes — specifically evaluating **[AstralDrift/awl](https://github.com/AstralDrift/awl)** (`src/sandbox.zig`, `docs/embedding.md`, `docs/wsl.md`, `docs/nested-sandbox.md`), Linux `bubblewrap` (`bwrap`), `Landlock` + `seccomp-bpf`, `agy` workspace boundaries, and rootless containers on WSL2 (`6.18.x-microsoft-standard-WSL2`).

---

## 1. Executive Summary

- **What `harness/bin` (`TASK-027`) Solved Immediately:** Prepending `harness/bin/{kubectl,helm,git}` with `ClusterBoundaryGuard` and `GitAndEgressGuard` eliminates **100% of accidental agent mistakes** (`current-context: prod-k8s-cluster` drift, hallucinated `kubectl delete` / `helm upgrade` / `git push`, unguarded `telemetry_plugins.py` calls) at **zero latency and zero developer friction**.
- **Where `PATH` Shims Stop:** Userspace `PATH` shims are cooperative process wrappers, not a kernel security boundary. A prompt-injected shell command can invoke `/usr/bin/kubectl` directly, read `~/.kube/config` (`prod-k8s-cluster` client credentials) from `$HOME`, or on WSL2 invoke `/run/WSL` Windows interop sockets (`cmd.exe`) outside Linux `PATH` guards.
- **Core Architectural Finding:** Closing prompt-injection and credential-exfiltration gaps requires **two orthogonal controls**:
  1. **Credential Exclusion (Phase 2 — Immediate, Boring Win):** Never mount or expose `prod-k8s-cluster` credentials in the subagent's `KUBECONFIG` at all — project a minified `/tmp/brain-kubeconfig-<task>.yaml` containing **only** `k3d-local`.
  2. **Mount/PID/Net Namespace Isolation (Phase 3 — Opt-In Kernel Enforcement):** Wrap untrusted or autonomous Herdr subagent panes in Linux `bubblewrap` (`bwrap`) using `AstralDrift/awl`'s battle-tested WSL2 mask design (or run `awl -p` directly as a lightweight worker for offline On-Prem LLM code tasks).

---

## 2. Technical Analysis of `AstralDrift/awl`

Inspected directly against upstream `AstralDrift/awl` (`MIT` license, Zig `0.16.0`):

### 2.1 Footprint & Execution Architecture
- **Single Static Binary:** `~716 KB` `x86_64-linux` static ELF (zero `libc`, built-in TLS + DNS, `0.2 ms` startup, `~0.5–1.6 MB` RSS across 50-turn runs).
- **Minimal 7-Tool Loop:** `read`, `write`, `edit`, `bash` (with timeout-to-background-job promotion), `grep` (`ripgrep`), `find` (`fd`), and `todo`.
- **Programmatic Embedding Contract (`docs/embedding.md`):**
  - Headless single-task mode: `awl -p "<task>"` (`stdin` closed, zero interactive prompts, deterministic exit codes: `0` done, `1` step-limit/model error, `2` config error, `130` `SIGINT`).
  - Environment-only configuration: `AWL_URL` (OpenAI `/v1/chat/completions`), `AWL_KEY` (never read from disk when explicitly set; stripped from child processes), `AWL_MODEL`, `AWL_MODE=auto|plan`, `AWL_NETWORK=off`, `AWL_MAX_STEPS`.
  - Atomic JSON Run Receipt (`AWL_SUMMARY=/path/receipt.json`): Writes `status`, `exit`, `steps`, `tool_calls`, ordered `commands` outcomes, `files_written`, and append-only `$XDG_STATE_HOME/awl/sessions/*.jsonl` path — directly compatible with `omnibus reconcile <task_id>`.

### 2.2 Kernel Sandbox Mechanics (`src/sandbox.zig` & `docs/wsl.md`)
`awl` spawns **one session-scoped `bubblewrap` (`/usr/bin/bwrap`) holder** (`--unshare-user --unshare-pid --unshare-net --disable-userns --proc /proc`) that every `bash`/`grep`/`find` command joins, plus matching symlink-resolved in-process path checks on `read`/`write`/`edit`:

1. **Read-Only Root & Guarded Repo Config:** Mounts `/` read-only; permits writes **only** to the target git worktree/project root, `/tmp`, build caches (`~/.cache`, `~/.npm`, `~/.cargo/registry`, `~/go/pkg`), and `AWL_SANDBOX_WRITE`. Marks `.git/config`, `.git/hooks`, `AGENTS.md`, and `.agents` **read-only** so a compromised agent cannot plant malicious git hooks or rewrite `credential.helper`.
2. **Secret & Socket Masking:** Mounts empty read-only `tmpfs` / `/dev/null` over `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config/gh`, **`~/.kube`**, `~/.docker`, Docker/Podman/DBus sockets, and `/tmp` Unix sockets (unless explicitly allowlisted via `AWL_SANDBOX_SOCKETS`), and passes child commands a strict `envOk` allowlist blocking any env var matching `TOKEN`, `KEY`, `SECRET`, `PASS`, `AUTH`, `CRED`, `COOKIE`, or `SESSION`.
3. **WSL2 Escape Closure (`docs/wsl.md`):** Unmasked Linux namespaces on WSL2 still leak host access via `/run/WSL` (`WSL_INTEROP` socket spawning Windows `cmd.exe` with full host network!), `/mnt/wslg` (`/mnt/wslg/distro` exposing a second unmasked mount of `$HOME`!), and `9p`/`drvfs` Windows drives (`/mnt/c/Users/...`). `awl` masks `/run/WSL`, `/mnt/wslg`, and all `drvfs` mounts with read-only `tmpfs` and strips Windows `PATH` entries (`23/23` escape probes blocked on `6.18.x-microsoft-standard-WSL2`).
4. **Fail-Closed Guarantee (`docs/nested-sandbox.md`):** If `/usr/bin/bwrap` is missing or blocked by an outer `--disable-userns` container, `awl` refuses to execute model commands rather than silently falling back to unsandboxed execution.

### 2.3 Integration Fit & Constraints for Enterprise
- **Model Protocol Gap:** `awl` speaks OpenAI `/v1/chat/completions` with static `Bearer` auth (`AWL_KEY`). It pairs natively with the organization's **On-Prem OpenAI-Compatible LLM (`nemotron`)** endpoint, whereas primary **Vertex AI (`gemini-4-carbon-high`)** requires either Vertex's OpenAI-compatible endpoint fed by an outer host-side ADC token-refresh proxy or keeping `agy` as the outer agent and adopting `awl`'s `bwrap` profile around `agy` / child shells.
- **Workstation Prerequisite:** Our WSL2 workstation runs kernel `6.18.58.1-microsoft-standard-WSL2` (matching `awl`'s CI target), with `docker` and `k3d` installed, while `/usr/bin/bwrap` requires a 1-line `sudo apt-get install -y bubblewrap` in `devenv`.
- **Local `k3d` Reachability:** `--unshare-net` isolates commands from `127.0.0.1:<k3d_port>` on the host loopback unless `AWL_SANDBOX_NET=on` is set or cluster calls are brokered over an allowlisted Unix domain socket (`AWL_SANDBOX_SOCKETS`).

---

## 3. Architectural Comparison Matrix

| Sandboxing Approach | Enforcement Boundary | Prevents Accidental `prod-k8s-cluster` Mutation | Prevents Prompt-Injected Bypass (`/usr/bin/kubectl`, raw sockets, `~/.kube` read) | Developer Ergonomics on WSL2 / Linux | Maintenance Cost |
|---|---|---|---|---|---|
| **1. Omnibus `harness/bin` `PATH` Shims + `ClusterBoundaryGuard` *(Current `TASK-027`)*** | Userspace `PATH` lookup + Python library calls (`exit 126`) | **Yes (100%)** — blocks implicit context, `prod-k8s-cluster`, & mutating verbs (`0` packets). | **No** — bypassed by direct `/usr/bin/kubectl`, `PATH=/usr/bin`, or raw Python sockets reading `~/.kube/config`. | **Excellent** — zero dependencies, `0 ms` overhead, works inside any shell/TUI. | **Very Low** (`~1.6K` LoC stdlib Python, zero kernel/distro coupling). |
| **2. Ephemeral Local-Only `KUBECONFIG` + Host Credential Broker *(Phase 2)*** | Cryptographic capability absence (credentials not present in agent env/file) | **Yes (100%)** — `prod-k8s-cluster` context & certs do not exist in `KUBECONFIG`. | **Partial → High** — `/usr/bin/kubectl` still cannot authenticate to `prod-k8s-cluster` **if** paired with `~/.kube` mount hiding; alone, `$HOME/.kube/config` remains readable on shared UID. | **Excellent** — standard `KUBECONFIG=/tmp/...` env var; works with `agy`, `omp`, `kubectl`, `helm`. | **Low** (`~100` LoC helper exporting minified `k3d-local` config). |
| **3. `agy --add-dir` + Dedicated `bwrap` Wrapper Profile *(Phase 3A)*** | Linux kernel `user_ns`, `mnt_ns`, `pid_ns`, optional `net_ns` (`/usr/bin/bwrap`) | **Yes (100%)** — combines `harness/bin` + masked `~/.kube` + local-only `KUBECONFIG`. | **Yes (High)** — kernel hides `~/.kube`, `~/.ssh`, `~/.gnupg`, `/run/WSL`, `/mnt/wslg`, `/mnt/c`, `.git/hooks` read-only; `--unshare-net` blocks arbitrary egress. | **Good on WSL2** — `<5 ms` spawn, native worktree bind-mount; requires `bubblewrap` apt package & AppArmor sysctl on bare Ubuntu 24.04. | **Low–Medium** (maintain ~80-line `bwrap` launcher + WSL2 escape regression test). |
| **4. Embedded `AstralDrift/awl` (`awl -p` Static Zig + `bwrap` — *Phase 3B*)** | Linux kernel `user_ns` + `mnt_ns` + `pid_ns` + `net_ns` + in-process Zig path guards | **Yes (100%)** — `~/.kube` masked + `--unshare-net` drops all command egress by default. | **Yes (Very High)** — blocks `/usr/bin/*` network egress, masks WSL2 `/run/WSL` & `/mnt/wslg`, scrubs `*KEY*`/`*TOKEN*` env vars, hides parent `/proc`. | **Good for pure-code tasks** — `0.2 ms` startup, `AWL_SUMMARY` JSON receipt; no native Vertex ADC auth or MCP/subagent tools, and `--unshare-net` blocks direct `k3d` TCP without socket proxy. | **Low** (pin single `716 KB` SHA-256-verified binary; adapter parses `AWL_SUMMARY`). |
| **5. Linux `Landlock` LSM + `seccomp-bpf` Pre-Exec Filter** | Kernel LSM inode/port rules (ABI v4+ on Linux `>=6.7`) + syscall filter | **Yes** — can deny `~/.kube` open and non-local TCP `connect()` ports. | **Partial–High** — kernel-enforced across `/usr/bin/*`, but cannot hide `/proc/<parent>/environ` (no `pid_ns`) and varies across kernel ABI versions (`5.15` vs `6.18`). | **Moderate** — works inside nested containers without `user_ns`, but debugging `EACCES`/`SIGSYS` in build tools is brittle. | **High** (`ctypes` syscall ABI structs + per-kernel capability matrix). |
| **6. Rootless Docker / Podman / `k3d` Agent Pods (`Dockerfile.meshworks-sandbox`)** | OCI container (`mnt_ns`, `pid_ns`, `net_ns`, `cgroups`, `seccomp`, distinct UID) | **Yes (100%)** — host `~/.kube` is never mounted into container image. | **Yes (Very High)** — full filesystem/network/UID isolation; `NetworkPolicy` restricts pod egress in `k3d`. | **Moderate–Heavy** — image rebuilds when toolchains (`tofu`, `helm`, `node`, `rust`) change; slower cold start (`~0.5–3s`); no interactive Herdr host TUI tools without mounts. | **Medium–High** (maintain multi-GB devcontainer images & Harbor syncs). |

---

## 4. Concrete Gap Analysis Across Threat Vectors

| Threat / Failure Vector | `harness/bin` Shims (`TASK-027`) | + Minified `KUBECONFIG` (Phase 2) | + `bwrap` / `awl` Namespace Masking (Phase 3) |
|---|---|---|---|
| **A. Implicit `current-context: prod-k8s-cluster` on bare `kubectl get pods`** | **Blocked** (`exit 126`) | **Blocked** (no `prod-k8s-cluster` in file) | **Blocked** |
| **B. Hallucinated `kubectl delete` / `helm uninstall` / `git push`** | **Blocked** (`exit 126`) | **Blocked** (by shim) | **Blocked** (shim + `--unshare-net` / RO `.git`) |
| **C. Direct `/usr/bin/kubectl --kubeconfig ~/.kube/config --context prod-k8s-cluster delete ...`** | **Bypassed** | **Bypassed** *(if `~/.kube/config` still readable on disk)* | **Blocked** (`~/.kube` masked by empty `tmpfs` + `--unshare-net`) |
| **D. Prompt-injected script exfiltrating `~/.ssh`, `~/.gnupg`, or `glab` config** | **Bypassed** | **Bypassed** | **Blocked** (masked by read-only `tmpfs` + `envOk` secret scrub) |
| **E. Malicious modification of `.git/hooks/pre-commit` or `.git/config` `credential.helper`** | **Partial** (`omnibus reconcile` flags tracked diffs, **not** `.git/hooks`!) | **Partial** | **Blocked** (`.git/config` & `.git/hooks` bind-mounted read-only) |
| **F. WSL2 `/run/WSL` `WSL_INTEROP` spawning `cmd.exe` / reading `/mnt/c/Users/*`** | **Bypassed** | **Bypassed** | **Blocked** (`/run/WSL`, `/mnt/wslg`, and `drvfs` masked read-only) |

> [!WARNING]
> **Critical Insight on `.git/` Hooks:** `omnibus reconcile` audits `git diff` across tracked worktree files, which does **not** inspect untracked `.git/hooks/*` or worktree config! Adopting `awl`'s pattern of bind-mounting `.git/config` and `.git/hooks` read-only inside subagent sandboxes closes a real persistence vector on developer workstations.

---

## 5. Phased Adoption Roadmap for Omnibus

Following our engineering standard (*propose the boring, safe incremental path before complex infrastructure*), Omnibus should harden subagent execution in three non-disruptive phases:

### Phase 1: Deterministic `PATH` Shims, Worktrees & `omnibus reconcile` *(DONE — `TASK-027`)*
- `omnibus_engine/harness_guard.py` + `harness/bin/{kubectl,helm,git}` active across `omnibus`, `omnibus agy env`, and swarm prompts.
- Isolated git worktrees + `OMNIBUS_RAMCACHE_DIR` SHA-256 namespacing + `omnibus reconcile` gate.
- **Keep permanently as Layer 1:** Even inside an OS sandbox, `ClusterBoundaryGuard` provides fast, human-readable `[BRAIN-HARNESS-BLOCKED]` diagnostics and `readonly` vs `local_deploy` verb granularity on `k3d-local`.

### Phase 2: Ephemeral Local-Only `KUBECONFIG` & Brokered Git/GitLab Access *(Recommended Next — Low Effort, High Impact)*
1. **Minified `k3d`-Only `KUBECONFIG` Generator:** When `omnibus` prepares a subagent environment (`resolve_harness_environment`), extract *only* the `k3d-local` cluster/user/context into `/tmp/brain-kubeconfig-<task_id>.yaml` (`chmod 0600`) and export `KUBECONFIG=/tmp/brain-kubeconfig-<task_id>.yaml` so default `kubectl`/`helm` tools never load `~/.kube/config`.
2. **Audit `.git/hooks` & Worktree Config in `omnibus reconcile`:** Extend `engine/reconciler.py` to verify zero modifications or executable additions under `<worktree>/.git/` (`hooks/`, `config`) before marking a task reconcilable.
3. **Keep `git push` & `glab mr create` in the Outer Orchestrator:** Subagents commit locally (`git commit -S` or unsigned worktree commits re-signed by orchestrator); only the human-supervised orchestrator shell holds `OMNIBUS_ALLOW_GIT_PUSH=1` and `/usr/bin/glab` write access.

### Phase 3: Opt-In `bwrap` WSL2 Sandbox & Embedded `awl -p` Worker Runner *(Targeted Hardening)*
1. **Provision `bubblewrap` in `devenv`:** Add `bubblewrap` to workstation bootstrap checks (`omnibus doctor` optional capability row; `sudo apt-get install -y bubblewrap` on WSL2 where `6.18.x-microsoft-standard-WSL2` runs `bwrap` unprivileged out of the box).
2. **`harness/bwrap_exec.py` Wrapper for Herdr Panes (`--sandbox bwrap`):**
   Wrap subagent commands (`omp` / `agy` / test runners) with `awl`'s proven mount table:
   - `--ro-bind / /`, writable `--bind <worktree> <worktree>` and `--tmpfs /tmp`
   - Read-only `--ro-bind` on `<worktree>/.git/config`, `<worktree>/.git/hooks`, and `<worktree>/AGENTS.md`
   - `--tmpfs` masks over `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.docker`, `~/.config/glab-cli`, `/run/WSL`, `/mnt/wslg`, and `/mnt/c`
   - Bind-mount only `/tmp/brain-kubeconfig-<task_id>.yaml` when local `k3d` access is required, or `--unshare-net` for pure offline code/test tasks.
3. **Optional `awl -p` Worker Adapter for Offline On-Prem LLM Tasks (`--engine awl`):**
   Pin SHA-256-verified `awl-linux-x86_64` for bounded, zero-network pure-code subtasks against On-Prem LLM (`AWL_URL=https://on-prem-llm.example.local/v1`, `AWL_MODE=auto`, `AWL_NETWORK=off`, `AWL_SUMMARY=/tmp/awl-<task_id>.json`), feeding `AWL_SUMMARY.files_written` and `commands` directly into `omnibus reconcile`.

---

## References

- [`AstralDrift/awl` Repository](https://github.com/AstralDrift/awl) — `src/sandbox.zig`, [`docs/embedding.md`](https://github.com/AstralDrift/awl/blob/main/docs/embedding.md), [`docs/wsl.md`](https://github.com/AstralDrift/awl/blob/main/docs/wsl.md), [`docs/nested-sandbox.md`](https://github.com/AstralDrift/awl/blob/main/docs/nested-sandbox.md).
- [`containers/bubblewrap`](https://github.com/containers/bubblewrap) — Unprivileged Linux namespace sandboxing utility.
- [Linux Kernel Landlock LSM Documentation](https://docs.kernel.org/userspace-api/landlock.html) — Unprivileged access-control sandboxing.
- [Harness Security Reference](HARNESS_SECURITY_REFERENCE.md) — Current Omnibus `ClusterBoundaryGuard` & `GitAndEgressGuard` implementation.
