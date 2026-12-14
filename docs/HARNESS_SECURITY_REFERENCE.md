<!-- SPDX-License-Identifier: Apache-2.0 -->
# Omnibus — Deterministic Safety Harness Reference

Authoritative specification of the code-enforced cluster, Git, and outbound HTTP security boundaries implemented in `omnibus_engine/harness_guard.py` and `harness/bin/{kubectl,helm,git}` (`TASK-027`).

> [!IMPORTANT]
> Soft prompt instructions (*"only use local k3d"*) do not stop implicit `~/.kube/config` `current-context` drift or unguarded library subprocess calls. Omnibus enforces fail-closed deterministic checks **before** resolving or executing underlying binaries (`exit 126`, `0` network packets transmitted).

---

## 1. Harness Components & Execution Flow

| Component | Repository Path | Role |
|---|---|---|
| **Policy Engine** | `omnibus_engine/harness_guard.py` | `ClusterBoundaryGuard`, `GitAndEgressGuard`, `validate_outbound_url`, secret-redacting JSONL audit logger (`append_harness_audit_log`), `run_guarded_kubectl`, and `exec_guarded_shim`. |
| **Executable `PATH` Shims** | `harness/bin/kubectl`<br/>`harness/bin/helm`<br/>`harness/bin/git` | `0755` Python 3 entrypoints calling `exec_guarded_shim("<tool>")`. Validate `sys.argv[1:]` before binary lookup; strip `harness/bin` from `PATH` (`build_sanitized_path_without_harness`) prior to `os.execv` so shim lookup never recurses. *(Note: `glab` is not shimmed in `harness/bin/`; GitLab HTTP API probes and remotes are governed via `GitAndEgressGuard` and `/usr/bin/glab auth git-credential`.)* |
| **Orchestrator Env Wiring** | `omnibus_engine/herdr_client.py`<br/>`omnibus_engine/system1_bootstrap.py`<br/>`engine/swarm.py` | `resolve_harness_environment()` prepends `<repo>/harness/bin` to `PATH` and exports `OMNIBUS_ALLOWED_K8S_CONTEXTS=k3d-local` + `OMNIBUS_K8S_VERB_POLICY=readonly` across `omnibus agy env` and swarm subagent envelopes. |
| **Guarded Telemetry** | `bridge/telemetry_plugins.py` | `KubernetesClusterMetricPlugin` resolves `None` context to `OMNIBUS_DEFAULT_K8S_CONTEXT` (`k3d-local`) and executes via `run_guarded_kubectl`; live HTTP/DNS probes call `validate_outbound_url` before opening sockets. |
| **Canary Test Suite** | `tests/test_harness_guard.py` | Loopback `_RecordingCanaryHTTPServer` proving `0` TCP `accept()` connections on blocked `kubectl`, `helm`, `git`, and HTTP egress calls. |

```mermaid
flowchart LR
    A["Agent / Plugin Calls<br/>kubectl, helm, or git"] --> B["harness/bin/<tool><br/>exec_guarded_shim()"]
    B --> C{"evaluate_tool_invocation()<br/>Policy Allowed?"}
    C -- "No (Denied)" --> D["Redact Secrets & Append<br/>OMNIBUS_HARNESS_AUDIT_LOG"]
    D --> E["Stderr [BRAIN-HARNESS-BLOCKED]<br/>Exit 126 (0 Packets Sent)"]
    C -- "Yes (Allowed)" --> F["Strip harness/bin from PATH<br/>os.execv(real_binary)"]
```

---

## 2. `ClusterBoundaryGuard` (`kubectl` & `helm`)

### 2.1 Mandatory Context Pinning & Override Blocking

1. **Explicit Context Required:** Every `kubectl` call must pass `--context <ctx>` (or `--context=<ctx>`) and every `helm` call must pass `--kube-context <ctx>` (or `--kube-context=<ctx>`). Bare calls (`kubectl get pods`, `helm list`) fail closed with `exit 126` so `~/.kube/config` `current-context: prod-k8s-cluster` can never be inherited implicitly.
2. **Anti-Smuggling Argument Parser:**
   - Rejects multiple `--context` / `--kube-context` flags (`exit 126`).
   - Stops flag scanning at `--` so `kubectl exec pod -- --context=k3d-local` cannot spoof context pinning.
   - Consumes arguments of global value flags (`-n`, `-o`, `-l`, `-f`, `--selector`, etc.) before resolving the positional subcommand so `kubectl --context k3d-local -n get delete pod foo` resolves verb `delete` (blocked), never `get`.
   - Rejects unrecognized flags appearing before the verb (`fail-closed`).
3. **Fail-Closed Context Allowlist:** `OMNIBUS_ALLOWED_K8S_CONTEXTS` defaults to `k3d-local`. If `OMNIBUS_ALLOWED_K8S_CONTEXTS` is explicitly set to `""` (empty), **100% of cluster commands are denied**. Any non-allowlisted context (`prod-k8s-cluster`, `prod-*`, etc.) exits `126`.
4. **Forbidden Endpoint/Config Redirection:**
   - `--kubeconfig` and `HELM_KUBECONFIG` are blocked (`exit 126`) unless `OMNIBUS_ALLOW_CUSTOM_KUBECONFIG=1`.
   - `--server`, `-s`, `--cluster`, `--user`, `--tls-server-name`, `--kube-apiserver`, and `HELM_KUBEAPISERVER` are **unconditionally blocked** (`exit 126`).

### 2.2 Verb Policy Matrix (`readonly` vs `local_deploy`)

`local_deploy` mode activates **only** when `OMNIBUS_K8S_ALLOW_LOCAL_MUTATION=1` **AND** `is_local_k8s_context(ctx)` matches a verified local cluster pattern (`k3d-*`, `kind-*`, `minikube`, or `rancher-desktop`). Non-local contexts (`prod-k8s-cluster`, `aks-*`, `eks-*`) **never** permit mutating verbs even if `OMNIBUS_K8S_ALLOW_LOCAL_MUTATION=1` is set.

| Tool | `readonly` Allowlist *(Default)* | Unlocked in `local_deploy` *(Local `k3d-*`/`kind-*`/`minikube`/`rancher-desktop` + `OMNIBUS_K8S_ALLOW_LOCAL_MUTATION=1`)* | Always Blocked (`exit 126`) |
|---|---|---|---|
| **`kubectl`** | `get`, `list`, `describe`, `logs`, `top`, `version`, `cluster-info` *(excluding `dump`)*, `api-resources`, `api-versions`, `explain`, `auth can-i`, `config view`, `config get-contexts`, `config current-context` | Adds `apply`, `create`, `delete`, `patch`, `replace`, `edit`, `scale`, `rollout`, `exec`, `port-forward`, `cp`, `run`, `wait`, `diff`, `label`, `annotate`, `expose`, `autoscale`, `set` | `drain`, `cordon`, `uncordon`, `taint`, `certificate`, `attach`, `debug`, `proxy`, `cluster-info dump`, `auth reconcile`, `config use-context`, `config set*`, `config delete*`, `config unset` |
| **`helm`** | `lint`, `template`, `list`, `status`, `get`, `history`, `version`, `show` | Adds `install`, `upgrade`, `uninstall`, `rollback`, `test`, `dependency`, `dep`, `package`, `pull`, `repo` | `delete`, `push`, `create`, `plugin`, or any unlisted verb |

---

## 3. `GitAndEgressGuard` (`git` & Outbound HTTP)

1. **Git Remote Push & Credential Smuggling Guard (`validate_git`):**
   - Blocks `git push`, `git send-pack`, and `git http-push` (`exit 126`) unless `OMNIBUS_ALLOW_GIT_PUSH=1` is explicitly granted by a human operator.
   - Blocks `git remote add` / `git remote set-url` and `git -c <key>=<val>` overrides containing embedded HTTP userinfo (`https://user:token@host`), SSH passwords (`user:secret@host:path`), or sensitive query tokens (`?private_token=`, `?access_token=`, `?api_key=`), while permitting standard passwordless SSH (`git@gitlab.example.com:org/repo.git`) and local GPG-signed commits (`git commit -S`).
2. **Outbound HTTP Egress Guard (`validate_outbound_url`):**
   - Permits only `http` and `https` schemes with zero embedded URL userinfo credentials.
   - Restricts target hostnames to loopback (`localhost`, `127.0.0.1`, `::1`), in-cluster services (`*.svc.cluster.local`), and explicit `OMNIBUS_ALLOWED_EGRESS_HOSTS`.
   - Blocks mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) on all non-local hosts unless `OMNIBUS_ALLOW_NON_LOCAL_HTTP_MUTATION=1`.
3. **Audit Log Secret Redaction (`redact_argv`):**
   - Masks values following `--token`, `--kube-token`, `--password`, `--client-key`, `extraheader` auth headers, URL userinfo/query secrets, and token prefixes (`glpat-*`, `ghp_*`, `github_pat_*`, `sk-*`) to `<REDACTED>` / `<REDACTED_TOKEN>` before writing JSONL entries to `OMNIBUS_HARNESS_AUDIT_LOG`.

---

## 4. Environment Variable Reference

| Variable | Default | Effect |
|---|---|---|
| `OMNIBUS_HARNESS_BIN_DIR` | `<omnibus_root>/harness/bin` | Directory prepended to `PATH` (and stripped when resolving real OS binaries). |
| `OMNIBUS_ALLOWED_K8S_CONTEXTS` | `k3d-local` | Comma-separated context allowlist. Empty string `""` fails closed (blocks all cluster access). |
| `OMNIBUS_DEFAULT_K8S_CONTEXT` | `k3d-local` | Fallback context injected when `KubernetesClusterMetricPlugin` is initialized with `None`. |
| `OMNIBUS_K8S_VERB_POLICY` | `readonly` | `readonly` or `local_deploy` (invalid values fail closed with `exit 126`). |
| `OMNIBUS_K8S_ALLOW_LOCAL_MUTATION` | `0` *(unset)* | Set to `1` to enable `local_deploy` verbs on verified local contexts (`k3d-*`, `kind-*`, `minikube`, `rancher-desktop`). |
| `OMNIBUS_ALLOW_CUSTOM_KUBECONFIG` | `0` *(unset)* | Set to `1` to permit `--kubeconfig` / `HELM_KUBECONFIG` overrides. |
| `OMNIBUS_ALLOW_GIT_PUSH` | `0` *(unset)* | Set to `1` in human operator shells to authorize `git push`. |
| `OMNIBUS_ALLOWED_EGRESS_HOSTS` | `""` *(loopback + `*.svc.cluster.local`)* | Comma-separated read-only host allowlist for `validate_outbound_url`. |
| `OMNIBUS_ALLOW_NON_LOCAL_HTTP_MUTATION` | `0` *(unset)* | Set to `1` to permit `POST`/`PUT`/`PATCH`/`DELETE` against accredited non-local hosts. |
| `OMNIBUS_HARNESS_AUDIT_LOG` | `""` *(disabled if unset)* | File path receiving structured UTC JSONL `GuardDecision` audit records. |

---

## 5. Multi-Layer Isolation & Explicit Threat Model

Alongside `harness/bin` shims, subagent waves enforce:
- **Git Worktree Isolation:** Dedicated branch + directory per track (`~/dev/<repo>-wt/<track>`) scoped via `agy --add-dir`.
- **`RamCache` Namespace Isolation:** `OMNIBUS_RAMCACHE_DIR` + `<sha256(data_dir)[:12]>` subdirectory separation in `engine/store.py`.
- **Post-Hoc `omnibus reconcile` Gate:** Audits `git diff` against `locked_scope` and runs `--verify` unit suites before task completion.

### Threat Model & Known Bypass Boundaries

| Protected Against *(Enforced Today by `harness/bin` + Worktrees)* | Outside `PATH`-Shim Boundary *(Requires OS / Namespace / Broker Sandboxing)* |
|---|---|
| Implicit `~/.kube/config` `current-context: prod-k8s-cluster` drift on bare `kubectl` / `helm` calls (`exit 126`, `0` packets). | Deliberate or prompt-injected absolute binary execution (`/usr/bin/kubectl`, `/usr/local/bin/helm`) or `env PATH=/usr/bin ...` bypassing `harness/bin`. |
| Hallucinated `kubectl apply/delete/exec`, `helm upgrade/uninstall`, or `--server` overrides via standard `PATH` resolution. | Arbitrary Python/Node/curl scripts opening raw TLS sockets directly to `198.51.100.176:6443` without calling `validate_outbound_url`. |
| Unintended `git push` or `git remote set-url` embedding PATs in `.git/config`. | Direct filesystem reads of `~/.kube/config`, `~/.ssh/`, `~/.gnupg/`, or `~/.config/glab-cli/` by processes running under the operator's host UID. |
| Unguarded subprocess/HTTP probes inside `bridge/telemetry_plugins.py` and secret leakage into `OMNIBUS_HARNESS_AUDIT_LOG`. | WSL2 host escape vectors (`/run/WSL` `cmd.exe` interop or `/mnt/c` drvfs mounts) when running unsandboxed shells. |

For the architectural evaluation and phased roadmap closing the OS/kernel-level bypass gaps (`KUBECONFIG` credential brokering, `bubblewrap`, and `AstralDrift/awl`), see **[Secure Agent Harness (`awl`) Research](AWL_SECURE_HARNESS_RESEARCH.md)**.

---

## 6. Local Zero-Network Verification

Run the hermetic canary verification suite offline at any time (binds `_RecordingCanaryHTTPServer` on `127.0.0.1:<ephemeral_port>` and asserts `0` TCP `accept()` connections on every blocked vector):

```bash
env -u PYTHONPATH \
  OMNIBUS_RAMCACHE_DIR=/tmp/ramcache-wave4-t4 \
  OMNIBUS_HOME=/tmp/omnibus-home-wave4-t4 \
  python3 -m unittest tests/test_harness_guard.py -v
```
