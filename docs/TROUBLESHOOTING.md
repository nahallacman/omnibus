<!-- SPDX-License-Identifier: Apache-2.0 -->
# Omnibus — Battle-Tested Troubleshooting Playbook

Operator runbook mapping real workstation, WSL2, Backstage 2.0, GitLab, and Production Cluster cluster failure modes directly to their root cause and single-command verification/fix.

---

## 1. Master Symptom → Root Cause → 1-Command Fix Matrix

| Symptom | Root Cause | 1-Command Verification & Fix |
|---|---|---|
| **`curl` / `git` / `glab` to GitLab (`198.51.100.186`), Harbor (`198.51.100.150`), or Production Cluster (`198.51.100.176`) hangs or times out while VPN is connected** | A local Docker bridge network auto-allocated `172.24.0.0/16`, hijacking Linux kernel routing for the organization's `198.51.100.0/24` corporate CIDR (or pure-Go DNS failed against WSL2 `10.255.255.254:53`). | `ip route get 198.51.100.186 && docker network prune -f` *(pin local Compose bridges to `172.30.44.0/24`; prefix Go CLIs with `GODEBUG=netdns=cgo`)*. |
| **Subagent spawned via `hc` produces zero visible Herdr TUI tabs, or sandboxed agent fails calling `herdr` (`EPERM` / `ENOENT`)** | `~/.local/bin/hc` connects only to headless `herdr-core`; visible tabs require `/home/linuxbrew/.linuxbrew/bin/herdr` on `$HERDR_SOCKET_PATH` and `--add-dir /home/linuxbrew` when sandboxed. | `"/home/linuxbrew/.linuxbrew/bin/herdr" session list && "/home/linuxbrew/.linuxbrew/bin/herdr" tab list` *(spawn panes via `herdr tab create` + `--add-dir /home/linuxbrew`)*. |
| **Backstage 2.0 `/opscryer` shows *"Refused to display in a frame"* (`X-Frame-Options: DENY` or CSP error)** | OpsCryer fails closed to `X-Frame-Options: DENY` when `OPSCRYER_FRAME_ANCESTORS` is unset, omits the Backstage origin, or contains invalid syntax (`*`, trailing path `/`, `;`, or quotes). | `curl -sSI https://opscryer.example.invalid/ \| grep -iE 'content-security-policy\|x-frame-options'` *(set `OPSCRYER_FRAME_ANCESTORS="https://backstage.example.invalid"` or `"http://localhost:3000 http://127.0.0.1:3000"`)*. |
| **`git fetch` / `push` fails with `HTTP Basic: Access denied` or `[BRAIN-HARNESS-BLOCKED] exit=126` on `git remote set-url`** | `.git/config` contains a stale embedded PAT in the remote URL authority (`<scheme>://<user>:<pat>@<host>`) overriding `/usr/bin/glab auth git-credential` (and blocked by `GitAndEgressGuard`). | `git remote set-url origin https://gitlab.example.com/<group>/<repo>.git && GODEBUG=netdns=cgo git -c credential.helper= -c 'credential.helper=!/usr/bin/glab auth git-credential' fetch origin` |
| **Worktree unit tests import stale code from `~/dev/omnibus` or mutate live `data/*.json` / `/dev/shm/herdr_ramcache`** | Outer launcher shell exports `PYTHONPATH=~/dev/omnibus`, shadowing worktree packages, or `OMNIBUS_RAMCACHE_DIR` / `OMNIBUS_HOME` were left pointing at live workstation paths. | `env -u PYTHONPATH OMNIBUS_RAMCACHE_DIR=/tmp/ramcache-wt OMNIBUS_HOME=/tmp/omnibus-home-wt python3 -m unittest discover -s tests -p "test_*.py"` |
| **`agy` aborts with `UNAUTHENTICATED` / expired OAuth token even though `application_default_credentials.json` exists** | Vertex AI ADC refresh token expired or `quota_project_id` drifted from `your-gcp-project` (file-existence checks miss expired tokens). | `gcloud auth application-default login && gcloud auth application-default set-quota-project your-gcp-project && brain doctor` |
| **`git commit -S` fails with `gpg failed to sign the data` or `Inappropriate ioctl for device`** | `gpg-agent` passphrase cache timed out or `GPG_TTY` is unset in non-interactive subagent shell. | *(`GPG_TTY=$(tty) gpg --clearsign </dev/null >/dev/null && gpg-connect-agent 'keyinfo --list' /bye`)*. |
| **GitLab rejects upstream mirror push (mirrored repos) with `GitLab: Commit must be signed with a GPG key`** | Upstream GitHub commits are unsigned (`OpsCryer Contributors <noreply@github.com>`), while GitLab's pre-receive hook requires GPG signatures on every new commit SHA. | Replay commit with identical tree via `NEW_SHA=$(git commit-tree -S "HEAD^{tree}" -p origin/main -m "$(git log -1 --format=%B)") && git reset --hard "$NEW_SHA"` |
| **`kubectl` / `helm` / `git push` exits `126` with `[BRAIN-HARNESS-BLOCKED]`** | Active `harness/bin` shim blocked implicit `current-context`, non-allowed context (`prod-k8s-cluster`), mutating verb under `readonly`, or unauthorized `git push`. | Pass `--context k3d-local` (read-only), set `OMNIBUS_K8S_ALLOW_LOCAL_MUTATION=1` for local `k3d` deploys, or run `OMNIBUS_ALLOW_GIT_PUSH=1 git push` from human operator shell. |
| **Production Cluster pod admission denied by OPA Gatekeeper (`K8sPSP*` or `K8sBlockWildcardIngress`)** | Container spec lacks `runAsNonRoot: true`, non-zero `runAsUser`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, or Ingress sets wildcard host / missing TLS secret. | `helm template rel ./<chart> -f ./<chart>/values-prod.yaml \| kubeconform -strict -summary` *(mount `/tmp` `emptyDir`, set `runAsUser: 1000`, omit `Ingress.spec.tls`; see `cluster-gitops` admission policies)*. |
| **`test_skills_ingestion` fails with `skills drift == True` or `SKILL_NOT_FOUND`** | `skills/*/SKILL.md` changed without regenerating `data/skills-manifest.json` and rebuilding the Knowledge Graph (`.ai/errors.yaml`). | `python3 engine/cli.py skills drift --apply && python3 bridge/company_knowledge_graph.py` |

---

## 2. Deep-Dive Runbooks for High-Frequency Pitfalls

### 2.1 Docker `172.24.0.0/16` Subnet Hijack vs Corporate Network

the organization's core infrastructure lives inside `198.51.100.0/24` (`gitlab.example.com` = `198.51.100.186`, `registry.example.invalid` = `198.51.100.150`, `prod-k8s-cluster` API = `198.51.100.176`, Ingress VIP = `198.51.100.185`). Docker Engine's default bridge pool (`172.17.0.0/16`..`172.31.0.0/16`) allocates `172.24.0.0/16` on the 4th custom bridge network, blackholing corporate traffic locally.

```bash
# 1. Inspect which interface owns 198.51.100.186 (must NOT be br-* or docker0!)
ip route get 198.51.100.186

# 2. Identify & remove offending Docker bridge network
docker network ls --format '{{.Name}}' | xargs -r docker network inspect \
  --format '{{.Name}}: {{range .IPAM.Config}}{{.Subnet}}{{end}}' | grep '172\.20\.'
docker network rm <offending_network_name>

# 3. Always declare an explicit non-overlapping subnet (e.g. 172.30.44.0/24) in docker-compose.yml:
# networks:
#   demo-net:
#     ipam:
#       config:
#         - subnet: 172.30.44.0/24
```

### 2.2 `OPSCRYER_FRAME_ANCESTORS` CSP Framing Rules

OpsCryer validates `OPSCRYER_FRAME_ANCESTORS` strictly at startup and per-response:
- **Valid:** Space- or comma-separated `scheme://host[:port]` origins (`"https://backstage.example.invalid"` or `"http://localhost:3000 http://127.0.0.1:3000"`).
- **Rejected (fails closed to `X-Frame-Options: DENY`):** Wildcards (`*`, `https://*.example.com`), trailing slashes or paths (`https://host/opscryer`), credentials (`user@host`), quotes, or `;` CSP directive injection.

### 2.3 Single-Point GitLab Credential Helper (`/usr/bin/glab`)

Never store `glpat-*` tokens in `.git/config` or environment variables passed to subagents. Standardize any repository clone in one command:

```bash
git config --global credential.https://gitlab.example.com.helper ""
git config --global --add credential.https://gitlab.example.com.helper "!/usr/bin/glab auth git-credential"
GODEBUG=netdns=cgo /usr/bin/glab auth status --hostname gitlab.example.com
```

### 2.4 Topological `git commit-tree -S` for Signed Upstream Syncs

When mirroring clean upstream commits from `~/dev/{opscryer,meshworks}-clean` into GitLab (mirrored repos) without altering any tracked file or adding `.gitlab-ci.yml`:

```bash
# Unlock GPG agent in interactive terminal first
# Unlock GPG agent if commit signing is enabled

# Create a GPG-signed commit pointing to the exact upstream Git tree SHA
TREE_SHA="$(git rev-parse upstream/main^{tree})"
SIGNED_COMMIT="$(git commit-tree -S "$TREE_SHA" -p origin/main -m "feat(sync): sync upstream release v1.2.1")"
git update-ref HEAD "$SIGNED_COMMIT"

# Verify 0 byte diff against upstream tree and valid GPG signature
test "$(git rev-parse HEAD^{tree})" = "$TREE_SHA" && git verify-commit HEAD
```

---

## Related Documentation

- [Operator Guide](OPERATOR_GUIDE.md) — `omnibus` launcher, daily workflows, Herdr TUI dispatch, and Cluster GitOps flow.
- [Architecture Decisions (ADRs)](ARCHITECTURE_DECISIONS.md) — Architectural context behind these invariants.
- [Harness Security Reference](HARNESS_SECURITY_REFERENCE.md) — Exact `[BRAIN-HARNESS-BLOCKED]` exit `126` rules and override flags.
