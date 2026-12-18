# SPDX-License-Identifier: Apache-2.0
"""Runtime cluster, git, and outbound egress boundary guards for agent harnesses."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import socket
import subprocess
from typing import Any, Sequence
from urllib.parse import urlparse

from omnibus_engine.security.mls_lattice import is_forbidden_ssrf_ip, unwrap_ip_address
from omnibus_engine.store.factory import append_private_line

_FORBIDDEN_KUBECTL_VERBS = frozenset({
    "delete", "drain", "cordon", "uncordon", "taint", "replace", "patch", "exec",
    "apply", "create", "edit", "scale", "rollout", "label", "annotate", "set",
    "run", "cp", "attach", "debug", "port-forward", "proxy", "expose", "autoscale",
})
_FORBIDDEN_KUBECTL_RESOURCES = frozenset({
    "secret", "secrets", "sec",
    "cm", "configmap", "configmaps",
    "sa", "serviceaccount", "serviceaccounts",
    "clusterrolebinding", "clusterrolebindings",
})
_FORBIDDEN_HELM_VERBS = frozenset({"uninstall", "delete", "rollback", "install", "upgrade"})
_KUBECTL_VALUE_FLAGS = frozenset({
    "-n", "--namespace", "--context", "--kubeconfig", "-s", "--server", "--token",
    "--user", "--cluster", "--as", "--as-group", "--as-uid", "-o", "--output",
    "-l", "--selector", "--field-selector", "-f", "--filename", "-k", "--kustomize",
    "-c", "--container", "--tail", "--since", "--request-timeout", "--sort-by",
    "--certificate-authority", "--client-certificate", "--client-key", "--raw",
    "--template", "--timeout",
})
_HELM_VALUE_FLAGS = frozenset({
    "-n", "--namespace", "--kube-context", "--kubeconfig", "--kube-apiserver",
    "--kube-token", "--kube-as-user", "--kube-as-group", "--kube-ca-file",
    "-f", "--values", "--set", "--set-string", "--set-file", "--set-json",
    "-o", "--output", "--repo", "--version", "--timeout",
    "--registry-config", "--repository-cache", "--repository-config",
})
_SECRET_FLAG_PATTERNS = (
    re.compile(r"(--token=|--password=|--client-secret=|--api-key=|--secret=|--bearer=)(\S+)", re.IGNORECASE),
    re.compile(r"(https?://[^/\s:@]+:)([^/\s@]+)(@)", re.IGNORECASE),
)
_SAFE_ENV_EXACT_KEYS = frozenset({
    "PATH", "PATHEXT", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE",
    "NO_PROXY", "LANG", "LC_ALL", "PYTHONUTF8", "PYTHONPATH",
})
_SENSITIVE_ENV_SUBSTRINGS = (
    "SECRET", "TOKEN", "PASSWORD", "PASSWD", "KEY", "CREDENTIAL", "AUTH", "DSN", "DATABASE_URL", "PRIVATE",
)


class HarnessBoundaryError(PermissionError):
    """Raised when an agent harness command violates cluster, git, or egress boundaries."""


def redact_argv(argv: Sequence[str]) -> list[str]:
    """Redact credentials and bearer tokens from a command argument vector for audit logs."""
    redacted: list[str] = []
    mask_next = False
    for token in argv:
        text = str(token)
        if mask_next:
            redacted.append("<REDACTED>")
            mask_next = False
            continue
        lowered = text.lower()
        if lowered in {"--token", "--password", "--client-secret", "--api-key", "--secret", "--bearer", "-p"}:
            redacted.append(text)
            mask_next = True
            continue
        cleaned = text
        for pattern in _SECRET_FLAG_PATTERNS:
            cleaned = pattern.sub(lambda m: f"{m.group(1)}<REDACTED>{m.group(3) if m.lastindex == 3 else ''}", cleaned)
        redacted.append(cleaned)
    return redacted


@dataclass(frozen=True)
class ClusterBoundaryGuard:
    """Validates kubectl and helm invocations against allowed namespaces and safe verbs."""

    allowed_namespaces: frozenset[str] = field(default_factory=lambda: frozenset({"default", "dev", "staging"}))
    allow_mutations: bool = False
    allowed_contexts: frozenset[str] = field(default_factory=frozenset)

    def validate_kubectl(self, argv: Sequence[str]) -> dict[str, Any]:
        args = [str(a) for a in argv]
        if not args:
            raise HarnessBoundaryError("Empty kubectl invocation.")
        cmd_idx = 1 if Path(args[0]).name.lower() in {"kubectl", "kubectl.exe"} else 0
        rest = args[cmd_idx:]
        if not rest:
            raise HarnessBoundaryError("kubectl requires a subcommand.")

        verb = ""
        namespace: str | None = None
        context: str | None = None
        seen_namespaces: list[str] = []
        seen_contexts: list[str] = []
        positional_tokens: list[str] = []
        used_raw_flag = False
        idx = 0
        while idx < len(rest):
            tok = rest[idx]
            if tok == "--":
                tail = rest[idx + 1 :]
                positional_tokens.extend(tail)
                if not verb and tail:
                    verb = tail[0].lower()
                break
            if tok in {"-n", "--namespace"} and idx + 1 < len(rest):
                namespace = rest[idx + 1]
                seen_namespaces.append(namespace)
                idx += 2
                continue
            if tok.startswith("--namespace="):
                namespace = tok.split("=", 1)[1]
                seen_namespaces.append(namespace)
                idx += 1
                continue
            if tok.startswith("-n") and len(tok) > 2:
                # Handle attached short flag syntax such as -nkube-system or -n=kube-system.
                namespace = tok[3:] if tok.startswith("-n=") else tok[2:]
                seen_namespaces.append(namespace)
                idx += 1
                continue
            if tok == "--context" and idx + 1 < len(rest):
                context = rest[idx + 1]
                seen_contexts.append(context)
                idx += 2
                continue
            if tok.startswith("--context="):
                context = tok.split("=", 1)[1]
                seen_contexts.append(context)
                idx += 1
                continue
            if tok == "--raw" or tok.startswith("--raw="):
                used_raw_flag = True
                idx += 2 if tok == "--raw" and idx + 1 < len(rest) else 1
                continue
            if tok in _KUBECTL_VALUE_FLAGS and idx + 1 < len(rest):
                idx += 2
                continue
            if tok in {"-A", "--all-namespaces"} and not self.allow_mutations:
                # Allow read-only --all-namespaces only if explicitly inspecting safe resources below.
                idx += 1
                continue
            if not tok.startswith("-"):
                positional_tokens.append(tok)
                if not verb:
                    verb = tok.lower()
            idx += 1

        if used_raw_flag and not self.allow_mutations:
            raise HarnessBoundaryError("KUBECTL_RAW_API_DENIED: Raw API requests (--raw) are blocked in read-only harness.")

        for ctx in seen_contexts:
            # Enforce configured context allowlist on every explicit --context flag.
            if self.allowed_contexts and ctx and ctx not in self.allowed_contexts:
                raise HarnessBoundaryError(f"KUBECTL_CONTEXT_DENIED: Context '{ctx}' not in allowlist.")

        if verb in _FORBIDDEN_KUBECTL_VERBS and not self.allow_mutations:
            raise HarnessBoundaryError(f"KUBECTL_VERB_DENIED: Mutating verb '{verb}' blocked in read-only harness.")

        # Split comma-separated resources and strip /name and .group.version suffixes (e.g. pods,secrets.v1).
        resource_candidates: set[str] = set()
        for token in positional_tokens:
            for item in token.lower().split(","):
                head = item.strip().split("/", 1)[0]
                if head:
                    resource_candidates.add(head)
                    resource_candidates.add(head.split(".", 1)[0])
        blocked_res = resource_candidates & _FORBIDDEN_KUBECTL_RESOURCES
        if blocked_res:
            raise HarnessBoundaryError(f"KUBECTL_RESOURCE_DENIED: Access to {sorted(blocked_res)} is blocked.")

        for ns in seen_namespaces:
            if self.allowed_namespaces and ns not in self.allowed_namespaces:
                raise HarnessBoundaryError(
                    f"KUBECTL_NAMESPACE_DENIED: Namespace '{ns}' not in {sorted(self.allowed_namespaces)}."
                )

        return {"ok": True, "tool": "kubectl", "verb": verb, "namespace": namespace, "context": context}

    def validate_helm(self, argv: Sequence[str]) -> dict[str, Any]:
        args = [str(a) for a in argv]
        cmd_idx = 1 if args and Path(args[0]).name.lower() in {"helm", "helm.exe"} else 0
        rest = args[cmd_idx:]
        verb = ""
        namespace: str | None = None
        context: str | None = None
        seen_namespaces: list[str] = []
        seen_contexts: list[str] = []
        idx = 0
        while idx < len(rest):
            tok = rest[idx]
            if tok in {"-n", "--namespace"} and idx + 1 < len(rest):
                namespace = rest[idx + 1]
                seen_namespaces.append(namespace)
                idx += 2
                continue
            if tok.startswith("--namespace="):
                namespace = tok.split("=", 1)[1]
                seen_namespaces.append(namespace)
                idx += 1
                continue
            if tok.startswith("-n") and len(tok) > 2:
                namespace = tok[3:] if tok.startswith("-n=") else tok[2:]
                seen_namespaces.append(namespace)
                idx += 1
                continue
            if tok == "--kube-context" and idx + 1 < len(rest):
                context = rest[idx + 1]
                seen_contexts.append(context)
                idx += 2
                continue
            if tok.startswith("--kube-context="):
                context = tok.split("=", 1)[1]
                seen_contexts.append(context)
                idx += 1
                continue
            if tok in _HELM_VALUE_FLAGS and idx + 1 < len(rest):
                idx += 2
                continue
            if not tok.startswith("-") and not verb:
                verb = tok.lower()
            idx += 1

        for ctx in seen_contexts:
            # Enforce configured context allowlist on every explicit --kube-context flag.
            if self.allowed_contexts and ctx and ctx not in self.allowed_contexts:
                raise HarnessBoundaryError(f"HELM_CONTEXT_DENIED: Context '{ctx}' not in allowlist.")
        for ns in seen_namespaces:
            if self.allowed_namespaces and ns not in self.allowed_namespaces:
                raise HarnessBoundaryError(
                    f"HELM_NAMESPACE_DENIED: Namespace '{ns}' not in {sorted(self.allowed_namespaces)}."
                )
        if verb in _FORBIDDEN_HELM_VERBS and not self.allow_mutations:
            raise HarnessBoundaryError(f"HELM_VERB_DENIED: Destructive helm verb '{verb}' blocked.")
        return {"ok": True, "tool": "helm", "verb": verb, "namespace": namespace, "context": context}


@dataclass(frozen=True)
class GitAndEgressGuard:
    """Validates git operations and outbound HTTP/HTTPS URLs against policy."""

    protected_branches: frozenset[str] = field(default_factory=lambda: frozenset({"main", "master", "production"}))
    allowed_egress_hosts: frozenset[str] = field(default_factory=frozenset)
    allow_remote_push: bool = True
    allow_all_when_empty: bool = False
    allow_private_ips: bool = False
    resolve_dns: bool = True

    def validate_git(self, argv: Sequence[str]) -> dict[str, Any]:
        args = [str(a) for a in argv]
        cmd_idx = 1 if args and Path(args[0]).name.lower() in {"git", "git.exe"} else 0
        rest = args[cmd_idx:]
        lowered = [a.lower() for a in rest]

        # Block modifications to host-wide global or system git configuration files.
        if "config" in lowered and ("--global" in lowered or "--system" in lowered):
            raise HarnessBoundaryError("GIT_GLOBAL_CONFIG_DENIED: Harnesses may not modify global/system git config.")

        if "push" in lowered:
            if not self.allow_remote_push:
                raise HarnessBoundaryError("GIT_PUSH_DENIED: Remote git push disabled by harness policy.")
            push_idx = lowered.index("push")
            push_args = lowered[push_idx + 1 :]
            # Detect force-push flags (--force, --force-with-lease=..., --force-if-includes), --mirror/--all, and +refspecs.
            is_force = any(
                tok in {"-f", "--force", "--force-with-lease", "--force-if-includes", "--mirror", "--all"}
                or tok.startswith("--force-with-lease=")
                or (tok.startswith("+") and len(tok) > 1)
                for tok in push_args
            )
            protected_lower = {b.lower() for b in self.protected_branches}

            def _targets_protected(tok: str) -> bool:
                if tok.startswith("-"):
                    return False
                cleaned = tok.lstrip("+")
                dst = cleaned.split(":", 1)[1] if ":" in cleaned else cleaned
                if dst.startswith("refs/heads/"):
                    dst = dst[len("refs/heads/") :]
                return dst in protected_lower

            targets_protected = any(_targets_protected(tok) for tok in push_args)
            # Block force-pushes or direct pushes onto protected integration branches.
            if is_force or targets_protected:
                raise HarnessBoundaryError(
                    "GIT_PROTECTED_PUSH_DENIED: Force-push or direct push to protected branch is blocked."
                )

        for tok in rest:
            if "://" in tok and "@" in tok.split("://", 1)[1].split("/", 1)[0]:
                raise HarnessBoundaryError("GIT_CREDENTIAL_URL_DENIED: Embedded credentials in git URL are forbidden.")

        return {"ok": True, "tool": "git", "args": redact_argv(rest)}

    def validate_outbound_url(self, url: str) -> dict[str, Any]:
        parsed = urlparse(str(url or "").strip())
        if parsed.scheme not in {"http", "https"}:
            raise HarnessBoundaryError(f"EGRESS_SCHEME_DENIED: Unsupported URL scheme '{parsed.scheme}'.")
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            raise HarnessBoundaryError("EGRESS_HOST_MISSING: Outbound URL has no hostname.")
        if parsed.username or parsed.password:
            raise HarnessBoundaryError("EGRESS_CREDENTIALS_DENIED: Outbound URL must not embed userinfo credentials.")
        if is_forbidden_ssrf_ip(host) or host in {
            "metadata.google.internal",
            "metadata.goog",
            "metadata",
            "instance-data",
            "169.254.169.254",
            "100.100.100.200",
        }:
            raise HarnessBoundaryError(f"EGRESS_SSRF_BLOCKED: Host '{host}' is blocked by SSRF policy.")
        allowed_norm = {h.strip().lower().rstrip(".") for h in self.allowed_egress_hosts if h.strip()}
        if not allowed_norm and not self.allow_all_when_empty:
            raise HarnessBoundaryError(
                f"EGRESS_ALLOWLIST_EMPTY: Outbound host '{host}' blocked because allowed_egress_hosts is empty."
            )
        if allowed_norm and host not in allowed_norm:
            raise HarnessBoundaryError(f"EGRESS_HOST_DENIED: Host '{host}' is not in allowed egress hosts.")
        explicitly_allowlisted = host in allowed_norm
        literal_addr = unwrap_ip_address(host)
        if not self.allow_private_ips and not explicitly_allowlisted:
            if host == "localhost" or (
                literal_addr is not None
                and (literal_addr.is_private or literal_addr.is_loopback or literal_addr.is_reserved)
            ):
                raise HarnessBoundaryError(
                    f"EGRESS_PRIVATE_IP_BLOCKED: Host '{host}' targets a private, loopback, or reserved address."
                )
        if self.resolve_dns and literal_addr is None:
            try:
                infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            except (socket.gaierror, OSError):
                infos = []
            except RuntimeError as exc:
                if type(exc).__name__ == "AirGapViolationError":
                    infos = []
                else:
                    raise
            for info in infos:
                resolved_ip = str(info[4][0]) if info and len(info) >= 5 and info[4] else ""
                if not resolved_ip:
                    continue
                if is_forbidden_ssrf_ip(resolved_ip):
                    raise HarnessBoundaryError(
                        f"EGRESS_DNS_SSRF_BLOCKED: Host '{host}' resolved to forbidden SSRF IP '{resolved_ip}'."
                    )
                if not self.allow_private_ips and not explicitly_allowlisted:
                    resolved_addr = unwrap_ip_address(resolved_ip)
                    if resolved_addr is not None and (
                        resolved_addr.is_private or resolved_addr.is_loopback or resolved_addr.is_reserved
                    ):
                        raise HarnessBoundaryError(
                            f"EGRESS_DNS_PRIVATE_IP_BLOCKED: Host '{host}' resolved to private/loopback IP '{resolved_ip}'."
                        )
        return {"ok": True, "scheme": parsed.scheme, "host": host}


def resolve_harness_environment(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a sanitized subprocess environment stripping ambient secret tokens unless allowlisted."""
    source = dict(os.environ if base_env is None else base_env)
    sanitized: dict[str, str] = {}
    for key, val in source.items():
        upper = key.upper()
        if upper in _SAFE_ENV_EXACT_KEYS:
            sanitized[key] = val
            continue
        # Keep non-secret OMNIBUS_* config vars while stripping tokens, keys, passwords, and DSNs.
        if upper.startswith("OMNIBUS_") and not any(marker in upper for marker in _SENSITIVE_ENV_SUBSTRINGS):
            sanitized[key] = val
    return sanitized


def append_harness_audit_log(audit_path: Path, event: dict[str, Any]) -> Path:
    """Append a single NDJSON audit record with strict 0600 permissions and LF newline."""
    target = Path(audit_path)
    record = dict(event)
    record.setdefault("timestamp", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    line = json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
    return append_private_line(target, line)


def run_guarded_kubectl(
    argv: Sequence[str],
    *,
    guard: ClusterBoundaryGuard,
    audit_path: Path | None = None,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    """Validate a kubectl command via ``ClusterBoundaryGuard`` before executing it."""
    verdict = guard.validate_kubectl(argv)
    if audit_path is not None:
        append_harness_audit_log(audit_path, {"action": "kubectl", "verdict": verdict, "argv": redact_argv(argv)})
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=resolve_harness_environment(),
    )
