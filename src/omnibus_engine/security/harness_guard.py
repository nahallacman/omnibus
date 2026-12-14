# SPDX-License-Identifier: Apache-2.0
"""Runtime cluster, git, and outbound egress boundary guards for agent harnesses."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Sequence
from urllib.parse import urlparse

from omnibus_engine.security.mls_lattice import is_forbidden_ssrf_ip

_FORBIDDEN_KUBECTL_VERBS = frozenset({"delete", "drain", "cordon", "taint", "replace", "patch", "exec"})
_FORBIDDEN_KUBECTL_RESOURCES = frozenset({"secret", "secrets", "clusterrolebinding", "clusterrolebindings"})
_FORBIDDEN_HELM_VERBS = frozenset({"uninstall", "delete", "rollback"})
_SECRET_FLAG_PATTERNS = (
    re.compile(r"(--token=|--password=|--client-secret=)(\S+)", re.IGNORECASE),
    re.compile(r"(https?://[^/\s:@]+:)([^/\s@]+)(@)", re.IGNORECASE),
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
        if lowered in {"--token", "--password", "--client-secret", "-p"}:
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
        idx = 0
        while idx < len(rest):
            tok = rest[idx]
            if tok in {"-n", "--namespace"} and idx + 1 < len(rest):
                namespace = rest[idx + 1]
                idx += 2
                continue
            if tok.startswith("--namespace="):
                namespace = tok.split("=", 1)[1]
                idx += 1
                continue
            if tok == "--context" and idx + 1 < len(rest):
                context = rest[idx + 1]
                idx += 2
                continue
            if tok.startswith("--context="):
                context = tok.split("=", 1)[1]
                idx += 1
                continue
            if tok in {"-A", "--all-namespaces"} and not self.allow_mutations:
                # Allow read-only --all-namespaces only if explicitly inspecting safe resources below.
                idx += 1
                continue
            if not tok.startswith("-") and not verb:
                verb = tok.lower()
            idx += 1

        if self.allowed_contexts and context and context not in self.allowed_contexts:
            raise HarnessBoundaryError(f"KUBECTL_CONTEXT_DENIED: Context '{context}' not in allowlist.")

        if verb in _FORBIDDEN_KUBECTL_VERBS and not self.allow_mutations:
            raise HarnessBoundaryError(f"KUBECTL_VERB_DENIED: Mutating verb '{verb}' blocked in read-only harness.")

        lowered_tokens = {t.lower().split("/")[0] for t in rest if not t.startswith("-")}
        blocked_res = lowered_tokens & _FORBIDDEN_KUBECTL_RESOURCES
        if blocked_res:
            raise HarnessBoundaryError(f"KUBECTL_RESOURCE_DENIED: Access to {sorted(blocked_res)} is blocked.")

        if namespace is not None and self.allowed_namespaces and namespace not in self.allowed_namespaces:
            raise HarnessBoundaryError(
                f"KUBECTL_NAMESPACE_DENIED: Namespace '{namespace}' not in {sorted(self.allowed_namespaces)}."
            )

        return {"ok": True, "tool": "kubectl", "verb": verb, "namespace": namespace, "context": context}

    def validate_helm(self, argv: Sequence[str]) -> dict[str, Any]:
        args = [str(a) for a in argv]
        cmd_idx = 1 if args and Path(args[0]).name.lower() in {"helm", "helm.exe"} else 0
        rest = args[cmd_idx:]
        verb = next((t.lower() for t in rest if not t.startswith("-")), "")
        if verb in _FORBIDDEN_HELM_VERBS and not self.allow_mutations:
            raise HarnessBoundaryError(f"HELM_VERB_DENIED: Destructive helm verb '{verb}' blocked.")
        return {"ok": True, "tool": "helm", "verb": verb}


@dataclass(frozen=True)
class GitAndEgressGuard:
    """Validates git operations and outbound HTTP/HTTPS URLs against policy."""

    protected_branches: frozenset[str] = field(default_factory=lambda: frozenset({"main", "master", "production"}))
    allowed_egress_hosts: frozenset[str] = field(default_factory=frozenset)
    allow_remote_push: bool = True

    def validate_git(self, argv: Sequence[str]) -> dict[str, Any]:
        args = [str(a) for a in argv]
        cmd_idx = 1 if args and Path(args[0]).name.lower() in {"git", "git.exe"} else 0
        rest = args[cmd_idx:]
        lowered = [a.lower() for a in rest]

        if "config" in lowered and ("--global" in lowered or "--system" in lowered):
            raise HarnessBoundaryError("GIT_GLOBAL_CONFIG_DENIED: Harnesses may not modify global/system git config.")

        if "push" in lowered:
            if not self.allow_remote_push:
                raise HarnessBoundaryError("GIT_PUSH_DENIED: Remote git push disabled by harness policy.")
            is_force = any(f in lowered for f in ("-f", "--force", "--force-with-lease"))
            targets_protected = any(
                b in lowered or any(tok.endswith(f":{b}") for tok in lowered) for b in self.protected_branches
            )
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
        host = (parsed.hostname or "").strip().lower()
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
        if self.allowed_egress_hosts and host not in self.allowed_egress_hosts:
            raise HarnessBoundaryError(f"EGRESS_HOST_DENIED: Host '{host}' is not in allowed egress hosts.")
        return {"ok": True, "scheme": parsed.scheme, "host": host}


def resolve_harness_environment(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a sanitized subprocess environment stripping ambient secret tokens unless allowlisted."""
    source = dict(os.environ if base_env is None else base_env)
    keep_prefixes = ("PATH", "PATHEXT", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE", "OMNIBUS_", "NO_PROXY")
    sanitized: dict[str, str] = {}
    for key, val in source.items():
        upper = key.upper()
        if upper.startswith(keep_prefixes) or upper in {"LANG", "LC_ALL", "PYTHONUTF8", "PYTHONPATH"}:
            sanitized[key] = val
    return sanitized


def append_harness_audit_log(audit_path: Path, event: dict[str, Any]) -> Path:
    """Append a single NDJSON audit record with strict LF newline."""
    target = Path(audit_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    record = dict(event)
    record.setdefault("timestamp", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    line = json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
    with open(target, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(line)
    return target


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
