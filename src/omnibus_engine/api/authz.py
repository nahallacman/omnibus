# SPDX-License-Identifier: Apache-2.0
"""Server-side RBAC and IdP-group-to-MLS-clearance authorization policy."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
from typing import Any, Mapping

from omnibus_engine.security.mls_lattice import SecurityLabel


@dataclass(frozen=True)
class AuthzPolicy:
    """Maps verified IdP/K8s identity claims to MLS clearance and write permissions.

    Callers may never self-assert clearance or roles; all effective privileges derive
    strictly from server-side policy applied to verified authentication claims.
    """

    group_clearances: dict[str, SecurityLabel] = field(default_factory=dict)
    writer_groups: frozenset[str] = field(default_factory=lambda: frozenset({"admin", "platform-writers"}))
    default_clearance: SecurityLabel = field(default_factory=lambda: SecurityLabel(0, frozenset()))
    static_token_clearance: SecurityLabel = field(default_factory=lambda: SecurityLabel(30, frozenset()))
    static_token_writer: bool = True
    anonymous_clearance: SecurityLabel = field(default_factory=lambda: SecurityLabel(0, frozenset()))
    anonymous_writer: bool = False

    def resolve_identity(self, auth_result: Mapping[str, Any]) -> dict[str, Any]:
        """Compute authoritative subject, groups, MLS clearance, and writer flag."""
        mode = str(auth_result.get("mode") or "anonymous")
        # Fail closed unconditionally whenever authentication did not succeed.
        if not auth_result.get("authenticated"):
            return {
                "authenticated": False,
                "mode": mode,
                "subject": "anonymous",
                "groups": [],
                "clearance": SecurityLabel(0, frozenset()),
                "is_writer": False,
            }

        subject = str(auth_result.get("subject") or "anonymous")
        raw_groups = auth_result.get("groups") or []
        groups = sorted({str(g).strip() for g in raw_groups if str(g).strip()})
        groups_lower = {g.lower() for g in groups}

        if mode == "anonymous":
            return {
                "authenticated": True,
                "mode": mode,
                "subject": subject,
                "groups": groups,
                "clearance": self.anonymous_clearance,
                "is_writer": self.anonymous_writer,
            }

        if mode == "static_token":
            return {
                "authenticated": True,
                "mode": mode,
                "subject": subject,
                "groups": groups,
                "clearance": self.static_token_clearance,
                "is_writer": self.static_token_writer,
            }

        # Derive clearance strictly as the lattice join of server-configured IdP/K8s group mappings.
        effective = self.default_clearance
        policy_by_lower = {k.strip().lower(): v for k, v in self.group_clearances.items() if k.strip()}
        for grp in groups_lower:
            mapped = policy_by_lower.get(grp)
            if mapped is not None:
                effective = effective.join(mapped)

        writer_lower = {w.strip().lower() for w in self.writer_groups if w.strip()}
        is_writer = bool(groups_lower & writer_lower)

        return {
            "authenticated": True,
            "mode": mode,
            "subject": subject,
            "groups": groups,
            "clearance": effective,
            "is_writer": is_writer,
        }

    @staticmethod
    def clamp_clearance(
        verified: SecurityLabel,
        requested: SecurityLabel | None = None,
    ) -> SecurityLabel:
        """Clamp an optional caller-requested narrowing filter downward via lattice meet."""
        if requested is None:
            return verified
        return verified.meet(requested)

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "AuthzPolicy":
        raw_groups = raw.get("group_clearances") or raw.get("groups") or {}
        group_clearances: dict[str, SecurityLabel] = {}
        if isinstance(raw_groups, Mapping):
            for grp, spec in raw_groups.items():
                if isinstance(spec, Mapping):
                    group_clearances[str(grp)] = SecurityLabel.from_dict(dict(spec))

        raw_writers = raw.get("writer_groups")
        writers = (
            frozenset(str(w).strip() for w in raw_writers if str(w).strip())
            if isinstance(raw_writers, (list, tuple, set, frozenset))
            else frozenset({"admin", "platform-writers"})
        )
        default_lbl = (
            SecurityLabel.from_dict(dict(raw["default_clearance"]))
            if isinstance(raw.get("default_clearance"), Mapping)
            else SecurityLabel(0, frozenset())
        )
        static_lbl = (
            SecurityLabel.from_dict(dict(raw["static_token_clearance"]))
            if isinstance(raw.get("static_token_clearance"), Mapping)
            else SecurityLabel(30, frozenset())
        )
        static_writer = (
            bool(raw["static_token_writer"])
            if isinstance(raw.get("static_token_writer"), bool)
            else True
        )
        return cls(
            group_clearances=group_clearances,
            writer_groups=writers,
            default_clearance=default_lbl,
            static_token_clearance=static_lbl,
            static_token_writer=static_writer,
        )


def load_authz_policy_from_env(env: Mapping[str, str] | None = None) -> AuthzPolicy:
    """Load server-side authorization policy from ``OMNIBUS_AUTHZ_POLICY_FILE`` if configured."""
    source = os.environ if env is None else env
    raw_path = str(source.get("OMNIBUS_AUTHZ_POLICY_FILE") or source.get("OMNIBUS_CENTRAL_POLICY_FILE") or "").strip()
    if raw_path:
        path = Path(raw_path)
        if not path.is_file():
            raise FileNotFoundError(f"Configured OMNIBUS_AUTHZ_POLICY_FILE not found: {path}")
        doc = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            raise ValueError(f"Authz policy file must be a JSON object: {path}")
        return AuthzPolicy.from_dict(doc)
    return AuthzPolicy()
