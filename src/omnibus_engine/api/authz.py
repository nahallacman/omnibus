# SPDX-License-Identifier: Apache-2.0
"""Server-side RBAC and IdP-group-to-MLS-clearance authorization policy."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import stat
from typing import Any, Mapping

from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.security.path_and_dlp_guards import is_junction_path_compat, reject_unc_or_device_path

_MAX_AUTHZ_POLICY_BYTES = 64 * 1024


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
        mode = str(auth_result.get("mode") or "").strip().lower()
        # Fail closed unconditionally unless authentication succeeded with an explicit boolean True.
        if auth_result.get("authenticated") is not True:
            return {
                "authenticated": False,
                "mode": mode or "anonymous",
                "subject": "anonymous",
                "groups": [],
                "clearance": SecurityLabel(0, frozenset()),
                "is_writer": False,
            }

        subject = str(auth_result.get("subject") or "anonymous")
        raw_groups = auth_result.get("groups")
        # Reject string/bytes or non-sequence groups so character iteration can never spoof group membership.
        if raw_groups is None:
            groups: list[str] = []
        elif isinstance(raw_groups, (str, bytes)) or not isinstance(raw_groups, (list, tuple, set, frozenset)):
            raise ValueError("Authentication 'groups' claim must be a sequence or set of strings.")
        else:
            groups = sorted({g.strip() for g in raw_groups if isinstance(g, str) and g.strip()})
        groups_lower = {g.lower() for g in groups}

        if mode in {"", "anonymous"}:
            return {
                "authenticated": True,
                "mode": mode or "anonymous",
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
        policy_by_lower: dict[str, SecurityLabel] = {}
        for k, v in self.group_clearances.items():
            low_k = k.strip().lower()
            if not low_k:
                continue
            # Lattice-join case-colliding group keys instead of silently overwriting earlier entries.
            policy_by_lower[low_k] = policy_by_lower[low_k].join(v) if low_k in policy_by_lower else v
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
        if not isinstance(raw, Mapping):
            raise ValueError("AuthzPolicy config must be a mapping.")

        if "group_clearances" in raw:
            raw_groups = raw["group_clearances"]
        elif "groups" in raw:
            raw_groups = raw["groups"]
        else:
            raw_groups = {}
        if raw_groups is None:
            raw_groups = {}
        if not isinstance(raw_groups, Mapping):
            raise ValueError("AuthzPolicy 'group_clearances' must be a mapping of group -> SecurityLabel dict.")
        group_clearances: dict[str, SecurityLabel] = {}
        key_by_lower: dict[str, str] = {}
        for grp, spec in raw_groups.items():
            if not isinstance(grp, str) or not grp.strip():
                raise ValueError("AuthzPolicy 'group_clearances' keys must be non-empty strings.")
            if not isinstance(spec, Mapping):
                raise ValueError(f"AuthzPolicy group_clearances['{grp}'] must be a mapping.")
            lbl = SecurityLabel.from_dict(dict(spec))
            cleaned_grp = grp.strip()
            low_grp = cleaned_grp.lower()
            # Lattice-join case-colliding keys instead of silently overwriting earlier entries.
            if low_grp in key_by_lower:
                canon = key_by_lower[low_grp]
                group_clearances[canon] = group_clearances[canon].join(lbl)
            else:
                key_by_lower[low_grp] = cleaned_grp
                group_clearances[cleaned_grp] = lbl

        if "writer_groups" in raw and raw["writer_groups"] is not None:
            raw_writers = raw["writer_groups"]
            if isinstance(raw_writers, (str, bytes)) or not isinstance(raw_writers, (list, tuple, set, frozenset)):
                raise ValueError("AuthzPolicy 'writer_groups' must be a sequence or set of strings.")
            parsed_writers: list[str] = []
            for item in raw_writers:
                if not isinstance(item, str):
                    raise ValueError("AuthzPolicy 'writer_groups' elements must be strings.")
                if item.strip():
                    parsed_writers.append(item.strip())
            writers = frozenset(parsed_writers)
        else:
            writers = frozenset({"admin", "platform-writers"})

        def _parse_label_field(field_name: str, default: SecurityLabel) -> SecurityLabel:
            if field_name not in raw or raw[field_name] is None:
                return default
            val = raw[field_name]
            if not isinstance(val, Mapping):
                raise ValueError(f"AuthzPolicy '{field_name}' must be a SecurityLabel mapping.")
            return SecurityLabel.from_dict(dict(val))

        def _parse_bool_field(field_name: str, default: bool) -> bool:
            if field_name not in raw or raw[field_name] is None:
                return default
            val = raw[field_name]
            if not isinstance(val, bool):
                raise ValueError(f"AuthzPolicy '{field_name}' must be a boolean.")
            return val

        return cls(
            group_clearances=group_clearances,
            writer_groups=writers,
            default_clearance=_parse_label_field("default_clearance", SecurityLabel(0, frozenset())),
            static_token_clearance=_parse_label_field("static_token_clearance", SecurityLabel(30, frozenset())),
            static_token_writer=_parse_bool_field("static_token_writer", True),
            anonymous_clearance=_parse_label_field("anonymous_clearance", SecurityLabel(0, frozenset())),
            anonymous_writer=_parse_bool_field("anonymous_writer", False),
        )


def _assert_no_symlink_or_junction(path: Path) -> None:
    """Refuse symlinks or NTFS junctions on ``path`` itself or any ancestor directory."""
    cur = path
    seen: set[str] = set()
    while True:
        key = str(cur)
        if key in seen:
            break
        seen.add(key)
        if cur.is_symlink() or is_junction_path_compat(cur):
            raise ValueError(f"Refused symlink or junction in OMNIBUS_AUTHZ_POLICY_FILE path: '{cur.name}'.")
        if cur.parent == cur:
            break
        cur = cur.parent


def load_authz_policy_from_env(env: Mapping[str, str] | None = None) -> AuthzPolicy:
    """Load server-side authz policy from ``OMNIBUS_AUTHZ_POLICY_FILE`` or ``OMNIBUS_AUTHZ_POLICY_JSON``."""
    source = os.environ if env is None else env
    raw_path = str(source.get("OMNIBUS_AUTHZ_POLICY_FILE") or source.get("OMNIBUS_CENTRAL_POLICY_FILE") or "").strip()
    if raw_path:
        reject_unc_or_device_path(raw_path)
        path = Path(raw_path)
        _assert_no_symlink_or_junction(path)
        try:
            st = os.lstat(path)
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"Configured OMNIBUS_AUTHZ_POLICY_FILE not found: {path}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refused symlink OMNIBUS_AUTHZ_POLICY_FILE: {path}")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Configured OMNIBUS_AUTHZ_POLICY_FILE must be a regular file: {path}")
        if st.st_size > _MAX_AUTHZ_POLICY_BYTES:
            raise ValueError(
                f"Configured OMNIBUS_AUTHZ_POLICY_FILE exceeds {_MAX_AUTHZ_POLICY_BYTES} byte limit ({st.st_size} bytes)."
            )
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as fh:
            f_st = os.fstat(fh.fileno())
            if not stat.S_ISREG(f_st.st_mode):
                raise ValueError(f"Configured OMNIBUS_AUTHZ_POLICY_FILE descriptor must be a regular file: {path}")
            raw_bytes = fh.read(_MAX_AUTHZ_POLICY_BYTES + 1)
        if len(raw_bytes) > _MAX_AUTHZ_POLICY_BYTES:
            raise ValueError(
                f"Configured OMNIBUS_AUTHZ_POLICY_FILE exceeds {_MAX_AUTHZ_POLICY_BYTES} byte limit."
            )
        doc = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(doc, dict):
            raise ValueError(f"Authz policy file must be a JSON object: {path}")
        return AuthzPolicy.from_dict(doc)
    raw_json = str(source.get("OMNIBUS_AUTHZ_POLICY_JSON") or "").strip()
    if raw_json:
        if len(raw_json.encode("utf-8")) > _MAX_AUTHZ_POLICY_BYTES:
            raise ValueError(
                f"Configured OMNIBUS_AUTHZ_POLICY_JSON exceeds {_MAX_AUTHZ_POLICY_BYTES} byte limit."
            )
        doc = json.loads(raw_json)
        if not isinstance(doc, dict):
            raise ValueError("Configured OMNIBUS_AUTHZ_POLICY_JSON must be a JSON object.")
        return AuthzPolicy.from_dict(doc)
    return AuthzPolicy()
