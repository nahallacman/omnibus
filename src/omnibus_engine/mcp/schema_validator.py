# SPDX-License-Identifier: Apache-2.0
"""Centralized fail-closed JSON Schema validator for Omnibus MCP ``TOOL_DEFINITIONS[*].inputSchema``."""

from __future__ import annotations

import math
from typing import Any

from omnibus_engine.mcp.tool_schemas import TOOL_DEFINITIONS

_MAX_SCHEMA_DEPTH = 16

TOOL_INPUT_SCHEMAS: dict[str, dict[str, Any]] = {
    str(tool["name"]): dict(tool.get("inputSchema") or {})
    for tool in TOOL_DEFINITIONS
    if isinstance(tool, dict) and tool.get("name")
}


def _enum_contains(allowed: list[Any], value: Any) -> bool:
    """Compare enum membership without Python's bool-as-int equality quirk (True == 1, False == 0)."""
    val_is_bool = isinstance(value, bool)
    return any(isinstance(opt, bool) == val_is_bool and value == opt for opt in allowed)


def _validate_value(value: Any, prop_schema: dict[str, Any], *, path: str, depth: int = 0) -> None:
    """Validate a single non-None argument value recursively against its JSON Schema definition."""
    if depth > _MAX_SCHEMA_DEPTH:
        raise ValueError(f"Parameter '{path}' exceeds maximum schema nesting depth ({_MAX_SCHEMA_DEPTH}).")

    expected_type = prop_schema.get("type")
    if expected_type == "boolean":
        if not isinstance(value, bool):
            raise ValueError(f"Parameter '{path}' must be a boolean, got {type(value).__name__}.")
    elif expected_type == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"Parameter '{path}' must be an integer, got {type(value).__name__}.")
        if "minimum" in prop_schema and value < prop_schema["minimum"]:
            raise ValueError(f"Parameter '{path}' must be >= {prop_schema['minimum']}, got {value}.")
        if "maximum" in prop_schema and value > prop_schema["maximum"]:
            raise ValueError(f"Parameter '{path}' must be <= {prop_schema['maximum']}, got {value}.")
    elif expected_type == "number":
        # Reject booleans, non-numeric types, and non-finite floats (NaN/Inf).
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
            raise ValueError(f"Parameter '{path}' must be a finite number, got {type(value).__name__}.")
        num_val = float(value)
        if "minimum" in prop_schema and num_val < float(prop_schema["minimum"]):
            raise ValueError(f"Parameter '{path}' must be >= {prop_schema['minimum']}, got {value}.")
        if "maximum" in prop_schema and num_val > float(prop_schema["maximum"]):
            raise ValueError(f"Parameter '{path}' must be <= {prop_schema['maximum']}, got {value}.")
    elif expected_type == "string":
        if not isinstance(value, str):
            raise ValueError(f"Parameter '{path}' must be a string, got {type(value).__name__}.")
        if "minLength" in prop_schema and len(value) < int(prop_schema["minLength"]):
            raise ValueError(f"Parameter '{path}' length must be >= {prop_schema['minLength']}.")
        if "maxLength" in prop_schema and len(value) > int(prop_schema["maxLength"]):
            raise ValueError(f"Parameter '{path}' length must be <= {prop_schema['maxLength']}.")
    elif expected_type == "array":
        if not isinstance(value, list):
            raise ValueError(f"Parameter '{path}' must be an array, got {type(value).__name__}.")
        item_schema = prop_schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                _validate_value(item, item_schema, path=f"{path}[{idx}]", depth=depth + 1)
    elif expected_type == "object":
        if not isinstance(value, dict):
            raise ValueError(f"Parameter '{path}' must be an object, got {type(value).__name__}.")
        nested_props = prop_schema.get("properties")
        if isinstance(nested_props, dict):
            _validate_object_schema(value, prop_schema, scope=path, depth=depth + 1)

    allowed_enum = prop_schema.get("enum")
    if isinstance(allowed_enum, list) and not _enum_contains(allowed_enum, value):
        raise ValueError(f"Parameter '{path}' must be one of {allowed_enum!r}, got {value!r}.")


def _validate_object_schema(
    arguments: dict[str, Any],
    schema: dict[str, Any],
    *,
    scope: str,
    tool_name: str | None = None,
    depth: int = 0,
) -> None:
    """Validate an object dict against ``properties``, ``required``, and ``additionalProperties``."""
    props = schema.get("properties")
    prop_map = props if isinstance(props, dict) else {}
    allow_additional = bool(schema.get("additionalProperties", False))

    if not allow_additional:
        unknown = sorted(str(k) for k in arguments if k not in prop_map)
        if unknown:
            # Preserve the explicit REPO_OUTSIDE_ALLOWLIST error contract when callers attempt allowed_repos over MCP.
            if tool_name == "omnibus_route_local" and "allowed_repos" in unknown:
                raise PermissionError(
                    "REPO_OUTSIDE_ALLOWLIST: Parameter 'allowed_repos' is forbidden over MCP; "
                    "only operator-configured OMNIBUS_ROUTER_ALLOWED_REPOS is permitted."
                )
            joined = ", ".join(repr(k) for k in unknown)
            raise ValueError(f"Unknown parameter(s) for {scope}: {joined}.")

    for req_key in schema.get("required") or []:
        if req_key not in arguments or arguments[req_key] is None:
            raise ValueError(f"Missing required parameter '{req_key}' for {scope}.")

    for key, value in arguments.items():
        if value is None:
            continue
        prop_schema = prop_map.get(key)
        if isinstance(prop_schema, dict):
            child_path = f"{scope}.{key}" if depth > 0 else str(key)
            _validate_value(value, prop_schema, path=child_path, depth=depth)


def validate_tool_arguments(tool_name: str, arguments: dict[str, Any]) -> None:
    """Validate MCP ``arguments`` strictly against ``TOOL_DEFINITIONS[*].inputSchema``."""
    schema = TOOL_INPUT_SCHEMAS.get(tool_name)
    if schema is None:
        return
    if not isinstance(arguments, dict):
        raise ValueError(f"Tool '{tool_name}' arguments must be a JSON object.")
    _validate_object_schema(arguments, schema, scope=f"tool '{tool_name}'", tool_name=tool_name, depth=0)


__all__ = ["TOOL_INPUT_SCHEMAS", "validate_tool_arguments"]
