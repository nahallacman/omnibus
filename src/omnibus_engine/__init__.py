# SPDX-License-Identifier: Apache-2.0
"""Omnibus v2 Core Engine & State Plane (``omnibus_engine``)."""

from __future__ import annotations

from omnibus_engine.kg.graph import KnowledgeGraph, build_ecosystem_knowledge_graph
from omnibus_engine.platform.adapter import (
    PlatformAdapter,
    PosixPlatformAdapter,
    WindowsPlatformAdapter,
    get_platform_adapter,
    platform_adapter_override,
)
from omnibus_engine.security.mls_lattice import (
    AccessLease,
    ClassificationPolicyRegistry,
    SecurityLabel,
)
from omnibus_engine.store.factory import OMNIBUS_ROOT, DATA_DIR, create_store
from omnibus_engine.store.postgres_store import PostgresStore
from omnibus_engine.store.protocol import OmnibusStateStore
from omnibus_engine.store.sqlite_store import SQLiteStore

__version__ = "2.0.0"

__all__ = [
    "AccessLease",
    "OMNIBUS_ROOT",
    "OmnibusStateStore",
    "ClassificationPolicyRegistry",
    "DATA_DIR",
    "KnowledgeGraph",
    "PlatformAdapter",
    "PosixPlatformAdapter",
    "PostgresStore",
    "SQLiteStore",
    "SecurityLabel",
    "WindowsPlatformAdapter",
    "__version__",
    "build_ecosystem_knowledge_graph",
    "create_store",
    "get_platform_adapter",
    "platform_adapter_override",
]
