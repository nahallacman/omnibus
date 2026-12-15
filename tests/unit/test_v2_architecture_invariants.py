# SPDX-License-Identifier: Apache-2.0
"""Architectural invariants, multi-replica concurrency, Backstage YAML, and air-gap tests."""

from __future__ import annotations

import ast
import importlib.util
import json
from pathlib import Path
import socket
import tempfile
import unittest

import yaml
try:
    from meshworks.airgap import AirGapViolationError, enforce_airgap_socket_trap
    _HAS_MESHWORKS = True
except ImportError:
    AirGapViolationError = PermissionError  # type: ignore[assignment,misc]
    enforce_airgap_socket_trap = None  # type: ignore[assignment]
    _HAS_MESHWORKS = False

from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.kg.backstage_export import (
    BACKSTAGE_API_VERSION,
    dump_backstage_yaml,
    export_backstage_entities,
)
from omnibus_engine.store.postgres_store import PostgresStore
from omnibus_engine.store.sqlite_store import SQLiteStore

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_PKG = REPO_ROOT / "src" / "omnibus_engine"


class _FakePostgresCursor:
    def __init__(self, log: list[tuple[str, tuple[object, ...]]]) -> None:
        self.log = log
        self.rowcount = 1
        self._last_sql = ""

    def execute(self, sql: str, params: tuple[object, ...] = ()) -> None:
        self._last_sql = sql.strip()
        self.log.append((self._last_sql, tuple(params)))

    def fetchone(self) -> tuple[object, ...] | None:
        upper = self._last_sql.upper()
        if "PG_TRY_ADVISORY_LOCK" in upper or "PG_ADVISORY_UNLOCK" in upper:
            return (True,)
        if "SELECT VALUE FROM SEQUENCES" in upper:
            return (41,)
        if "RETURNING SEQ" in upper:
            return (7,)
        if "COUNT(*)" in upper:
            return (1, 1000.0)
        return (0,)

    def fetchall(self) -> list[tuple[object, ...]]:
        return []

    def close(self) -> None:
        return None


class _FakePostgresConnection:
    def __init__(self) -> None:
        self.log: list[tuple[str, tuple[object, ...]]] = []
        self.commits = 0
        self.rollbacks = 0
        self.closed = False

    def cursor(self) -> _FakePostgresCursor:
        return _FakePostgresCursor(self.log)

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1

    def close(self) -> None:
        self.closed = True


class V2ArchitectureInvariantsTest(unittest.TestCase):
    def test_single_src_root_and_no_legacy_sprawl(self) -> None:
        self.assertTrue((SRC_PKG / "__init__.py").is_file())
        for legacy in ("omnibus_engine", "engine", "bridge", "tooling", "plugins/herdr-neon-cockpit"):
            self.assertFalse((REPO_ROOT / legacy).exists(), f"Legacy path must be deleted: {legacy}")

    def test_every_module_under_700_loc_and_spdx_header(self) -> None:
        py_files = sorted(SRC_PKG.rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 35)
        for path in py_files:
            text = path.read_text(encoding="utf-8")
            loc = len(text.splitlines())
            self.assertLessEqual(loc, 700, f"{path} exceeds 700 LOC cap ({loc})")
            self.assertTrue(text.startswith("# SPDX-License-Identifier: Apache-2.0"), f"Missing SPDX in {path}")

    def test_zero_os_name_or_sys_platform_outside_adapter(self) -> None:
        adapter_path = (SRC_PKG / "platform" / "adapter.py").resolve()
        for path in sorted(SRC_PKG.rglob("*.py")):
            if path.resolve() == adapter_path:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    if (node.value.id == "os" and node.attr == "name") or (
                        node.value.id == "sys" and node.attr == "platform"
                    ):
                        self.fail(f"Forbidden {node.value.id}.{node.attr} in {path}")

    def test_zero_zombie_tier_names_and_v2_cast_models(self) -> None:
        zombies = ("sub_hydrogen", "hydrogen_local", "hydrogen_cast")
        for path in sorted(SRC_PKG.rglob("*.py")):
            low = path.read_text(encoding="utf-8").lower()
            for token in zombies:
                self.assertNotIn(token, low, f"Zombie token '{token}' found in {path}")

        cfg_path = REPO_ROOT / "config" / "cast-models.json"
        cfg_text = cfg_path.read_text(encoding="utf-8")
        for token in zombies:
            self.assertNotIn(token, cfg_text.lower())
        cfg = json.loads(cfg_text)
        self.assertEqual(cfg["default_tier"], "small_local")
        self.assertEqual(cfg["tiers"]["hydrogen"]["rank"], 85)
        self.assertEqual(cfg["tiers"]["hydrogen"]["model_name"], "gemini-4-hydrogen")
        self.assertEqual(cfg["tiers"]["hydrogen"]["network_zone_requirements"], "cloud_vertex")
        self.assertEqual(cfg["tiers"]["micro_local"]["rank"], 20)
        self.assertEqual(cfg["tiers"]["micro_local"]["model_name"], "llama3.2:1b")

    def test_multi_replica_store_sharing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "shared_omnibus.db"
            store_a = SQLiteStore(db_path)
            store_b = SQLiteStore(db_path)
            try:
                replica_a = OmnibusAPIService(store_a, replica_id="pod-a")
                replica_b = OmnibusAPIService(store_b, replica_id="pod-b")

                # 1. KG mutation on replica A is visible immediately on replica B.
                replica_a.central_upsert_node(
                    {"id": "svc:payments", "label": "Payments API", "kind": "service", "status": "healthy"},
                    tier="company",
                )
                graph_b = replica_b.opscryer_graph()
                self.assertEqual(graph_b["node_count"], 1)
                self.assertEqual(graph_b["nodes"][0]["id"], "svc:payments")

                # 2. Dynamic events emitted on replica A advance sequence visible on replica B.
                ev_a = replica_a.record_dynamic_event({"event_type": "deploy_started", "service": "payments"})
                events_b = replica_b.list_dynamic_events(since_sequence=0)
                self.assertGreaterEqual(events_b["count"], 2)
                self.assertTrue(any(e.get("sequence") == ev_a["sequence"] for e in events_b["events"]))

                # 3. Telemetry refresh on replica A populates shared snapshot cache hit on replica B.
                ref_a = replica_a.refresh_telemetry(ttl_seconds=300.0, now_epoch=1000.0)
                self.assertEqual(ref_a["status"], "refreshed")
                ref_b = replica_b.refresh_telemetry(ttl_seconds=300.0, now_epoch=1050.0)
                self.assertEqual(ref_b["status"], "cache_hit")
                self.assertEqual(ref_b["snapshot"]["collected_by_replica"], "pod-a")

                # 4. Sliding-window rate limit bucket is enforced atomically across both replicas.
                r1 = replica_a.check_delegated_rate_limit("user:alice", limit=2, window_sec=60.0, now_epoch=2000.0)
                r2 = replica_b.check_delegated_rate_limit("user:alice", limit=2, window_sec=60.0, now_epoch=2001.0)
                r3 = replica_a.check_delegated_rate_limit("user:alice", limit=2, window_sec=60.0, now_epoch=2002.0)
                self.assertTrue(r1["allowed"])
                self.assertTrue(r2["allowed"])
                self.assertFalse(r3["allowed"])
                self.assertGreater(r3["retry_after_seconds"], 0.0)
            finally:
                store_a.close()
                store_b.close()

    def test_postgres_store_sql_contracts(self) -> None:
        fake_conn = _FakePostgresConnection()
        store = PostgresStore("postgresql://" + "omnibus:test" + "@localhost:5432/omnibus", connection_factory=lambda _dsn: fake_conn)
        try:
            store.save_task({"id": "t-1", "title": "Scale Brain"})
            seq = store.bump_sequence(scope="kg")
            self.assertEqual(seq, 42)
            self.assertTrue(store.try_acquire_refresh_lock("refresh:telemetry", owner_id="pod-a"))
            self.assertTrue(store.release_refresh_lock("refresh:telemetry", owner_id="pod-a"))
            ev = store.append_dynamic_event({"event_type": "ping"})
            self.assertEqual(ev["sequence"], 7)
            allowed, remaining, _ = store.check_rate_limit("user:bob", limit=5, window_sec=60.0, now_epoch=1005.0)
            self.assertTrue(allowed)
            self.assertEqual(remaining, 3)

            all_sql = "\n".join(sql.upper() for sql, _ in fake_conn.log)
            self.assertIn("ON CONFLICT (ID) DO UPDATE", all_sql)
            self.assertIn("FOR UPDATE", all_sql)
            self.assertIn("PG_TRY_ADVISORY_LOCK(HASHTEXT(%S))", all_sql)
            self.assertIn("PG_ADVISORY_UNLOCK(HASHTEXT(%S))", all_sql)
            self.assertIn("PG_ADVISORY_XACT_LOCK(HASHTEXT(%S))", all_sql)
            self.assertIn("CREATE TABLE IF NOT EXISTS DYNAMIC_EVENTS", all_sql)
            self.assertIn("CREATE TABLE IF NOT EXISTS TELEMETRY_SNAPSHOTS", all_sql)
            self.assertIn("CREATE TABLE IF NOT EXISTS RATE_LIMITS", all_sql)
        finally:
            store.close()
            self.assertTrue(fake_conn.closed)

    def test_backstage_json_and_pyyaml_export_parity(self) -> None:
        graph = {
            "nodes": [
                {"id": "svc:orders", "label": "Orders Service", "kind": "service", "tags": ["Core", "Payments"]},
                {"id": "db:orders-pg", "label": "Orders DB", "kind": "database"},
                {"id": "api:orders-v1", "label": "Orders OpenAPI", "kind": "api"},
            ],
            "edges": [
                {"source": "svc:orders", "target": "db:orders-pg", "relation": "depends_on"},
                {"source": "svc:orders", "target": "api:orders-v1", "relation": "provides"},
            ],
        }
        entities_json = export_backstage_entities(graph, namespace="prod")
        yaml_text = dump_backstage_yaml(graph, namespace="prod")
        entities_yaml = list(yaml.safe_load_all(yaml_text))

        self.assertEqual(entities_json, entities_yaml)
        self.assertEqual(len(entities_json), 3)
        for ent in entities_json:
            self.assertEqual(ent["apiVersion"], BACKSTAGE_API_VERSION)
            self.assertEqual(ent["metadata"]["annotations"]["omnibus-engine/ai-invoked"], "false")

        orders_comp = next(e for e in entities_json if e["metadata"]["name"] == "svc-orders")
        self.assertEqual(orders_comp["kind"], "Component")
        self.assertIn("resource:prod/db-orders-pg", orders_comp["spec"]["dependsOn"])
        self.assertIn("api:prod/api-orders-v1", orders_comp["spec"]["providesApis"])

    def test_airgap_socket_trap_blocks_external_network(self) -> None:
        if _HAS_MESHWORKS and enforce_airgap_socket_trap is not None:
            trap = enforce_airgap_socket_trap()
        else:
            spec = importlib.util.spec_from_file_location("ci_verify_trap", REPO_ROOT / "scripts" / "ci_verify.py")
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            trap = mod._fallback_airgap_socket_trap()
        with trap:
            with self.assertRaises(AirGapViolationError):
                socket.create_connection(("example.com", 443), timeout=1)


if __name__ == "__main__":
    unittest.main()
