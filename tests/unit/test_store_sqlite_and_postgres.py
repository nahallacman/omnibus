# SPDX-License-Identifier: Apache-2.0
"""Unit tests for SQLiteStore, create_store factory, and Markdown dossier exports."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from omnibus_engine.store.factory import create_store, is_postgres_dsn
from omnibus_engine.store.markdown_export import export_all_markdown
from omnibus_engine.store.protocol import OmnibusStateStore
from omnibus_engine.store.sqlite_store import SQLiteStore


class StoreBackendTest(unittest.TestCase):
    def test_sqlite_store_protocol_and_crud(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = create_store(Path(tmp))
            try:
                self.assertIsInstance(store, SQLiteStore)
                self.assertIsInstance(store, OmnibusStateStore)

                t = store.save_task({"id": "t-100", "title": "Migrate to SQLite WAL", "project_id": "omnibus"})
                self.assertEqual(t["id"], "t-100")
                self.assertEqual(len(store.list_tasks(project_id="omnibus")), 1)
                self.assertTrue(store.delete_task("t-100"))
                self.assertIsNone(store.get_task("t-100"))

                store.save_task({"id": "t-101", "title": "Ship v2", "project_id": "omnibus", "priority": "high"})
                store.save_mr({"id": "mr-1", "title": "feat(v2): clean break", "source_branch": "refactor/v2"})
                store.upsert_project({"id": "omnibus", "name": "Omnibus"})
                store.record_run({"id": "run-1", "status": "completed", "tier": "small_local", "summary": "ok"})
                store.save_skills_manifest({"skills": [{"id": "s1", "name": "Skill 1"}]})
                self.assertEqual(len(store.get_skills()), 1)

                store.upsert_kg_node({"id": "svc:api", "kind": "service"}, tier="company")
                store.upsert_kg_node({"id": "db:main", "kind": "database"}, tier="company")
                store.add_kg_edge({"source": "svc:api", "target": "db:main", "relation": "uses"}, tier="company")
                self.assertEqual(len(store.get_kg_nodes(tier="company")), 2)
                self.assertEqual(len(store.list_kg_edges(tier="company")), 1)

                # Snapshot TTL expiry check.
                store.set_cached_snapshot("snap:1", {"val": 42}, ttl_seconds=10.0, now_epoch=500.0)
                self.assertEqual(store.get_cached_snapshot("snap:1", now_epoch=505.0), {"val": 42})
                self.assertIsNone(store.get_cached_snapshot("snap:1", now_epoch=515.0))

                # Single-flight lock exclusivity across owners.
                self.assertTrue(store.try_acquire_refresh_lock("lk:1", owner_id="pod-1", ttl_seconds=30.0, now_epoch=600.0))
                self.assertFalse(store.try_acquire_refresh_lock("lk:1", owner_id="pod-2", ttl_seconds=30.0, now_epoch=605.0))
                self.assertTrue(store.release_refresh_lock("lk:1", owner_id="pod-1"))
                self.assertTrue(store.try_acquire_refresh_lock("lk:1", owner_id="pod-2", ttl_seconds=30.0, now_epoch=606.0))

                # Markdown dossier export uses LF endings.
                docs_out = Path(tmp) / "dossiers"
                written = export_all_markdown(store, docs_out)
                for p in written.values():
                    raw = Path(p).read_bytes()
                    self.assertNotIn(b"\r\n", raw)
                    self.assertIn(b"# Brain", raw)
            finally:
                store.close()

    def test_static_sql_filters_and_busy_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStore(Path(tmp) / "omnibus.db", busy_timeout_ms=4321)
            try:
                timeout_row = store._connect().execute("PRAGMA busy_timeout").fetchone()
                self.assertEqual(timeout_row[0], 4321)
                store.save_task({"id": "t-a", "status": "open", "project_id": "p1"})
                store.save_task({"id": "t-b", "status": "done", "project_id": "p1"})
                store.save_task({"id": "t-c", "status": "open", "project_id": "p2"})
                self.assertEqual(len(store.list_tasks()), 3)
                self.assertEqual(len(store.list_tasks(status="open")), 2)
                self.assertEqual(len(store.list_tasks(project_id="p1")), 2)
                self.assertEqual([t["id"] for t in store.list_tasks(status="open", project_id="p1")], ["t-a"])
                store.save_mr({"id": "m-1", "state": "open", "project_id": "p1"})
                store.save_mr({"id": "m-2", "state": "merged", "project_id": "p2"})
                self.assertEqual([m["id"] for m in store.list_mrs(state="merged", project_id="p2")], ["m-2"])
                store.upsert_kg_node({"id": "n-1", "kind": "service"}, tier="company")
                store.upsert_kg_node({"id": "n-2", "kind": "database"}, tier="group")
                self.assertEqual([n["id"] for n in store.get_kg_nodes(tier="group", kind="database")], ["n-2"])
            finally:
                store.close()
        for store_file in (
            Path(__file__).resolve().parents[2] / "src" / "omnibus_engine" / "store" / "sqlite_store.py",
            Path(__file__).resolve().parents[2] / "src" / "omnibus_engine" / "store" / "postgres_store.py",
        ):
            self.assertNotIn(".execute(f", store_file.read_text(encoding="utf-8"))

    def test_postgres_dsn_detection(self) -> None:
        self.assertTrue(is_postgres_dsn("postgresql://" + "user:pass" + "@db.invalid:5432/omnibus"))
        self.assertTrue(is_postgres_dsn("postgres://db.invalid/omnibus"))
        self.assertFalse(is_postgres_dsn("/tmp/omnibus.db"))


if __name__ == "__main__":
    unittest.main()
