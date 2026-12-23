# SPDX-License-Identifier: Apache-2.0
"""Unit tests for multi-level/multi-adapter knowledge writers, omnibus_ingest, and continuous sync."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from omnibus_engine.harvesters.continuous_sync import (
    compute_source_fingerprint,
    sync_sources_if_changed,
    watch_sources,
)
from omnibus_engine.harvesters.sources import register_source
from omnibus_engine.kg.curator import query_unified_knowledge
from omnibus_engine.kg.write_queue import list_queued_writes
from omnibus_engine.kg.writer_adapters import (
    KnowledgeWriterAdapter,
    WriteRequest,
    WriteResult,
    classify_knowledge_target,
    ingest_knowledge,
    list_writer_adapters,
    load_writer_registry,
)
from omnibus_engine.mcp.server import OmnibusMCPServer
from omnibus_engine.security.mls_lattice import SecurityLabel


def _isolated_env(home: Path) -> dict[str, str]:
    tiers = home / "tiers"
    for t in ("company", "group", "personal"):
        (tiers / f"{t}-skills").mkdir(parents=True, exist_ok=True)
    data = home / "data"
    data.mkdir(parents=True, exist_ok=True)
    return {
        "OMNIBUS_HOME": str(home),
        "OMNIBUS_TIERS_DIR": str(tiers),
        "OMNIBUS_DATA_DIR": str(data),
        "OMNIBUS_SOURCES_FILE": str(home / "sources.json"),
        "OMNIBUS_ALLOW_MCP_DIRECT_SHARED_WRITE": "",
    }


def _mcp_call(srv: OmnibusMCPServer, name: str, args: dict[str, object], req_id: int = 1) -> dict[str, object]:
    resp = srv.handle_request({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": args}})
    assert resp is not None
    return resp["result"]


class _DummyWriterAdapter(KnowledgeWriterAdapter):
    adapter_id = "dummy_custom"
    description = "Custom test writer adapter."
    supported_levels = ("personal",)

    def write(self, req: WriteRequest, *, home: Path | None = None, clearance: SecurityLabel | None = None, security_mode: str | None = None) -> WriteResult:
        del home, clearance, security_mode
        return WriteResult(ok=True, level=req.level, adapter=self.adapter_id, action="custom-write", location="custom", ids=[req.title])


class KnowledgeWritersAndContinuousSyncTest(unittest.TestCase):
    def test_registry_lists_five_builtin_adapters_and_accepts_custom(self) -> None:
        adapters = {a["adapter_id"] for a in list_writer_adapters(include_entry_points=False)}
        self.assertEqual(adapters, {"curated_kg", "markdown_docs", "obsidian_vault", "project_ai", "write_queue"})
        reg = load_writer_registry(include_entry_points=False)
        reg.register(_DummyWriterAdapter())
        res = ingest_knowledge(WriteRequest(title="Custom Item", level="personal", adapter="dummy_custom", auto_link=False), registry=reg)
        self.assertTrue(res["ok"])
        self.assertEqual(res["adapter"], "dummy_custom")
        self.assertEqual(res["action"], "custom-write")

    def test_classify_routes_across_all_five_levels_and_adapters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            vault = Path(tmp) / "vault"
            vault.mkdir(parents=True)
            ws = Path(tmp) / "repo"
            ws.mkdir(parents=True)
            with mock.patch.dict(os.environ, _isolated_env(home), clear=False):
                register_source(source_id="obs", source_type="obsidian_vault", config={"vault": str(vault)}, home=home)
                # personal structured entity -> curated_kg
                lvl, adp, _ = classify_knowledge_target(WriteRequest(title="Billing API", kind="service"), home=home)
                self.assertEqual((lvl, adp), ("personal", "curated_kg"))
                # personal observation -> curated_kg
                lvl, adp, _ = classify_knowledge_target(WriteRequest(title="TLS Error", symptom="timeout", resolution="trust ca"), home=home)
                self.assertEqual((lvl, adp), ("personal", "curated_kg"))
                # long personal note -> obsidian_vault
                lvl, adp, _ = classify_knowledge_target(WriteRequest(title="Cache Runbook", kind="runbook", content="x" * 240), home=home)
                self.assertEqual((lvl, adp), ("personal", "obsidian_vault"))
                # shared group / company -> write_queue
                self.assertEqual(classify_knowledge_target(WriteRequest(title="Team SLA", level="group"), home=home)[:2], ("group", "write_queue"))
                self.assertEqual(classify_knowledge_target(WriteRequest(title="Company baseline standard", content="Apply org-wide"), home=home)[:2], ("company", "write_queue"))
                # project and project_local -> project_ai
                self.assertEqual(classify_knowledge_target(WriteRequest(title="ADR 01 Storage", workspace=str(ws)), home=home)[:2], ("project", "project_ai"))
                self.assertEqual(classify_knowledge_target(WriteRequest(title="My local override note", workspace=str(ws)), home=home)[:2], ("project_local", "project_ai"))

    def test_curated_kg_personal_direct_and_shared_auto_queued_with_auto_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            with mock.patch.dict(os.environ, _isolated_env(home), clear=False):
                first = ingest_knowledge(
                    WriteRequest(title="Payments Gateway", kind="service", summary="Core payment gateway.", level="personal", auto_link=False),
                    home=home,
                )
                self.assertTrue(first["ok"])
                self.assertEqual(first["location"], "kg")
                obs = ingest_knowledge(
                    WriteRequest(
                        title="Payments Gateway",
                        id="service:payments-gateway",
                        symptom="502 during rollout",
                        resolution="Add graceful preStop drain.",
                        level="personal",
                    ),
                    home=home,
                )
                self.assertEqual(obs["action"], "observe")
                # Related entry auto-links to payments-gateway.
                second = ingest_knowledge(
                    WriteRequest(title="Payments Gateway Runbook", kind="service", summary="Ops guide for payments gateway.", level="personal", adapter="curated_kg"),
                    home=home,
                )
                self.assertIn("service:payments-gateway", second["linked_nodes"])
                # Shared group write must fail closed into write_queue (never direct write).
                shared = ingest_knowledge(
                    WriteRequest(title="Group Observability Baseline", level="group", adapter="curated_kg", summary="Shared SLO rule.", rationale="Standardize alerts"),
                    home=home,
                )
                self.assertEqual(shared["adapter"], "write_queue")
                self.assertEqual(shared["location"], "queue")
                self.assertTrue(shared["queue_id"])
                self.assertEqual(list_queued_writes(status="pending", tier="group", home=home)["pending_count"], 1)

    def test_obsidian_writer_frontmatter_redaction_harvest_and_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            vault = Path(tmp) / "vault"
            (vault / "Runbooks").mkdir(parents=True)
            with mock.patch.dict(os.environ, _isolated_env(home), clear=False):
                register_source(source_id="my-vault", source_type="obsidian_vault", config={"vault": str(vault)}, home=home)
                # Build synthetic token dynamically so scanners never confuse test data for a live key.
                fake_tok = "gh" + "p_" + "A" * 28
                res = ingest_knowledge(
                    WriteRequest(
                        title="Cert Rotation Guide",
                        kind="runbook",
                        domain="security",
                        content=f"Rotate internal TLS certs. Never commit {fake_tok}.",
                        tags=("tls", "ops"),
                        links=("Ingress",),
                        vault=str(vault),
                        auto_link=False,
                    ),
                    home=home,
                )
                self.assertTrue(res["ok"])
                self.assertEqual(res["adapter"], "obsidian_vault")
                self.assertTrue(res["synced"])
                note_path = Path(res["path"])
                self.assertTrue(note_path.is_file())
                self.assertEqual(note_path.parent.name, "Runbooks")
                raw = note_path.read_text(encoding="utf-8")
                self.assertNotIn("\r\n", raw)
                self.assertNotIn(fake_tok, raw)
                self.assertIn("[[Ingress]]", raw)
                self.assertIn("managed_by: omnibus", raw)
                found = query_unified_knowledge("Cert Rotation Guide", limit=5)
                self.assertTrue(any("cert rotation guide" in str(n.get("label", "")).lower() for n in found["matched_nodes"]))
                # Refuses non-personal Obsidian writes.
                with self.assertRaisesRegex(ValueError, "OBSIDIAN_TIER_BOUNDARY"):
                    ingest_knowledge(
                        WriteRequest(title="Nope", level="company", adapter="obsidian_vault", vault=str(vault), auto_link=False),
                        home=home,
                    )

    def test_project_ai_markdown_docs_dry_run_and_mls_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            ws = Path(tmp) / "project-repo"
            docs_dir = Path(tmp) / "team-docs"
            ws.mkdir(parents=True)
            docs_dir.mkdir(parents=True)
            with mock.patch.dict(os.environ, _isolated_env(home), clear=False):
                # Project decision doc -> .ai/knowledge/decisions/<slug>.md
                proj_res = ingest_knowledge(
                    WriteRequest(title="Use SQLite WAL", kind="decision", content="Enable WAL mode.", level="project", workspace=str(ws), auto_link=False),
                    home=home,
                )
                self.assertTrue(proj_res["ok"])
                self.assertIn(".ai/knowledge/decisions/use-sqlite-wal.md", proj_res["ids"])
                self.assertTrue((ws / ".ai" / "knowledge" / "decisions" / "use-sqlite-wal.md").is_file())

                # Project local override -> .ai/local/knowledge/<slug>.md
                loc_res = ingest_knowledge(
                    WriteRequest(title="Local Dev Port", content="Use 8099 locally.", level="project_local", workspace=str(ws), auto_link=False),
                    home=home,
                )
                self.assertIn(".ai/local/knowledge/local-dev-port.md", loc_res["ids"])
                self.assertTrue((ws / ".ai" / "local" / "knowledge" / "local-dev-port.md").is_file())

                # Markdown docs source + write-through sync
                register_source(source_id="team-docs", source_type="markdown_docs", config={"path": str(docs_dir)}, tier="group", home=home)
                doc_res = ingest_knowledge(
                    WriteRequest(title="Deploy Checklist", level="group", adapter="markdown_docs", source_id="team-docs", content="Verify healthz.", auto_link=False),
                    home=home,
                )
                self.assertTrue(doc_res["ok"])
                self.assertTrue(doc_res["synced"])
                self.assertTrue((docs_dir / "deploy-checklist.md").is_file())

                # Dry run leaves filesystem untouched.
                dry = ingest_knowledge(
                    WriteRequest(title="Ghost Note", level="project", workspace=str(ws), dry_run=True, auto_link=False),
                    home=home,
                )
                self.assertTrue(dry["dry_run"])
                self.assertFalse(Path(dry["path"]).exists())

                # MLS clearance enforcement blocks writes above caller clearance.
                with self.assertRaisesRegex(PermissionError, "MLS_CLEARANCE_DENIED"):
                    ingest_knowledge(
                        WriteRequest(title="Restricted Spec", mls_rank=50, auto_link=False),
                        home=home,
                        clearance=SecurityLabel(rank=20),
                    )

    def test_mcp_omnibus_ingest_and_strict_schema_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            with mock.patch.dict(os.environ, _isolated_env(home), clear=False):
                srv = OmnibusMCPServer(data_dir=home / "data")
                ok_res = _mcp_call(srv, "omnibus_ingest", {"title": "MCP Widget", "kind": "service", "summary": "Fast MCP write.", "level": "personal"})
                self.assertFalse(ok_res["isError"])
                sc = ok_res["structuredContent"]  # type: ignore[index]
                self.assertEqual(sc["adapter"], "curated_kg")  # type: ignore[index]
                self.assertTrue(sc["graph_revision"])  # type: ignore[index]

                bad_enum = _mcp_call(srv, "omnibus_ingest", {"title": "Bad", "level": "root"})
                self.assertTrue(bad_enum["isError"])
                self.assertIn("must be one of", str(bad_enum["structuredContent"]["error"]).lower())  # type: ignore[index]

                bad_key = _mcp_call(srv, "omnibus_ingest", {"title": "Bad", "unknown_opt": True})
                self.assertTrue(bad_key["isError"])
                self.assertIn("unknown parameter", str(bad_key["structuredContent"]["error"]).lower())  # type: ignore[index]

    def test_fingerprint_continuous_sync_and_watch_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            docs_a = Path(tmp) / "docs-a"
            docs_b = Path(tmp) / "docs-b"
            docs_a.mkdir(parents=True)
            docs_b.mkdir(parents=True)
            (docs_a / "a.md").write_text("# Doc A\nInitial.\n", encoding="utf-8", newline="\n")
            (docs_b / "b.md").write_text("# Doc B\nInitial.\n", encoding="utf-8", newline="\n")
            with mock.patch.dict(os.environ, _isolated_env(home), clear=False):
                register_source(source_id="src-a", source_type="markdown_docs", config={"path": str(docs_a)}, tier="personal", home=home)
                register_source(source_id="src-b", source_type="markdown_docs", config={"path": str(docs_b)}, tier="personal", home=home)
                # Verify deterministic fingerprint helper.
                fp1 = compute_source_fingerprint({"config": {"path": str(docs_a)}})
                self.assertEqual(fp1, compute_source_fingerprint({"config": {"path": str(docs_a)}}))

                # First tick syncs both sources.
                r1 = sync_sources_if_changed(home=home, data_dir=home / "data")
                self.assertTrue(r1["ok"])
                self.assertTrue(r1["changed"])
                self.assertEqual(sorted(r1["synced_ids"]), ["src-a", "src-b"])
                self.assertEqual(r1["skipped_ids"], [])

                # Immediate second tick skips both unchanged sources.
                r2 = sync_sources_if_changed(home=home, data_dir=home / "data")
                self.assertTrue(r2["ok"])
                self.assertFalse(r2["changed"])
                self.assertEqual(r2["synced_ids"], [])
                self.assertEqual(sorted(r2["skipped_ids"]), ["src-a", "src-b"])

                # Modifying docs_a triggers selective re-sync of src-a only.
                (docs_a / "a.md").write_text("# Doc A\nUpdated content line.\n", encoding="utf-8", newline="\n")
                reports = watch_sources(interval_seconds=0.1, max_ticks=1, home=home, data_dir=home / "data")
                self.assertEqual(len(reports), 1)
                self.assertTrue(reports[0]["changed"])
                self.assertEqual(reports[0]["synced_ids"], ["src-a"])
                self.assertEqual(reports[0]["skipped_ids"], ["src-b"])

                # Check MCP omnibus_sources if_changed=true returns skipped cleanly.
                srv = OmnibusMCPServer(data_dir=home / "data")
                mcp_res = _mcp_call(srv, "omnibus_sources", {"action": "sync", "if_changed": True})
                self.assertFalse(mcp_res["isError"])
                self.assertEqual(mcp_res["structuredContent"]["synced_count"], 0)  # type: ignore[index]
                self.assertEqual(mcp_res["structuredContent"]["skipped_count"], 2)  # type: ignore[index]


if __name__ == "__main__":
    unittest.main()
