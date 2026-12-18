# SPDX-License-Identifier: Apache-2.0
"""Regression tests for Omnibus Wave 3 Part B security audit findings (OMN-B-01..OMN-B-07)."""

from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError
from urllib.request import Request

from omnibus_engine.kg.backstage_export import dump_backstage_yaml, export_backstage_entities
from omnibus_engine.kg.curator import (
    add_curated_edge,
    query_unified_knowledge,
    record_jev_observation,
    traverse_relations,
    upsert_curated_node,
)
from omnibus_engine.kg.external_graphs import ExternalGraphRegistry, ExternalGraphSourceSpec, _SafeRedirectHandler
from omnibus_engine.kg.graph import to_spatial_graph_contract
from omnibus_engine.kg.mr_stager import (
    _build_compare_url,
    clear_staged_preview,
    is_passive_mr_path,
    stage_curated_mutation_mr,
)
from omnibus_engine.kg.opscryer_view import build_opscryer_deep_link, build_spatial_graph_catalog
from omnibus_engine.platform.adapter import (
    PosixPlatformAdapter,
    WindowsPlatformAdapter,
    get_platform_adapter,
    platform_adapter_override,
)
from omnibus_engine.security.harness_guard import HarnessBoundaryError
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.skills.predump import compile_predumped_skills_bundle
from omnibus_engine.skills.project_layer import OverrideConsentRegistry
from omnibus_engine.skills.sync import apply_sync, detect_drift, discover_skills, resolve_precedence
from omnibus_engine.workflows.bootstrap import bootstrap_workstation

_HAS_MESHWORKS = importlib.util.find_spec("meshworks") is not None


class _FakeHTTPResponse:
    def __init__(self, body: bytes, *, status: int = 200, headers: dict[str, str] | None = None) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *_args: object) -> None:
        return None


class Wave3PartBSecurityAuditTests(unittest.TestCase):
    # -- OMN-B-01: Skill ID validation & symlink/path traversal containment --
    def test_omn_b_01_skill_id_traversal_and_symlinks_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "company"
            (src / "good-skill").mkdir(parents=True)
            (src / "good-skill" / "SKILL.md").write_text(
                "---\nid: good-skill\n---\n# Good\n",
                encoding="utf-8",
                newline="\n",
            )
            self.assertEqual(len(discover_skills(src, tier="company")), 1)

            bad_src = root / "bad_company"
            (bad_src / "evil").mkdir(parents=True)
            for bad_id in ("../escape", "a/b", "a\\b", "a:b", "good\x00evil", "..", ".hidden"):
                (bad_src / "evil" / "SKILL.md").write_text(
                    f"---\nid: {json.dumps(bad_id)}\n---\n# Bad\n",
                    encoding="utf-8",
                    newline="\n",
                )
                with self.assertRaises(ValueError):
                    discover_skills(bad_src, tier="company")

            dest = root / "synced"
            dest.mkdir()
            for bad_id in ("../escape", "a/b", "a\\b", "a:b", "bad\x00id"):
                with self.assertRaises(ValueError):
                    detect_drift({bad_id: {"sha256": "0" * 64, "content": "# x\n"}}, dest)

            # Symlinked SKILL.md is skipped by discover_skills.
            with patch.object(Path, "is_symlink", autospec=True, side_effect=lambda p: p.name == "SKILL.md"):
                self.assertEqual(discover_skills(src, tier="company"), [])

            # Symlinked target directory or file blocks apply_sync and detect_drift.
            with patch.object(Path, "is_symlink", autospec=True, side_effect=lambda p: p == dest / "good-skill"):
                with self.assertRaises(ValueError):
                    detect_drift({"good-skill": {"sha256": "0" * 64, "content": "# x\n"}}, dest)
                with self.assertRaises(ValueError):
                    apply_sync({"company": src}, dest)

            # Predump validates skill_id and rejects symlink targets (requires optional meshworks).
            if _HAS_MESHWORKS:
                out_dir = root / "predump_out"
                with patch.object(Path, "is_symlink", autospec=True, side_effect=lambda p: p.name == "good-skill.md"):
                    with self.assertRaises(ValueError):
                        compile_predumped_skills_bundle(tier_dirs={"company": src}, output_dir=out_dir)

                bundle = compile_predumped_skills_bundle(tier_dirs={"company": src}, output_dir=out_dir)
                self.assertEqual(bundle["skill_count"], 1)
                self.assertTrue((out_dir / "skills" / "good-skill.md").is_file())

    # -- OMN-B-02: Consent pin enforcement, tier validation, project_local lock isolation --
    def test_omn_b_02_consent_pinning_and_project_local_lock_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            consent = OverrideConsentRegistry(root / "consent.json")
            # Legacy unpinned grant still returns True when override_sha256 is omitted.
            consent.grant(project_id="proj", skill_id="s1", granted_by="alice", reason="dev")
            self.assertTrue(consent.is_consented("proj", "s1"))
            # Hash-checked callers (like sync.py) MUST fail closed on unpinned grants.
            self.assertFalse(consent.is_consented("proj", "s1", override_sha256="abc123"))

            # Unknown tier rejected in resolve_precedence.
            with self.assertRaises(ValueError):
                resolve_precedence([{"id": "s1", "tier": "rogue_tier", "sha256": "a"}])

            # project_local non_overridable cannot lock out governed tiers or bypass consent_registry.
            candidates_unpinned = [
                {"id": "s1", "tier": "company", "non_overridable": False, "sha256": "c1", "content": "co"},
                {"id": "s1", "tier": "project_local", "non_overridable": True, "sha256": "pl1", "content": "pl"},
            ]
            res_unpinned = resolve_precedence(candidates_unpinned, consent_registry=consent, project_id="proj")
            self.assertEqual(res_unpinned["resolved"]["s1"]["tier"], "company")
            self.assertEqual(res_unpinned["blocked_overrides"][0]["reason"], "CONSENT_HASH_MISMATCH")

            # Fresh skill ID with no prior grant emits UNCONSENTED_LOCAL_OVERRIDE even if non_overridable=True.
            candidates_fresh = [
                {"id": "s2", "tier": "company", "non_overridable": False, "sha256": "c2", "content": "co"},
                {"id": "s2", "tier": "project_local", "non_overridable": True, "sha256": "pl2", "content": "pl"},
            ]
            res_fresh = resolve_precedence(candidates_fresh, consent_registry=consent, project_id="proj")
            self.assertEqual(res_fresh["resolved"]["s2"]["tier"], "company")
            self.assertEqual(res_fresh["blocked_overrides"][0]["reason"], "UNCONSENTED_LOCAL_OVERRIDE")

            # Even with a valid hash-pinned grant, project_local cannot assert non_overridable.
            consent.grant(project_id="proj", skill_id="s1", granted_by="alice", reason="pinned", override_sha256="pl1")
            res_pinned = resolve_precedence(candidates_unpinned, consent_registry=consent, project_id="proj")
            self.assertEqual(res_pinned["resolved"]["s1"]["tier"], "project_local")
            self.assertFalse(res_pinned["resolved"]["s1"]["non_overridable"])

            # predump drops project_local when consent_registry is None (requires optional meshworks).
            if _HAS_MESHWORKS:
                co_dir = root / "co"
                pl_dir = root / "pl"
                (co_dir / "s1").mkdir(parents=True)
                (pl_dir / "s1").mkdir(parents=True)
                (co_dir / "s1" / "SKILL.md").write_text("---\nid: s1\n---\n# Company\n", encoding="utf-8", newline="\n")
                (pl_dir / "s1" / "SKILL.md").write_text("---\nid: s1\n---\n# Local\n", encoding="utf-8", newline="\n")
                out_dir = root / "bundle"
                compile_predumped_skills_bundle(
                    tier_dirs={"company": co_dir, "project_local": pl_dir},
                    output_dir=out_dir,
                )
                self.assertIn("Company", (out_dir / "skills" / "s1.md").read_text(encoding="utf-8"))

    # -- OMN-B-03: Multi-carrier MLS resolution, cross-tier join, clearance & Backstage DLP --
    def test_omn_b_03_mls_resolution_cross_tier_join_and_backstage_gates(self) -> None:
        # Spatial contract resolves all 4 carrier keys and fails closed to rank 100 on malformed carriers.
        spatial = to_spatial_graph_contract({
            "nodes": [
                {"id": "n:str", "classification": "secret"},
                {"id": "n:mls", "mls_label": "top_secret:ops"},
                {"id": "n:bad-comp", "security_label": {"rank": 10, "compartments": "ops"}},
                {"id": "n:neg", "security_label": {"rank": -5}},
                {"id": "n:bool", "security_label": {"rank": True}},
            ],
            "edges": [],
        })
        by_id = {n["id"]: n for n in spatial["nodes"]}
        self.assertEqual(by_id["n:str"]["security_label"]["rank"], 40)
        self.assertEqual(by_id["n:mls"]["security_label"], {"rank": 50, "compartments": ["ops"]})
        self.assertEqual(by_id["n:bad-comp"]["security_label"]["rank"], 100)
        self.assertEqual(by_id["n:neg"]["security_label"]["rank"], 100)
        self.assertEqual(by_id["n:bool"]["security_label"]["rank"], 100)

        # Cross-source catalog prevents personal rank=0 from sneaking a company rank=40 node past clearance.
        catalog = build_spatial_graph_catalog(
            {
                "company": {"nodes": [{"id": "svc:core", "security_label": {"rank": 40}}], "edges": []},
                "personal": {"nodes": [{"id": "svc:core", "security_label": {"rank": 0}}], "edges": []},
            },
            clearance=SecurityLabel(10),
        )
        self.assertEqual(catalog["node_count"], 0)

        # Curator cross-tier merge preserves higher company MLS label and filters nodes/edges/obs by clearance.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            tier_paths = {
                "company": base / "company" / "curated-graph.json",
                "group": base / "group" / "curated-graph.json",
                "personal": base / "personal" / "curated-graph.json",
            }
            upsert_curated_node(
                {"id": "svc:public", "label": "Public Edge", "security_label": {"rank": 0}},
                tier="company",
                explicit_path=tier_paths["company"],
            )
            upsert_curated_node(
                {"id": "svc:secret", "label": "Secret Core", "security_label": {"rank": 40, "compartments": ["ops"]}},
                tier="company",
                explicit_path=tier_paths["company"],
            )
            upsert_curated_node(
                {"id": "svc:secret", "label": "Downgraded", "security_label": {"rank": 0}},
                tier="personal",
                explicit_path=tier_paths["personal"],
            )
            add_curated_edge("svc:public", "svc:secret", "calls", tier="company", explicit_path=tier_paths["company"])
            record_jev_observation(
                subject_id="svc:secret",
                symptom="key rotation",
                resolution="rotated",
                tier="company",
                explicit_path=tier_paths["company"],
            )
            q_low = query_unified_knowledge("svc:secret", tier_paths=tier_paths, clearance=SecurityLabel(10))
            self.assertEqual(q_low["matched_nodes"], [])
            self.assertEqual(q_low["matched_edges"], [])
            self.assertEqual(q_low["matched_observations"], [])
            t_low = traverse_relations("svc:public", tier_paths=tier_paths, clearance=SecurityLabel(10))
            self.assertTrue(t_low["found"])
            self.assertEqual(t_low["total_related_nodes"], 0)
            self.assertEqual(t_low["edges"], [])
            self.assertEqual(t_low["observations"], [])

            q_high = query_unified_knowledge(
                "svc:secret",
                tier_paths=tier_paths,
                clearance=SecurityLabel(50, frozenset({"ops"})),
            )
            self.assertEqual(len(q_high["matched_nodes"]), 1)
            self.assertEqual(q_high["matched_nodes"][0]["security_label"]["rank"], 40)
            self.assertEqual(len(q_high["matched_edges"]), 1)
            self.assertEqual(len(q_high["matched_observations"]), 1)

        # Backstage export blocks personal tier, rank >= 30, and raw DLP secrets.
        bs = export_backstage_entities({
            "nodes": [
                {"id": "svc:pub", "tier": "company", "security_label": {"rank": 10}},
                {"id": "svc:pers", "tier": "personal", "security_label": {"rank": 0}},
                {"id": "svc:sec", "tier": "company", "classification": "restricted"},
            ],
            "edges": [{"source": "svc:pub", "target": "svc:sec", "relation": "depends_on"}],
        })
        self.assertEqual([e["metadata"]["name"] for e in bs], ["svc-pub"])
        self.assertNotIn("dependsOn", bs[0]["spec"])

        fake_pat = "glpat-" + "0123456789abcdefghij"
        with self.assertRaises(ValueError):
            dump_backstage_yaml({"nodes": [{"id": "svc:leak", "summary": fake_pat}], "edges": []})

    # -- OMN-B-04: MR stager path traversal, branch validation, URL scrub, safe cleanup --
    def test_omn_b_04_mr_stager_hardening(self) -> None:
        self.assertTrue(is_passive_mr_path("docs/guide.md"))
        self.assertTrue(is_passive_mr_path("tiers/company/curated-graph.json"))
        for bad_path in (
            "/etc/passwd.md",
            "C:\\Users\\evil.md",
            "D:curated-graph.json",
            "docs/../secret.md",
            "docs/evil\n.md",
            "docs/evil\x00.md",
        ):
            self.assertFalse(is_passive_mr_path(bad_path), f"Expected rejection for {bad_path!r}")

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / ".git").mkdir()

            def _fake_git(_cwd: Path, *args: str) -> MagicMock:
                res = MagicMock()
                res.returncode = 0
                res.stderr = ""
                if args[:3] == ("remote", "get-url", "origin"):
                    res.stdout = "https://" + "oauth2" + ":" + "secretpass" + "@" + "git.example.org/org/repo.git\n"
                elif args[:3] == ("worktree", "list", "--porcelain"):
                    res.stdout = ""
                else:
                    res.stdout = ""
                return res

            with patch("omnibus_engine.kg.mr_stager._git", side_effect=_fake_git):
                self.assertEqual(
                    _build_compare_url(repo, "main", "kg/group/test"),
                    "https://git.example.org/org/repo/-/compare/main...kg/group/test",
                )
                for bad_branch in ("-uexec", "main", "master", "production", "feat..bar", "bad\nbranch"):
                    with self.assertRaises(ValueError):
                        stage_curated_mutation_mr(
                            repo_dir=repo,
                            relative_target="docs/note.md",
                            payload={"nodes": [], "edges": []},
                            tier="group",
                            commit_subject="chore: test",
                            branch_name=bad_branch,
                            allow_engine_repo_write=True,
                        )
                with self.assertRaises(ValueError):
                    stage_curated_mutation_mr(
                        repo_dir=repo,
                        relative_target="docs/note.md",
                        payload={"nodes": [], "edges": []},
                        tier="group",
                        commit_subject="chore: test",
                        base_branch="--upload-pack=evil",
                        allow_engine_repo_write=True,
                    )
                # clear_staged_preview refuses to rmtree arbitrary unverified directories.
                arbitrary = Path(tmp) / "important_dir"
                arbitrary.mkdir()
                with self.assertRaises(ValueError):
                    clear_staged_preview(repo, arbitrary)
                self.assertTrue(arbitrary.exists())

    # -- OMN-B-05: ExternalGraphRegistry source_id traversal, SSRF DNS/redirect, size cap, 304 --
    def test_omn_b_05_external_graphs_ssrf_and_caps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg = ExternalGraphRegistry(cache_dir=Path(tmp))
            for bad_id in ("../pwn", "a/b", "a\\b", "id with spaces"):
                with self.assertRaises(ValueError):
                    reg.register(ExternalGraphSourceSpec(source_id=bad_id, title="Bad", kind="builtin"))
                with self.assertRaises(ValueError):
                    reg.load_source(bad_id)

            reg.register(ExternalGraphSourceSpec(source_id="dns-rebind", title="Rebind", kind="http", location="https://graph.example.org/kg.json"))
            # DNS resolution returning IMDS or private/loopback IP is blocked.
            for bad_ip in ("169.254.169.254", "10.0.0.5", "127.0.0.1"):
                with patch("omnibus_engine.kg.external_graphs.socket.getaddrinfo", return_value=[(2, 1, 6, "", (bad_ip, 443))]):
                    with self.assertRaises(HarnessBoundaryError):
                        reg.load_source("dns-rebind")

            # Custom redirect handler blocks redirects to IMDS/private IPs and strips Authorization cross-origin.
            from omnibus_engine.security.harness_guard import GitAndEgressGuard

            reg_redir = ExternalGraphRegistry(
                cache_dir=Path(tmp),
                egress_guard=GitAndEgressGuard(allowed_egress_hosts=frozenset({"graph.example.org", "cdn.example.org"})),
            )
            handler = _SafeRedirectHandler(reg_redir._validate_http_target)
            with patch("omnibus_engine.kg.external_graphs.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("169.254.169.254", 80))]):
                with self.assertRaises(HarnessBoundaryError):
                    handler.redirect_request(
                        Request("https://graph.example.org/kg.json", headers={"Authorization": "Bearer abc"}),
                        None,
                        302,
                        "Found",
                        {},
                        "http://169.254.169.254/latest/meta-data/",
                    )
            with patch("omnibus_engine.kg.external_graphs.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
                redir = handler.redirect_request(
                    Request("https://graph.example.org/kg.json", headers={"Authorization": "Bearer abc"}),
                    None,
                    302,
                    "Found",
                    {},
                    "https://cdn.example.org/kg.json",
                )
                self.assertIsNotNone(redir)
                self.assertFalse(redir.has_header("Authorization"))
            # Unallowlisted redirect target is blocked fail-closed.
            with patch("omnibus_engine.kg.external_graphs.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
                with self.assertRaises(HarnessBoundaryError):
                    handler.redirect_request(
                        Request("https://graph.example.org/kg.json"),
                        None,
                        302,
                        "Found",
                        {},
                        "https://unconfigured.example.net/kg.json",
                    )

            # Oversized payload rejected, valid payload cached, HTTP 304 returns cached payload cleanly.
            valid_doc = {"nodes": [{"id": "n1"}], "edges": []}
            reg_small = ExternalGraphRegistry(cache_dir=Path(tmp), max_remote_bytes=1024)
            reg_small.register(ExternalGraphSourceSpec(source_id="remote-ok", title="OK", kind="http", location="https://graph.example.org/ok.json"))
            with patch("omnibus_engine.kg.external_graphs.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
                with patch("omnibus_engine.kg.external_graphs.urlopen", return_value=_FakeHTTPResponse(b"x" * 2048)):
                    with self.assertRaises(ValueError):
                        reg_small.load_source("remote-ok")

                with patch(
                    "omnibus_engine.kg.external_graphs.urlopen",
                    return_value=_FakeHTTPResponse(json.dumps(valid_doc).encode("utf-8"), headers={"ETag": '"v1"'}),
                ):
                    loaded = reg_small.load_source("remote-ok")
                    self.assertEqual(loaded["nodes"][0]["id"], "n1")

                err_304 = HTTPError("https://graph.example.org/ok.json", 304, "Not Modified", {}, None)
                with patch("omnibus_engine.kg.external_graphs.urlopen", side_effect=err_304):
                    cached_doc = reg_small.load_source("remote-ok")
                    self.assertEqual(cached_doc["nodes"][0]["id"], "n1")

    # -- OMN-B-06: Strict HTTP/HTTPS URL validation across graph, opscryer_view, bootstrap --
    def test_omn_b_06_url_injection_blocked(self) -> None:
        spatial = to_spatial_graph_contract({
            "nodes": [
                {
                    "id": "svc:web",
                    "primary_url": "javascript:alert(1)",
                    "control_plane_urls": [
                        {"label": "bad-js", "url": "javascript:alert(1)"},
                        {"label": "bad-auth", "url": "https://" + "user" + ":" + "pass" + "@" + "evil.example.org/"},
                        {"label": "bad-crlf", "url": "https://ok.example.org/\r\nX-Test: 1"},
                        {"label": "good", "url": "https://console.example.org/svc"},
                    ],
                }
            ],
            "edges": [],
        })
        node = spatial["nodes"][0]
        self.assertEqual(node["primary_url"], "https://brain.local/nodes/svc-web")
        self.assertEqual([c["url"] for c in node["control_plane_urls"]], ["https://console.example.org/svc"])

        for bad_url in (
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://" + "user" + ":" + "pass" + "@" + "evil.org",
            "https://evil.org\n",
        ):
            with self.assertRaises(ValueError):
                build_opscryer_deep_link("svc:web", base_url=bad_url)
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    bootstrap_workstation(home=Path(tmp) / "home", opscryer_url=bad_url)

    # -- OMN-B-07: Platform adapter OMNIBUS_PLATFORM bypass, O_NOFOLLOW, runtime dir, Windows shim --
    def test_omn_b_07_platform_adapter_hardening(self) -> None:
        # OMNIBUS_PLATFORM=windows cannot downgrade get_platform_adapter() on a POSIX host.
        with platform_adapter_override(None):
            with patch.dict(os.environ, {"OMNIBUS_PLATFORM": "windows"}, clear=False):
                with patch("omnibus_engine.platform.adapter.os.name", "posix"):
                    self.assertEqual(get_platform_adapter().family, "posix")

        # Inside explicit platform_adapter_override("windows"), test override still works.
        with platform_adapter_override("windows"):
            self.assertEqual(get_platform_adapter().family, "windows")

        posix = PosixPlatformAdapter()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            secret_file = base / "audit.log"
            # append_private_line refuses symlinks and opens with O_NOFOLLOW when available.
            with patch.object(Path, "is_symlink", autospec=True, side_effect=lambda p: p == secret_file):
                with self.assertRaises(PermissionError):
                    posix.append_private_line(secret_file, "line\n")

            if hasattr(os, "O_NOFOLLOW"):
                open_calls: list[int] = []
                real_open = os.open

                def _spy_open(path_arg: os.PathLike[str] | str, flags: int, mode: int = 0o777) -> int:
                    open_calls.append(flags)
                    return real_open(path_arg, flags, mode)

                with patch("omnibus_engine.platform.adapter.os.open", side_effect=_spy_open):
                    with patch("omnibus_engine.platform.adapter.os.chmod"):
                        posix.append_private_line(secret_file, "line\n")
                self.assertTrue(open_calls and (open_calls[0] & os.O_NOFOLLOW) != 0)

            # default_user_runtime_dir creates/verifies 0700 dir owned by uid, and fails on symlink or bad mode.
            fake_st = os.stat_result((stat.S_IFDIR | 0o777, 0, 0, 1, 1000, 1000, 0, 0, 0, 0))
            with patch("omnibus_engine.platform.adapter.os.getuid", return_value=1000, create=True):
                with patch("omnibus_engine.platform.adapter.os.mkdir"):
                    with patch("omnibus_engine.platform.adapter.os.lstat", return_value=fake_st):
                        with self.assertRaises(PermissionError):
                            posix.default_user_runtime_dir("omnibus-rt", env={})

        # Windows shim rejects shell metacharacters, symlink .cmd targets, and uses quoted sys.executable.
        win = WindowsPlatformAdapter()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            link_path = root / "brain"
            evil_src = root / "bad&calc.py"
            evil_src.write_text("print(1)\n", encoding="utf-8", newline="\n")
            os_err = OSError("privilege")
            os_err.winerror = 1314  # type: ignore[attr-defined]
            with patch.object(Path, "symlink_to", side_effect=os_err):
                with self.assertRaises(ValueError):
                    win.create_executable_link_or_shim(evil_src, link_path)

            good_dir = root / "app"
            (good_dir / "src" / "omnibus_engine" / "cli").mkdir(parents=True)
            (good_dir / "src" / "omnibus_engine" / "cli" / "main.py").write_text("# cli\n", encoding="utf-8", newline="\n")
            good_src = good_dir / "brain.py"
            good_src.write_text("#!/usr/bin/env python3\n", encoding="utf-8", newline="\n")
            os_err = OSError("privilege")
            os_err.winerror = 1314  # type: ignore[attr-defined]
            with patch.object(Path, "symlink_to", side_effect=os_err):
                with patch.object(Path, "is_symlink", autospec=True, side_effect=lambda p: p.name == "brain.cmd"):
                    with self.assertRaises(ValueError):
                        win.create_executable_link_or_shim(good_src, link_path)
                res = win.create_executable_link_or_shim(good_src, link_path)
                self.assertTrue(res.startswith("shimmed "))
                cmd_text = (root / "brain.cmd").read_text(encoding="utf-8")
                self.assertIn(f'"{sys.executable}" -m omnibus_engine.cli.main %*', cmd_text)


if __name__ == "__main__":
    unittest.main()
