# SPDX-License-Identifier: Apache-2.0
"""Security regression tests for supply-chain hardening, release workflows, public leak gates, and MCP App UI."""

from __future__ import annotations

from contextlib import redirect_stderr
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from typing import Any
import unittest
from unittest import mock

import yaml

from omnibus_engine import __version__
from omnibus_engine.integrations import meshworks_client
from omnibus_engine.mcp.app_ui import load_app_html

REPO_ROOT = Path(__file__).resolve().parents[2]
_SHA_PIN_RE = re.compile(r"@[0-9a-f]{40}$")
_WORKFLOW_USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.MULTILINE)
_TRUFFLEHOG_WORD_RE = re.compile(r"[A-Za-z0-9_-]{20,}")


def _load_script_module(script_name: str, module_name: str) -> Any:
    path = REPO_ROOT / "scripts" / script_name
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestP03DependencyConfusionEliminated(unittest.TestCase):
    """Verify optional meshworks remains decoupled from core dependencies and docs are PyPI-first."""

    def test_pyproject_excludes_unregistered_meshworks_and_pins_pyjwt_214(self) -> None:
        raw = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        data = tomllib.loads(raw)
        project = data["project"]

        # Core dependencies require PyJWT[crypto]>=2.14.0,<3 for CVE-2026-101917.
        deps = list(project.get("dependencies") or [])
        self.assertTrue(
            any("PyJWT[crypto]>=2.14.0" in d for d in deps),
            f"Expected PyJWT[crypto]>=2.14.0 in core dependencies, got {deps!r}",
        )
        self.assertFalse(any("2.13.0" in d for d in deps))

        opt = dict(project.get("optional-dependencies") or {})
        self.assertNotIn("meshworks", opt)
        self.assertNotIn("recommended", opt)
        for extra_name, reqs in opt.items():
            for req in reqs:
                self.assertFalse(
                    req.lower().strip().startswith("meshworks"),
                    f"Meshworks must stay decoupled from pyproject.toml extra [{extra_name}]: {req!r}",
                )

        # Registered PyPI server/full extras remain intact.
        self.assertIn("server", opt)
        self.assertIn("full", opt)
        self.assertEqual(opt["full"], opt["server"])

    def test_meshworks_client_hints_point_to_pypi(self) -> None:
        st = meshworks_client.meshworks_status()
        hint = str(st["install_hint"])
        self.assertIn("pip install meshworks", hint)
        self.assertNotIn("not published on PyPI", hint)
        self.assertNotIn("omnibus-engine[meshworks]", hint)

        with mock.patch("importlib.import_module", side_effect=ImportError("no meshworks")):
            with self.assertRaises(meshworks_client.MeshworksNotInstalledError) as ctx:
                meshworks_client.cast_task("demo")
        msg = str(ctx.exception)
        self.assertIn("pip install meshworks", msg)
        self.assertNotIn("not published on PyPI", msg)
        self.assertNotIn("omnibus-engine[meshworks]", msg)

        # Verify context_tree and predump missing-meshworks errors also recommend `pip install meshworks`.
        from omnibus_engine.kg import context_tree
        from omnibus_engine.skills import predump

        orig_import = __import__

        def _block_meshworks_import(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "meshworks" or name.startswith("meshworks."):
                raise ImportError("no meshworks")
            return orig_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=_block_meshworks_import):
            with self.assertRaises(meshworks_client.MeshworksNotInstalledError) as ct_ctx:
                context_tree._load_mw_decision_tree()
            self.assertIn("pip install meshworks", str(ct_ctx.exception))
            self.assertNotIn("omnibus-engine[meshworks]", str(ct_ctx.exception))

            with self.assertRaises(meshworks_client.MeshworksNotInstalledError) as pd_ctx:
                predump._load_mw_models()
            self.assertIn("pip install meshworks", str(pd_ctx.exception))
            self.assertNotIn("omnibus-engine[meshworks]", str(pd_ctx.exception))

    def test_notice_and_readme_document_pypi_install_and_decoupled_meshworks(self) -> None:
        notice = (REPO_ROOT / "NOTICE.md").read_text(encoding="utf-8")
        self.assertIn("`>=2.14.0,<3`", notice)
        self.assertNotIn("`>=2.13.0,<3`", notice)
        self.assertIn("pip install meshworks", notice)
        self.assertNotIn("Not PyPI", notice)

        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("pip install omnibus-engine", readme)
        self.assertIn("pip install meshworks", readme)
        self.assertIn("omnibus demo --pretty", readme)
        self.assertNotIn("omnibus-engine[meshworks]", readme)
        self.assertNotIn("not published on PyPI", readme)

        # Ensure no tracked docs or runtime module still recommend the removed [meshworks] extra.
        forbidden_extra = "omnibus-engine" + "[meshworks]"
        for doc_path in [
            REPO_ROOT / "README.md",
            REPO_ROOT / "NOTICE.md",
            *sorted((REPO_ROOT / "docs").glob("*.md")),
            *sorted((REPO_ROOT / "plugin").rglob("*.md")),
            *sorted((REPO_ROOT / "src" / "omnibus_engine").rglob("*.py")),
        ]:
            self.assertNotIn(
                forbidden_extra,
                doc_path.read_text(encoding="utf-8"),
                f"Stale extra reference {forbidden_extra!r} in {doc_path.relative_to(REPO_ROOT)}",
            )


class TestP18SecurityAndPrivacyDisclosures(unittest.TestCase):
    """Verify exact PyJWT CVE mapping, security policy metadata, privacy disclosures, and TruffleHog safety."""

    def test_security_md_cve_mapping_versions_contact_and_timeline(self) -> None:
        sec = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("PyJWT[crypto]>=2.14.0", sec)
        self.assertIn("CVE-2026-48526", sec)
        self.assertIn("GHSA-xgmm-8j9v-c9wx", sec)
        self.assertIn("CVE-2026-48525", sec)
        self.assertIn("2.13.0", sec)
        self.assertIn("CVE-2026-101917", sec)
        self.assertIn("2.14.0", sec)
        self.assertIn("## Supported Versions", sec)
        self.assertIn("`2.2.x`", sec)
        self.assertIn("OMNIBUS_SECURITY_MODE=secure", sec)
        self.assertIn("MLS_CLEARANCE_DENIED", sec)
        self.assertIn("WRITE_REJECTED", sec)
        self.assertIn("inputSchema", sec)
        self.assertIn("nonce framing", sec)
        self.assertIn("(provider, host, token)", sec)
        self.assertIn("https://github.com/nahallacman/omnibus/security/advisories/new", sec)
        self.assertIn("48 hours", sec)
        self.assertIn("7 days", sec)

    def test_privacy_md_documents_open_mr_slack_watcher_and_raw_kg_guard_opt_out(self) -> None:
        priv = (REPO_ROOT / "PRIVACY.md").read_text(encoding="utf-8")
        self.assertIn("--open-mr", priv)
        self.assertIn("slack_watcher", priv)
        self.assertIn("SLACK_WEBHOOK_URL", priv)
        self.assertIn("OMNIBUS_RAW_KG_GUARD=0", priv)
        self.assertIn("TOOL_REPO_KG_WRITE_BLOCKED", priv)
        self.assertIn("OMNIBUS_SECURITY_MODE=secure", priv)

    def test_trufflehog_safe_docs_and_test_file(self) -> None:
        """Ensure no tracked compliance doc or test places a 20+ char token on a line mentioning gl host."""
        targets = (
            REPO_ROOT / "PRIVACY.md",
            REPO_ROOT / "SECURITY.md",
            REPO_ROOT / "NOTICE.md",
            REPO_ROOT / "README.md",
            REPO_ROOT / "plugin" / "README.md",
            REPO_ROOT / "plugin" / "skills" / "omnibus-kg" / "SKILL.md",
            Path(__file__),
        )
        marker = "git" + "lab"
        for path in targets:
            text = path.read_text(encoding="utf-8")
            for idx, line in enumerate(text.splitlines(), start=1):
                if marker in line.lower():
                    long_words = _TRUFFLEHOG_WORD_RE.findall(line)
                    self.assertEqual(
                        long_words,
                        [],
                        f"TruffleHog risk in {path.relative_to(REPO_ROOT)}:{idx}: {long_words!r}",
                    )


class TestP110ReleaseWorkflowsAndVerificationHardening(unittest.TestCase):
    """Verify workflow hardening, reproducibility, fail-closed version sync, and ci_verify checks."""

    def test_all_checkout_steps_disable_persist_credentials_and_keep_sha_pins(self) -> None:
        for rel in (
            ".github/workflows/ci.yml",
            ".github/workflows/publish-pypi.yml",
            ".github/workflows/publish-plugin-dist.yml",
        ):
            path = REPO_ROOT / rel
            raw = path.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"CRLF detected in {rel}")
            text = raw.decode("utf-8")
            doc = yaml.safe_load(text)
            self.assertIsInstance(doc, dict)

            for ref in _WORKFLOW_USES_RE.findall(text):
                if ref.startswith("./.github/workflows/"):
                    target = REPO_ROOT / ref[2:]
                    self.assertTrue(target.is_file(), f"Missing local reusable workflow in {rel}: {ref}")
                    continue
                self.assertRegex(ref, _SHA_PIN_RE, f"Unpinned action in {rel}: {ref}")

            checkout_count = 0
            for job_name, job in (doc.get("jobs") or {}).items():
                for step in job.get("steps") or []:
                    uses = str(step.get("uses") or "")
                    if uses.startswith("actions/checkout@"):
                        checkout_count += 1
                        with_cfg = step.get("with") or {}
                        self.assertIs(
                            with_cfg.get("persist-credentials"),
                            False,
                            f"{rel} job {job_name!r} actions/checkout must set persist-credentials: false",
                        )
            self.assertGreaterEqual(checkout_count, 1, f"Expected checkout step in {rel}")

    def test_publish_pypi_workflow_ancestry_reproducibility_and_pinned_toolchain(self) -> None:
        path = REPO_ROOT / ".github/workflows/publish-pypi.yml"
        text = path.read_text(encoding="utf-8")
        doc = yaml.safe_load(text)

        build_job = doc["jobs"]["build-and-smoke"]
        checkout_steps = [s for s in build_job["steps"] if str(s.get("uses") or "").startswith("actions/checkout@")]
        self.assertEqual(len(checkout_steps), 1)
        self.assertEqual(checkout_steps[0]["with"]["fetch-depth"], 0)
        self.assertIs(checkout_steps[0]["with"]["persist-credentials"], False)

        # Fail-closed main ancestry check, SOURCE_DATE_EPOCH, deterministic tar/gzip, pinned build tools.
        self.assertIn("git fetch origin main --depth=0 || git fetch origin main", text)
        self.assertIn('git merge-base --is-ancestor "${GITHUB_SHA}" origin/main', text)
        self.assertIn("SOURCE_DATE_EPOCH", text)
        self.assertIn("git log -1 --format=%ct", text)
        self.assertIn("tar --sort=name --mtime=", text)
        self.assertIn("--owner=0 --group=0 --numeric-owner", text)
        self.assertIn("gzip -n", text)
        self.assertIn("PyJWT[crypto]>=2.14.0,<3", text)
        for tool in ("build", "twine", "pip-audit", "cyclonedx-bom"):
            self.assertRegex(text, rf"\b{re.escape(tool)}==\d+\.\d+\.\d+", f"Expected pinned version for {tool}")

        # OIDC id-token: write must stay job-scoped only.
        self.assertNotIn("id-token", doc.get("permissions") or {})
        self.assertEqual(doc["jobs"]["publish-pypi"]["permissions"], {"id-token": "write"})

        # PEP-517 build constraints must be pinned and exported via PIP_CONSTRAINT before python -m build.
        constraints_path = REPO_ROOT / "packaging" / "build-constraints.txt"
        self.assertTrue(constraints_path.is_file())
        constraints_raw = constraints_path.read_bytes()
        self.assertNotIn(b"\r\n", constraints_raw)
        constraints_text = constraints_raw.decode("utf-8")
        self.assertTrue(constraints_text.startswith("# SPDX-License-Identifier: Apache-2.0"))
        self.assertRegex(constraints_text, r"(?m)^setuptools==[0-9]+(?:\.[0-9]+)+$")
        self.assertRegex(constraints_text, r"(?m)^wheel==[0-9]+(?:\.[0-9]+)+$")
        self.assertIn('export PIP_CONSTRAINT="${GITHUB_WORKSPACE}/packaging/build-constraints.txt"', text)
        self.assertLess(text.index("PIP_CONSTRAINT"), text.index("python -m build --outdir dist"))

        # Single unified release pipeline: publish-pypi chains directly into publish-plugin-dist via workflow_call.
        sync_job = doc["jobs"]["sync-plugin-dist"]
        self.assertEqual(sync_job["needs"], ["publish-pypi"])
        self.assertIn("github.event_name == 'push'", str(sync_job["if"]))
        self.assertIn("github.ref_type == 'tag'", str(sync_job["if"]))
        self.assertEqual(sync_job["uses"], "./.github/workflows/publish-plugin-dist.yml")
        self.assertEqual(sync_job["with"], {"push_dist": True})
        self.assertEqual(
            sync_job["secrets"],
            {"PLUGIN_DIST_TOKEN": "${{ secrets.PLUGIN_DIST_TOKEN }}"},
        )
        self.assertEqual(
            sync_job["permissions"],
            {"contents": "read", "id-token": "write", "attestations": "write"},
        )

    def test_dependabot_config_and_ci_meshworks_sha_pin(self) -> None:
        dep_path = REPO_ROOT / ".github" / "dependabot.yml"
        self.assertTrue(dep_path.is_file())
        dep_raw = dep_path.read_bytes()
        self.assertNotIn(b"\r\n", dep_raw)
        dep_text = dep_raw.decode("utf-8")
        self.assertTrue(dep_text.startswith("# SPDX-License-Identifier: Apache-2.0"))
        dep_doc = yaml.safe_load(dep_text)
        self.assertIsInstance(dep_doc, dict)
        self.assertEqual(dep_doc["version"], 2)
        updates = dep_doc.get("updates") or []
        gha_entries = [u for u in updates if isinstance(u, dict) and u.get("package-ecosystem") == "github-actions"]
        self.assertEqual(len(gha_entries), 1)
        self.assertEqual(gha_entries[0]["directory"], "/")
        self.assertEqual(gha_entries[0]["schedule"]["interval"], "weekly")
        self.assertEqual(gha_entries[0]["open-pull-requests-limit"], 5)
        self.assertEqual(gha_entries[0]["commit-message"]["prefix"], "chore(deps)")

        # ci.yml must pin the default MESHWORKS_REF fallback to a 40-char commit SHA (never floating 'main').
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertNotIn("vars.MESHWORKS_REF || 'main'", ci_text)
        self.assertRegex(ci_text, r"vars\.MESHWORKS_REF \|\| '[0-9a-f]{40}'")

    def test_publish_plugin_dist_workflow_ancestry_ref_guard_workflow_call_attestation_and_pypi_check(self) -> None:
        path = REPO_ROOT / ".github/workflows/publish-plugin-dist.yml"
        text = path.read_text(encoding="utf-8")
        doc = yaml.safe_load(text)
        triggers = doc.get("on") or doc.get(True) or {}

        # Unified workflow_call + manual workflow_dispatch only (no duplicate push/workflow_run triggers).
        self.assertIn("workflow_call", triggers)
        self.assertIn("workflow_dispatch", triggers)
        self.assertNotIn("workflow_run", triggers)
        self.assertNotIn("push", triggers)
        self.assertEqual(triggers["workflow_call"]["inputs"]["push_dist"]["type"], "boolean")
        self.assertIs(triggers["workflow_call"]["inputs"]["push_dist"]["default"], False)
        self.assertIs(triggers["workflow_call"]["secrets"]["PLUGIN_DIST_TOKEN"]["required"], False)

        build_job = doc["jobs"]["build-and-validate-plugin-dist"]
        checkout_steps = [s for s in build_job["steps"] if str(s.get("uses") or "").startswith("actions/checkout@")]
        self.assertEqual(len(checkout_steps), 1)
        self.assertEqual(checkout_steps[0]["with"]["fetch-depth"], 0)
        self.assertIs(checkout_steps[0]["with"]["persist-credentials"], False)

        # Dedicated job-scoped SLSA build provenance attestation job pinned to a 40-char SHA.
        attest_job = doc["jobs"]["attest-plugin-dist"]
        self.assertEqual(attest_job["needs"], ["build-and-validate-plugin-dist"])
        self.assertEqual(
            attest_job["permissions"],
            {"contents": "read", "id-token": "write", "attestations": "write"},
        )
        attest_steps = [
            s for s in attest_job["steps"]
            if str(s.get("uses") or "").startswith("actions/attest-build-provenance@")
        ]
        self.assertEqual(len(attest_steps), 1)
        self.assertRegex(str(attest_steps[0]["uses"]), _SHA_PIN_RE)
        self.assertEqual(
            attest_steps[0]["with"]["subject-path"],
            "dist/omnibus-plugin-v${{ needs.build-and-validate-plugin-dist.outputs.version }}.tar.gz",
        )

        # Fail-closed ancestry check & deterministic tarball.
        self.assertIn("git fetch origin main --depth=0 || git fetch origin main", text)
        self.assertIn('git merge-base --is-ancestor "${TARGET_SHA}" origin/main', text)
        self.assertIn("SOURCE_DATE_EPOCH", text)
        self.assertIn("tar --sort=name --mtime=", text)
        self.assertIn("gzip -n", text)

        # Protected environment + workflow_dispatch push_dist=true branch/tag guard + attestation dependency.
        sync_job = doc["jobs"]["sync-plugin-dist-repo"]
        self.assertEqual(sync_job["needs"], ["build-and-validate-plugin-dist", "attest-plugin-dist"])
        self.assertEqual(sync_job["environment"], "plugin-dist")
        self.assertIn("refs/heads/main", text)
        sync_if = str(sync_job["if"])
        self.assertIn("needs.build-and-validate-plugin-dist.result == 'success'", sync_if)
        self.assertIn("needs.attest-plugin-dist.result == 'success'", sync_if)
        self.assertIn("needs.attest-plugin-dist.result == 'skipped'", sync_if)
        self.assertIn("inputs.push_dist == true", sync_if)
        self.assertIn("github.ref == 'refs/heads/main'", sync_if)
        self.assertIn("github.ref_type == 'tag'", sync_if)

        # PyPI wheel-live check must NOT be skipped on workflow_dispatch push_dist=true.
        self.assertNotIn('if [ "${EVENT_NAME:-}" = "push" ] && [ "${REF_TYPE:-}" = "tag" ]; then', text)
        self.assertIn("https://pypi.org/pypi/omnibus-engine/{version}/json", text)

    def test_release_it_config_documents_detached_head_and_main_ancestry(self) -> None:
        cfg = json.loads((REPO_ROOT / ".release-it.json").read_text(encoding="utf-8"))
        self.assertFalse(cfg["git"]["requireBranch"])
        self.assertIn("origin/main", str(cfg.get("$comment") or ""))

    def test_sync_release_version_fails_closed_when_manifests_missing(self) -> None:
        sync_mod = _load_script_module("sync_release_version.py", "supply_chain_sync_release_mod")

        for missing_rel in ("pyproject.toml", "plugin/plugin.json"):
            with tempfile.TemporaryDirectory(prefix="omnibus-sync-missing-") as tmp:
                tmp_root = Path(tmp)
                for rel in (
                    "pyproject.toml",
                    "plugin/plugin.json",
                    "src/omnibus_engine/__init__.py",
                    "docs/AI_INTEGRATION_PROMPT.md",
                ):
                    if rel == missing_rel:
                        continue
                    dst = tmp_root / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(REPO_ROOT / rel, dst)

                with self.assertRaises(ValueError):
                    sync_mod.sync_release_version(__version__, repo_root=tmp_root, check=True)

                err_buf = io.StringIO()
                with redirect_stderr(err_buf):
                    rc = sync_mod.main([__version__, "--repo-root", str(tmp_root), "--check"])
                self.assertEqual(rc, 2, f"Expected exit 2 when {missing_rel} is missing")

        # Live repository --check CLI entrypoint exits 0 with zero drift.
        from contextlib import redirect_stdout

        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            live_rc = sync_mod.main(["--check", "--repo-root", str(REPO_ROOT)])
        self.assertEqual(live_rc, 0, f"sync_release_version --check failed:\n{out_buf.getvalue()}")
        live_res = json.loads(out_buf.getvalue())
        self.assertTrue(live_res["ok"])
        self.assertEqual(live_res["drifted"], [])

    def test_ci_verify_oidc_yaml_scope_and_protocol_relative_ui_url_checks(self) -> None:
        ci_verify = _load_script_module("ci_verify.py", "supply_chain_ci_verify_mod")

        # 1. Real publish-pypi.yml and publish-plugin-dist.yml pass job-scoped OIDC checks.
        real_pypi = (REPO_ROOT / ".github/workflows/publish-pypi.yml").read_text(encoding="utf-8")
        self.assertEqual(ci_verify._check_oidc_id_token_job_scoped(real_pypi, "publish-pypi.yml"), [])
        real_dist = (REPO_ROOT / ".github/workflows/publish-plugin-dist.yml").read_text(encoding="utf-8")
        self.assertEqual(
            ci_verify._check_oidc_id_token_job_scoped(real_dist, "publish-plugin-dist.yml", require_oidc_job=True),
            [],
        )

        # 1b. attestations: write is allowed alongside id-token: write, while other write scopes fail closed.
        ok_attest = (
            "name: AttestOk\n"
            "permissions:\n"
            "  contents: read\n"
            "jobs:\n"
            "  attest:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      contents: read\n"
            "      id-token: write\n"
            "      attestations: write\n"
            "    steps: []\n"
        )
        self.assertEqual(ci_verify._check_oidc_id_token_job_scoped(ok_attest, "attest_ok.yml"), [])

        for forbidden_scope in ("contents", "packages", "actions", "security-events"):
            bad_scope = (
                "name: BadScope\n"
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  attest:\n"
                "    runs-on: ubuntu-latest\n"
                "    permissions:\n"
                "      id-token: write\n"
                "      attestations: write\n"
                f"      {forbidden_scope}: write\n"
                "    steps: []\n"
            )
            errs_scope = ci_verify._check_oidc_id_token_job_scoped(bad_scope, f"bad_{forbidden_scope}.yml")
            self.assertTrue(
                any("extra write permissions" in e for e in errs_scope),
                f"Expected failure for {forbidden_scope}: write, got {errs_scope!r}",
            )

        # 1c. Full verify_tier2_plugin_publishing() gate passes with local reusable workflows, dependabot, and constraints.
        tier2_res = ci_verify.verify_tier2_plugin_publishing()
        self.assertTrue(tier2_res["ok"], f"verify_tier2_plugin_publishing failed: {tier2_res['errors']}")

        # 2. Workflow-level id-token: write fails closed.
        bad_top = (
            "name: Bad\n"
            "permissions:\n"
            "  contents: read\n"
            "  id-token: write\n"
            "jobs:\n"
            "  pub:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      id-token: write\n"
            "    steps: []\n"
        )
        errs_top = ci_verify._check_oidc_id_token_job_scoped(bad_top, "bad.yml")
        self.assertTrue(any("top level" in e for e in errs_top), errs_top)

        # 3. Workflow-level write-all fails closed.
        bad_all = (
            "name: BadAll\n"
            "permissions: write-all\n"
            "jobs:\n"
            "  pub:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      id-token: write\n"
            "    steps: []\n"
        )
        errs_all = ci_verify._check_oidc_id_token_job_scoped(bad_all, "bad_all.yml")
        self.assertTrue(any("write-all" in e for e in errs_all), errs_all)

        # 4. OIDC job with extra write permissions fails closed.
        bad_extra = (
            "name: BadExtra\n"
            "permissions:\n"
            "  contents: read\n"
            "jobs:\n"
            "  pub:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      id-token: write\n"
            "      contents: write\n"
            "    steps: []\n"
        )
        errs_extra = ci_verify._check_oidc_id_token_job_scoped(bad_extra, "bad_extra.yml")
        self.assertTrue(any("extra write permissions" in e for e in errs_extra), errs_extra)

        # 5. Protocol-relative URL check allows real app HTML (with JS // comments) and blocks protocol-relative sinks.
        real_html = (REPO_ROOT / "src/omnibus_engine/mcp/assets/omnibus-app.html").read_text(encoding="utf-8")
        self.assertEqual(ci_verify._find_ui_external_urls(real_html), [])
        self.assertEqual(ci_verify._find_ui_external_urls("<script>// safe comment\nconst a = 1;</script>"), [])

        for bad_snippet in (
            '<script src="//cdn.example/app.js"></script>',
            "<link rel='stylesheet' href='//cdn.example/style.css'>",
            "<img src=//cdn.example/pixel.png>",
            "background: url(//cdn.example/bg.png);",
            'background: url("//cdn.example/bg.png");',
            'fetch("//api.example/leak")',
            "fetch('//api.example/leak')",
            "fetch(`//api.example/leak`)",
            '<a href="https://example.com">x</a>',
            '<a href="http://example.com">x</a>',
        ):
            self.assertTrue(
                ci_verify._find_ui_external_urls(bad_snippet),
                f"Expected external/protocol-relative URL rejection for: {bad_snippet!r}",
            )

    def test_generic_and_local_hygiene_rules_in_ci_verify_and_dist_builder(self) -> None:
        """Ensure built-in rules stay strictly generic and pluggable local-only rules fail closed."""
        ci_verify = _load_script_module("ci_verify.py", "supply_chain_ci_leak_mod")
        dist_builder = _load_script_module("build_plugin_dist.py", "supply_chain_dist_leak_mod")

        expected_generic_ids = {
            "private_lan_ip",
            "gitlab_pat",
            "github_pat",
            "aws_key",
            "private_key_block",
        }
        self.assertEqual({name for name, _pat in ci_verify._OPSEC_PATTERNS}, expected_generic_ids)
        self.assertEqual({name for name, _pat in dist_builder._OPSEC_PATTERNS}, expected_generic_ids)
        self.assertFalse(hasattr(ci_verify, "_AUTHORING_AND_REVIEW_LEAK_PATTERNS"))
        self.assertFalse(hasattr(dist_builder, "_AUTHORING_AND_REVIEW_LEAK_PATTERNS"))

        secret_gl = "glp" + "at-" + ("x" * 22)
        secret_gh = "gh" + "p_" + ("a" * 24)
        secret_aws = "AKI" + "A" + ("Z" * 16)
        secret_pem = "-----BEGIN RSA PRIVA" + "TE KEY-----"

        generic_probes = (
            ("docs/net.md", "Host 19" + "2.16" + "8.1.42"),
            ("docs/sec.md", f"tok={secret_gl}"),
            ("docs/sec.md", f"tok={secret_gh}"),
            ("docs/sec.md", f"key={secret_aws}"),
            ("docs/key.pem", secret_pem),
            (".omnibus-hygiene.local.json", "{}"),
            ("config/custom.hygiene.local.json", "{}"),
        )
        for rel, body in generic_probes:
            ci_hits = ci_verify.scan_public_leak_text(rel, body, include_default_local_rules=False)
            self.assertTrue(ci_hits, f"ci_verify failed to flag generic leak ({rel!r}, {body!r})")
            dist_hits = dist_builder.scan_dist_leak_text(rel, body, include_default_local_rules=False)
            self.assertTrue(dist_hits, f"build_plugin_dist failed to flag generic leak ({rel!r}, {body!r})")

        # Pluggable synthetic local rules file enforces custom domain/codename rules on paths and content.
        with tempfile.TemporaryDirectory(prefix="omnibus-local-hygiene-gate-") as tmp:
            rules_path = Path(tmp) / "synthetic-rules.json"
            rules_path.write_text(
                json.dumps({
                    "schema_version": "1",
                    "rules": [
                        {
                            "id": "synthetic_codename",
                            "pattern": r"(?i)\bacme_secret_codename\b",
                            "targets": ["path", "content", "commit_msg"],
                        },
                        {
                            "id": "synthetic_corp_domain",
                            "pattern": r"(?i)\b(?:[a-z0-9-]+\.)?corp-internal\.invalid\b",
                            "targets": ["path", "content", "commit_msg"],
                        },
                        {
                            "id": "synthetic_review_batch",
                            "pattern": r"(?i)\breview_batch_99\b",
                            "targets": ["path", "content", "commit_msg"],
                        },
                    ],
                }) + "\n",
                encoding="utf-8",
                newline="\n",
            )

            synthetic_probes = (
                ("docs/notes.md", "Summary from acme_secret_codename rollout"),
                ("docs/notes.md", "Mirror host svc.corp-internal.invalid"),
                ("docs/review_batch_99.md", "# clean body"),
            )
            for rel, body in synthetic_probes:
                self.assertEqual(ci_verify.scan_public_leak_text(rel, body, include_default_local_rules=False), [])
                self.assertEqual(dist_builder.scan_dist_leak_text(rel, body, include_default_local_rules=False), [])
                self.assertTrue(
                    ci_verify.scan_public_leak_text(
                        rel, body, rules_files=[rules_path], include_default_local_rules=False
                    ),
                    f"ci_verify failed to flag synthetic local rule ({rel!r}, {body!r})",
                )
                self.assertTrue(
                    dist_builder.scan_dist_leak_text(
                        rel, body, rules_files=[rules_path], include_default_local_rules=False
                    ),
                    f"build_plugin_dist failed to flag synthetic local rule ({rel!r}, {body!r})",
                )

            # Legitimate host-integration identifiers and DLP env-var denylists must never false-positive.
            allowed_samples = (
                ("README.md", "Run `omnibus integrate claude-code` for Claude Code and Claude Desktop."),
                ("docs/OPERATOR_GUIDE.md", "Host config lives at .claude/settings.local.json alongside VS Code and Cursor."),
                ("src/omnibus_engine/harvesters/sources.py", 'FORBIDDEN_ENV = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY")'),
            )
            for rel, body in allowed_samples:
                self.assertEqual(
                    ci_verify.scan_public_leak_text(rel, body, rules_files=[rules_path], include_default_local_rules=False),
                    [],
                    f"ci_verify falsely flagged legitimate text ({rel!r}, {body!r})",
                )
                self.assertEqual(
                    dist_builder.scan_dist_leak_text(rel, body, rules_files=[rules_path], include_default_local_rules=False),
                    [],
                    f"build_plugin_dist falsely flagged legitimate text ({rel!r}, {body!r})",
                )

            # End-to-end validate_plugin_dist rejects synthetic local-rule leaks and forbidden local rules files.
            dist_dir = Path(tmp) / "omnibus-plugin"
            built = dist_builder.build_plugin_dist(
                dist_dir,
                repo_root=REPO_ROOT,
                clean=True,
                validate=True,
                rules_files=[rules_path],
                include_default_local_rules=False,
            )
            self.assertTrue(built["ok"], f"Clean dist build failed: {built}")
            self.assertEqual(built["validation"]["local_rules_loaded"], 3)

            leaked_doc = dist_dir / "docs" / "review_batch_99.md"
            leaked_doc.parent.mkdir(parents=True, exist_ok=True)
            leaked_doc.write_text("Endpoint svc.corp-internal.invalid\n", encoding="utf-8", newline="\n")
            post_val = dist_builder.validate_plugin_dist(
                dist_dir,
                rules_files=[rules_path],
                include_default_local_rules=False,
            )
            self.assertFalse(post_val["ok"])
            self.assertTrue(any("synthetic_corp_domain" in err for err in post_val["errors"]), post_val["errors"])
            leaked_doc.unlink()

            planted_rules = dist_dir / ".omnibus-hygiene.local.json"
            planted_rules.write_text('{"schema_version": "1", "rules": []}\n', encoding="utf-8", newline="\n")
            planted_val = dist_builder.validate_plugin_dist(dist_dir, include_default_local_rules=False)
            self.assertFalse(planted_val["ok"])
            self.assertTrue(any("forbidden_local_rules_file" in err for err in planted_val["errors"]), planted_val["errors"])

        # Live repository scan must report zero generic or workstation local-rule leaks.
        self.assertEqual(ci_verify.verify_opsec_and_zero_leaks(), [])


class TestP2AppUiAndMarketplaceDocs(unittest.TestCase):
    """Verify gated custom HTML override, SEP-1865 UI hardening, and standalone plugin doc parity."""

    def test_app_ui_gates_custom_html_override_behind_dev_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-app-html-") as tmp:
            custom_path = Path(tmp) / "custom-app.html"
            custom_path.write_text('<html><script>const v = "__OMNIBUS_VERSION__";</script>CUSTOM_MARKER</html>\n', encoding="utf-8")

            # Without OMNIBUS_ALLOW_CUSTOM_APP_HTML=1, OMNIBUS_APP_HTML MUST be ignored.
            for gate_val in ("", "0", "false", "true", "yes"):
                env = {"OMNIBUS_APP_HTML": str(custom_path), "OMNIBUS_ALLOW_CUSTOM_APP_HTML": gate_val}
                with mock.patch.dict(os.environ, env, clear=False):
                    html = load_app_html()
                self.assertNotIn("CUSTOM_MARKER", html, f"Gate value {gate_val!r} should NOT allow override")
                self.assertIn("Omnibus Inspector", html)

            # With explicit OMNIBUS_ALLOW_CUSTOM_APP_HTML=1, override loads with dynamic version injection.
            with mock.patch.dict(
                os.environ,
                {"OMNIBUS_APP_HTML": str(custom_path), "OMNIBUS_ALLOW_CUSTOM_APP_HTML": "1"},
                clear=False,
            ):
                custom_html = load_app_html()
            self.assertIn("CUSTOM_MARKER", custom_html)
            self.assertIn(f'"{__version__}"', custom_html)
            self.assertNotIn("__OMNIBUS_VERSION__", custom_html)

    def test_omnibus_app_html_security_a11y_timeout_theme_and_tier_selector(self) -> None:
        html_path = REPO_ROOT / "src/omnibus_engine/mcp/assets/omnibus-app.html"
        raw = html_path.read_bytes()
        self.assertNotIn(b"\r\n", raw)
        html = raw.decode("utf-8")

        # Air-gap & XSS invariants.
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertNotIn("innerHTML", html)
        self.assertNotIn("eval(", html)

        # 1. Control-plane links display parsed hostname to prevent label spoofing.
        self.assertIn("new URL(String(lnk.url)).hostname", html)
        self.assertIn('displayLabel + " (" + host + ")"', html)

        # 2. Tier selector defaults to personal instead of hardcoded company.
        self.assertIn('id="srcTierSelect"', html)
        self.assertIn('<option value="personal" selected>personal</option>', html)
        self.assertIn('<option value="group">group</option>', html)
        self.assertIn('<option value="company">company</option>', html)
        self.assertNotIn('type: "git_repo", tier: "company"', html)
        self.assertIn('type: "git_repo", tier: stier', html)

        # 3. Light theme luminance inference + prefers-color-scheme: light standalone preview fallback.
        self.assertIn("@media (prefers-color-scheme: light)", html)
        self.assertIn("function inferThemeFromColor(", html)
        self.assertIn("0.2126 * r + 0.7152 * g + 0.0722 * b", html)

        # 4. 30-second sendRequest timeout & cleanup on reply.
        self.assertIn("const REQUEST_TIMEOUT_MS = 30000;", html)
        self.assertIn("MCP host request timed out after 30s", html)
        self.assertIn("window.clearTimeout(h.timer)", html)

        # 5. ARIA tab/tabpanel semantics on all 5 tabs and panels.
        for tab_name in ("overrides", "sources", "graph", "obsidian", "metrics"):
            self.assertIn(f'id="tab-{tab_name}"', html)
            self.assertIn(f'aria-controls="panel-{tab_name}"', html)
            self.assertIn(f'id="panel-{tab_name}" role="tabpanel" aria-labelledby="tab-{tab_name}"', html)
        self.assertIn('role="tab"', html)
        self.assertIn('aria-selected="true"', html)
        self.assertIn('setAttribute("aria-selected"', html)

        # 6. Verify embedded JS parses with zero syntax errors if Node is available.
        node_bin = shutil.which("node") or shutil.which("agy-node")
        if node_bin:
            match = re.search(r"<script>\s*(.*?)\s*</script>", html, re.DOTALL)
            self.assertIsNotNone(match)
            assert match is not None
            with tempfile.TemporaryDirectory(prefix="omnibus-app-js-") as tmp:
                js_path = Path(tmp) / "app.js"
                js_path.write_text(match.group(1), encoding="utf-8", newline="\n")
                proc = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, f"JS syntax check failed:\n{proc.stderr}")

    def test_plugin_docs_mirrored_identically_standalone_safe_and_unified_benchmark(self) -> None:
        pairs = (
            ("plugin/README.md", "src/omnibus_engine/plugin_bundle/README.md"),
            ("plugin/plugin.json", "src/omnibus_engine/plugin_bundle/plugin.json"),
            ("plugin/skills/omnibus-kg/SKILL.md", "src/omnibus_engine/plugin_bundle/skills/omnibus-kg/SKILL.md"),
        )
        for src_rel, dst_rel in pairs:
            src_bytes = (REPO_ROOT / src_rel).read_bytes()
            dst_bytes = (REPO_ROOT / dst_rel).read_bytes()
            self.assertNotIn(b"\r\n", src_bytes, f"CRLF found in {src_rel}")
            self.assertEqual(src_bytes, dst_bytes, f"Byte drift between {src_rel} and {dst_rel}")

        plugin_readme = (REPO_ROOT / "plugin/README.md").read_text(encoding="utf-8")
        plugin_json = json.loads((REPO_ROOT / "plugin/plugin.json").read_text(encoding="utf-8"))
        skill_md = (REPO_ROOT / "plugin/skills/omnibus-kg/SKILL.md").read_text(encoding="utf-8")

        # Broken relative links and dist-excluded local instructions are eliminated.
        for forbidden in (
            "../docs/PLUGIN_PUBLISHING_ROADMAP.md",
            "../docs/DEMO_WALKTHROUGH.md",
            "(marketplace.template.json)",
            "python scripts/demo_quickstart.py",
            "python scripts/benchmark_mcp_and_hooks.py",
            "--path examples/sample-vault",
            "--vault examples/sample-vault",
            "agy plugin install ./plugin",
            "pip install -e .",
            "hooks.template.json",
        ):
            self.assertNotIn(forbidden, plugin_readme, f"Stale/broken snippet left in plugin/README.md: {forbidden!r}")

        self.assertNotIn("pip install -e .", skill_md)
        self.assertIn("https://github.com/nahallacman/omnibus/blob/main/docs/PLUGIN_PUBLISHING_ROADMAP.md", plugin_readme)
        self.assertIn("https://github.com/nahallacman/omnibus/blob/main/docs/DEMO_WALKTHROUGH.md", plugin_readme)
        self.assertIn("https://github.com/nahallacman/omnibus/blob/main/scripts/benchmark_mcp_and_hooks.py", plugin_readme)
        self.assertIn("https://github.com/nahallacman/omnibus/blob/main/scripts/benchmark_mcp_and_hooks.py", skill_md)
        self.assertIn("agy plugin install https://github.com/nahallacman/omnibus-plugin", plugin_readme)

        # Unified token-savings claim across plugin.json, SKILL.md, and plugin/README.md.
        for label, text in (
            ("plugin/plugin.json", str(plugin_json["description"])),
            ("plugin/skills/omnibus-kg/SKILL.md", skill_md),
            ("plugin/README.md", plugin_readme),
        ):
            self.assertIn("99.6%", text, f"Expected unified 99.6% benchmark figure in {label}")
            self.assertNotIn(">95%", text, f"Conflicting >95% claim found in {label}")
            self.assertNotIn(">98%", text, f"Conflicting >98% claim found in {label}")


if __name__ == "__main__":
    unittest.main()
