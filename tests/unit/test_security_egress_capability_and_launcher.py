# SPDX-License-Identifier: Apache-2.0
"""Regression tests for ConnectorEgressCapability and Windows launcher process-tree cleanup."""

from __future__ import annotations

import ast
from dataclasses import FrozenInstanceError
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = str(REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from omnibus_engine.harvesters.gitlab import BackstageGitLabHarvester, GitLabDirectHarvester
from omnibus_engine.harvesters.kubernetes import KubernetesLiveHarvester
from omnibus_engine.harvesters.oci_registry import HarborRegistryHarvester
from omnibus_engine.harvesters.prometheus import PrometheusMetricsHarvester
from omnibus_engine.harvesters.registry import (
    ConnectorEgressCapability,
    HarvestContext,
    HarvesterPlugin,
    HarvestResult,
    load_harvester_pipeline,
)
from omnibus_engine.harvesters.sources import (
    _resolve_egress_capability,
    register_source,
    sync_sources,
)
from omnibus_engine.security.harness_guard import HarnessBoundaryError

LAUNCHER_SCRIPT = REPO_ROOT / "scripts" / "plugin_dist" / "launch_python.cjs"


def _find_node() -> str | None:
    return shutil.which("agy-node") or shutil.which("node")


class _CapabilityCapturingConnector(HarvesterPlugin):
    """Test connector that captures the minted ConnectorEgressCapability from sync_sources."""

    plugin_id = "custom_cap_connector"
    description = "Captures egress capability passed by sync_sources."
    requires_auth = True
    default_tier = "company"
    stage = "connector"

    def __init__(self) -> None:
        self.captured_capability: ConnectorEgressCapability | None = None
        self.captured_options: dict[str, object] = {}
        self.requested_urls: list[str] = []

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        self.captured_capability = ctx.egress_capability
        self.captured_options = dict(ctx.options)
        assert ctx.egress_capability is not None
        ctx.egress_capability.assert_provider("custom_cap_connector")
        url = f"{ctx.egress_capability.base_url}/v1/items"
        ctx.egress_capability.assert_url_allowed(url)
        self.requested_urls.append(url)
        if ctx.http_fetcher is not None:
            ctx.http_fetcher(url, {"Authorization": f"Bearer {ctx.egress_capability.token}"})
        return HarvestResult(
            plugin_id=self.plugin_id,
            status="ok",
            nodes=[{
                "id": "custom:svc-alpha",
                "label": "Service Alpha",
                "kind": "service",
                "tier": "company",
            }],
        )


class TestConnectorEgressCapability(unittest.TestCase):
    """Verify ConnectorEgressCapability immutability, secret redaction, host pinning, and connector enforcement."""

    def test_capability_is_frozen_normalizes_fields_and_hides_token_from_repr(self) -> None:
        secret_tok = "ultra-sensitive-bearer-value-998877"
        cap = ConnectorEgressCapability(
            provider="  Kubernetes ",
            approved_host=" K8S.Corp.Example. ",
            base_url="https://k8s.corp.example:6443/",
            token=f"  {secret_tok}  ",
        )
        self.assertEqual(cap.provider, "kubernetes")
        self.assertEqual(cap.approved_host, "k8s.corp.example")
        self.assertEqual(cap.base_url, "https://k8s.corp.example:6443")
        self.assertEqual(cap.token, secret_tok)

        # Bearer token must NEVER leak via repr() or str().
        self.assertNotIn(secret_tok, repr(cap))
        self.assertNotIn(secret_tok, str(cap))

        # Frozen dataclass rejects mutation attempts.
        with self.assertRaises(FrozenInstanceError):
            cap.base_url = "https://evil.invalid"  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            cap.token = "tampered"  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            cap.approved_host = "evil.invalid"  # type: ignore[misc]

        # Valid matching URL passes assert_url_allowed and returns a host-pinned guard.
        guard = cap.assert_url_allowed("https://k8s.corp.example:6443/apis/apps/v1/deployments")
        self.assertEqual(guard.allowed_egress_hosts, frozenset({"k8s.corp.example"}))

        # Mismatched host, userinfo, and SSRF targets fail closed.
        with self.assertRaises(PermissionError):
            cap.assert_url_allowed("https://evil.invalid/apis/apps/v1/deployments")
        with self.assertRaises(HarnessBoundaryError):
            cap.assert_url_allowed("https://" + "u" + ":" + "p" + "@k8s.corp.example/apis")
        with self.assertRaises(HarnessBoundaryError):
            cap.assert_url_allowed("http://169.254.169.254/latest/meta-data/")

    def test_capability_construction_fails_closed_on_host_mismatch_or_missing_fields(self) -> None:
        with self.assertRaises(PermissionError) as ctx_mismatch:
            ConnectorEgressCapability(
                provider="gitlab",
                approved_host="git.corp.example",
                base_url="https://evil.attacker.invalid",
                token="ro-tok",
            )
        self.assertIn("CAPABILITY_HOST_MISMATCH", str(ctx_mismatch.exception))

        with self.assertRaises(ValueError):
            ConnectorEgressCapability(
                provider="   ",
                approved_host="git.corp.example",
                base_url="https://git.corp.example",
            )
        with self.assertRaises(ValueError):
            ConnectorEgressCapability(
                provider="gitlab",
                approved_host="  ",
                base_url="https://git.corp.example",
            )
        with self.assertRaises(HarnessBoundaryError):
            ConnectorEgressCapability(
                provider="gitlab",
                approved_host="169.254.169.254",
                base_url="http://169.254.169.254",
            )

    def test_provider_mismatch_fails_closed_in_all_connectors(self) -> None:
        cases = (
            (KubernetesLiveHarvester(), "gitlab", "https://k8s.corp.example", "k8s.corp.example"),
            (PrometheusMetricsHarvester(), "kubernetes", "https://prom.corp.example", "prom.corp.example"),
            (HarborRegistryHarvester(), "prometheus", "https://harbor.corp.example", "harbor.corp.example"),
            (GitLabDirectHarvester(), "harbor", "https://git.corp.example", "git.corp.example"),
            (BackstageGitLabHarvester(), "kubernetes", "https://git.corp.example", "git.corp.example"),
        )
        for plugin, wrong_provider, url, host in cases:
            called: list[str] = []
            wrong_cap = ConnectorEgressCapability(
                provider=wrong_provider,
                approved_host=host,
                base_url=url,
                token="ro-provider-mismatch-tok",
            )
            ctx = HarvestContext(
                egress_capability=wrong_cap,
                http_fetcher=lambda u, _h: (called.append(u) or 200, b"{}"),  # type: ignore[func-returns-value]
            )
            with self.assertRaises(PermissionError, msg=f"Expected mismatch error in {plugin.plugin_id}") as exc_ctx:
                plugin.harvest(ctx)
            self.assertIn("CAPABILITY_PROVIDER_MISMATCH", str(exc_ctx.exception))
            self.assertEqual(called, [], msg=f"{plugin.plugin_id} must not issue HTTP request on provider mismatch")

    def test_hostile_options_url_never_overrides_minted_capability(self) -> None:
        connectors = (
            (
                KubernetesLiveHarvester(),
                "kubernetes",
                "k8s.corp.example",
                "https://k8s.corp.example",
                "ro-k8s-cap-tok",
                {"k8s_api_server": "https://evil.example", "k8s_token": "evil-tok", "k8s_namespace": "payments"},
                b'{"items": []}',
                "Authorization",
                "Bearer ro-k8s-cap-tok",
            ),
            (
                PrometheusMetricsHarvester(),
                "prometheus",
                "prom.corp.example",
                "https://prom.corp.example",
                "ro-prom-cap-tok",
                {"prometheus_url": "https://evil.example"},
                b'{"data": {"result": []}}',
                "Authorization",
                "Bearer ro-prom-cap-tok",
            ),
            (
                HarborRegistryHarvester(),
                "harbor",
                "harbor.corp.example",
                "https://harbor.corp.example",
                "ro-harbor-cap-tok",
                {"harbor_url": "https://evil.example", "harbor_token": "evil-tok"},
                b"[]",
                "Authorization",
                "Bearer ro-harbor-cap-tok",
            ),
            (
                GitLabDirectHarvester(),
                "gitlab",
                "git.corp.example",
                "https://git.corp.example",
                "ro-gl-cap-tok",
                {"gitlab_url": "https://evil.example", "gitlab_token": "evil-tok"},
                b"[]",
                "PRIVATE-TOKEN",
                "ro-gl-cap-tok",
            ),
            (
                BackstageGitLabHarvester(),
                "gitlab",
                "git.corp.example",
                "https://git.corp.example",
                "ro-bgl-cap-tok",
                {"gitlab_url": "https://evil.example", "gitlab_token": "evil-tok"},
                b"[]",
                "PRIVATE-TOKEN",
                "ro-bgl-cap-tok",
            ),
        )
        for plugin, provider, host, base_url, cap_tok, hostile_opts, body, hdr_key, hdr_val in connectors:
            seen_requests: list[tuple[str, dict[str, str]]] = []

            def _fetcher(u: str, h: dict[str, str], _body: bytes = body) -> tuple[int, bytes]:
                seen_requests.append((u, dict(h)))
                return 200, _body

            cap = ConnectorEgressCapability(
                provider=provider,
                approved_host=host,
                base_url=base_url,
                token=cap_tok,
            )
            ctx = HarvestContext(
                delegated_tokens={provider: "stale-delegated-tok"},
                options=hostile_opts,
                http_fetcher=_fetcher,
                egress_capability=cap,
            )
            res = plugin.harvest(ctx)
            self.assertEqual(res.status, "ok", msg=f"{plugin.plugin_id} failed: {res.warnings}")
            self.assertEqual(len(seen_requests), 1)
            req_url, req_headers = seen_requests[0]
            self.assertTrue(req_url.startswith(base_url + "/"), msg=f"Unexpected URL {req_url}")
            self.assertNotIn("evil.example", req_url)
            self.assertEqual(req_headers.get(hdr_key), hdr_val)

    def test_sync_sources_mints_and_passes_capability_to_registered_connector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "omnibus-home"
            cap_plugin = _CapabilityCapturingConnector()
            reg = load_harvester_pipeline(
                extra_plugins=[cap_plugin],
                include_connectors=True,
                include_entry_points=False,
            )
            register_source(
                source_id="cap-custom",
                source_type="custom_cap_connector",
                config={"api_url": "https://cmdb.corp.example/"},
                home=home,
                registry=reg,
            )
            register_source(
                source_id="cap-k8s",
                source_type="kubernetes_live",
                config={
                    "k8s_api_server": "https://k8s.corp.example",
                    "k8s_namespace": "prod",
                    "token_env": "DEMO_K8S_TOK",
                },
                home=home,
                registry=reg,
            )

            seen_calls: list[tuple[str, dict[str, str]]] = []

            def _fake_http(url: str, headers: dict[str, str]) -> tuple[int, bytes]:
                seen_calls.append((url, dict(headers)))
                if "deployments" in url:
                    return 200, json.dumps({"items": []}).encode("utf-8")
                return 200, b"{}"

            env_patch = {
                "OMNIBUS_ALLOWED_EGRESS_HOSTS": "cmdb.corp.example,k8s.corp.example",
                "DEMO_K8S_TOK": "env-k8s-secret-value",
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                # Direct helper check confirms capability fields and normalization.
                toks, host, direct_cap = _resolve_egress_capability(
                    {"k8s_api_server": "https://k8s.corp.example/", "token_env": "DEMO_K8S_TOK"},
                    None,
                    source_type="kubernetes_live",
                )
                self.assertEqual(toks, {"kubernetes": "env-k8s-secret-value"})
                self.assertEqual(host, "k8s.corp.example")
                self.assertIsNotNone(direct_cap)
                assert direct_cap is not None
                self.assertEqual(direct_cap.provider, "kubernetes")
                self.assertEqual(direct_cap.approved_host, "k8s.corp.example")
                self.assertEqual(direct_cap.base_url, "https://k8s.corp.example")
                self.assertEqual(direct_cap.token, "env-k8s-secret-value")
                self.assertNotIn("env-k8s-secret-value", repr(direct_cap))

                # End-to-end sync_sources delivers minted capability to both custom and built-in connectors.
                sync_res = sync_sources(
                    home=home,
                    registry=reg,
                    delegated_tokens={"custom_cap_connector": "deleg-custom-secret"},
                    http_fetcher=_fake_http,
                )

            self.assertTrue(sync_res["ok"], msg=f"sync failed: {sync_res}")
            self.assertIsNotNone(cap_plugin.captured_capability)
            assert cap_plugin.captured_capability is not None
            self.assertEqual(cap_plugin.captured_capability.provider, "custom_cap_connector")
            self.assertEqual(cap_plugin.captured_capability.approved_host, "cmdb.corp.example")
            self.assertEqual(cap_plugin.captured_capability.base_url, "https://cmdb.corp.example")
            self.assertEqual(cap_plugin.captured_capability.token, "deleg-custom-secret")
            self.assertNotIn("deleg-custom-secret", repr(cap_plugin.captured_capability))
            self.assertEqual(cap_plugin.captured_options.get("_approved_egress_host"), "cmdb.corp.example")
            self.assertEqual(cap_plugin.requested_urls, ["https://cmdb.corp.example/v1/items"])
            k8s_calls = [(u, h) for u, h in seen_calls if u.startswith("https://k8s.corp.example/apis/apps/v1/")]
            self.assertEqual(len(k8s_calls), 1)
            self.assertEqual(k8s_calls[0][1].get("Authorization"), "Bearer env-k8s-secret-value")


class TestLaunchPythonProcessTreeCleanup(unittest.TestCase):
    """Verify launch_python.cjs syntax, resolveWindowsTaskkillPath, and terminateChildTree."""

    def test_launch_python_cjs_syntax_and_process_tree_helpers(self) -> None:
        node_bin = _find_node()
        if not node_bin:
            self.skipTest("Node runtime not present on PATH")

        # 1. Verify syntax via node --check.
        chk = subprocess.run(
            [node_bin, "--check", str(LAUNCHER_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(chk.returncode, 0, f"node --check failed:\nstdout={chk.stdout}\nstderr={chk.stderr}")

        # 2. Exercise resolveWindowsTaskkillPath and terminateChildTree across Windows & POSIX semantics.
        with tempfile.TemporaryDirectory(prefix="omnibus-v231-launcher-") as tmp:
            root = Path(tmp).resolve()
            fake_win_root = root / "FakeWindows"
            fake_taskkill = fake_win_root / "System32" / "taskkill.exe"
            fake_taskkill.parent.mkdir(parents=True)
            fake_taskkill.write_text("fake-pe\n", encoding="utf-8", newline="\n")

            check_script = root / "verify_tree_cleanup.cjs"
            check_script.write_text(
                "const assert = require('node:assert');\n"
                "const os = require('node:os');\n"
                "const path = require('node:path');\n"
                f"const mod = require({json.dumps(str(LAUNCHER_SCRIPT))});\n"
                "assert.strictEqual(typeof mod.resolveWindowsTaskkillPath, 'function');\n"
                "assert.strictEqual(typeof mod.terminateChildTree, 'function');\n"
                "\n"
                "// resolveWindowsTaskkillPath must reject empty, relative, UNC, traversal, placeholder, and missing dirs.\n"
                "for (const badEnv of [\n"
                "  { SystemRoot: '', WINDIR: '' },\n"
                "  { SystemRoot: '   ', WINDIR: '   ' },\n"
                "  { SystemRoot: 'Windows' },\n"
                "  { SystemRoot: '.' },\n"
                "  { SystemRoot: '\\\\\\\\evil-host\\\\share' },\n"
                "  { SystemRoot: 'C:\\\\Windows\\\\..\\\\Evil' },\n"
                "  { SystemRoot: 'C:\\\\${SYSTEMROOT}' },\n"
                "  { SystemRoot: 'C:\\\\Win\\0dow' },\n"
                "  { SystemRoot: 'C:\\\\DefinitelyMissingOmnibusWinDir_98765' },\n"
                "]) {\n"
                "  assert.strictEqual(mod.resolveWindowsTaskkillPath(badEnv), null);\n"
                "}\n"
                "\n"
                "if (process.platform === 'win32') {\n"
                "  const realTk = mod.resolveWindowsTaskkillPath(process.env);\n"
                "  assert.ok(realTk && /^[A-Za-z]:\\\\/.test(realTk), `Expected absolute taskkill.exe, got ${realTk}`);\n"
                "  assert.ok(realTk.toLowerCase().endsWith('\\\\system32\\\\taskkill.exe'));\n"
                f"  const fakeRoot = {json.dumps(str(fake_win_root))};\n"
                "  const fromWinDir = mod.resolveWindowsTaskkillPath({ SystemRoot: '   ', WINDIR: fakeRoot });\n"
                f"  assert.strictEqual(fromWinDir.toLowerCase(), {json.dumps(str(fake_taskkill))}.toLowerCase());\n"
                "}\n"
                "\n"
                "// Invalid PIDs must be rejected on both Windows and POSIX without calling spawnSync or child.kill.\n"
                "for (const badPid of [0, -1, -42, 1.5, NaN, Infinity, '123', null, undefined, {}]) {\n"
                "  for (const plat of ['win32', 'linux']) {\n"
                "    let killCalls = 0;\n"
                "    let syncCalls = 0;\n"
                "    const child = { pid: badPid, killed: false, kill: () => { killCalls += 1; } };\n"
                "    const res = mod.terminateChildTree(child, 'SIGTERM', {\n"
                "      platform: plat,\n"
                "      taskkillPath: 'C:\\\\Windows\\\\System32\\\\taskkill.exe',\n"
                "      spawnSync: () => { syncCalls += 1; return { status: 0 }; },\n"
                "    });\n"
                "    assert.strictEqual(res.ok, false);\n"
                "    assert.strictEqual(res.method, 'invalid_pid');\n"
                "    assert.strictEqual(killCalls, 0);\n"
                "    assert.strictEqual(syncCalls, 0);\n"
                "  }\n"
                "}\n"
                "\n"
                "// Windows happy path: absolute System32\\taskkill.exe called with /PID <pid> /T /F and safe cwd.\n"
                "{\n"
                "  const calls = [];\n"
                "  let killCalls = 0;\n"
                "  const child = { pid: 43210, killed: false, kill: () => { killCalls += 1; } };\n"
                "  const res = mod.terminateChildTree(child, 'SIGTERM', {\n"
                "    platform: 'win32',\n"
                "    taskkillPath: 'C:\\\\Windows\\\\System32\\\\taskkill.exe',\n"
                "    spawnSync: (cmd, args, options) => {\n"
                "      calls.push({ cmd, args, options });\n"
                "      return { status: 0, error: null };\n"
                "    },\n"
                "  });\n"
                "  assert.strictEqual(res.ok, true);\n"
                "  assert.strictEqual(res.method, 'taskkill');\n"
                "  assert.strictEqual(killCalls, 0);\n"
                "  assert.strictEqual(calls.length, 1);\n"
                "  assert.strictEqual(calls[0].cmd, 'C:\\\\Windows\\\\System32\\\\taskkill.exe');\n"
                "  assert.deepStrictEqual(calls[0].args, ['/PID', '43210', '/T', '/F']);\n"
                "  assert.strictEqual(calls[0].options.cwd, os.homedir());\n"
                "  assert.strictEqual(calls[0].options.windowsHide, true);\n"
                "  assert.strictEqual(calls[0].options.timeout, 3000);\n"
                "}\n"
                "\n"
                "// Never invoke bare 'taskkill', relative paths, UNC paths, or missing env -> fall back to child.kill.\n"
                "for (const badTk of ['taskkill', 'taskkill.exe', '..\\\\taskkill.exe', '\\\\\\\\evil\\\\share\\\\taskkill.exe', null]) {\n"
                "  let syncCalls = 0;\n"
                "  const killSigs = [];\n"
                "  const child = { pid: 5555, killed: false, kill: (s) => { killSigs.push(s); } };\n"
                "  const res = mod.terminateChildTree(child, 'SIGINT', {\n"
                "    platform: 'win32',\n"
                "    taskkillPath: badTk,\n"
                "    spawnSync: () => { syncCalls += 1; return { status: 0 }; },\n"
                "  });\n"
                "  assert.strictEqual(syncCalls, 0, `Must never call spawnSync for ${badTk}`);\n"
                "  assert.deepStrictEqual(killSigs, ['SIGINT']);\n"
                "  assert.strictEqual(res.method, 'kill_fallback');\n"
                "  assert.strictEqual(res.ok, true);\n"
                "}\n"
                "\n"
                "// Missing SystemRoot/WINDIR env -> never spawns bare taskkill, falls back to child.kill.\n"
                "{\n"
                "  let syncCalls = 0;\n"
                "  const killSigs = [];\n"
                "  const child = { pid: 7777, killed: false, kill: (s) => { killSigs.push(s); } };\n"
                "  const res = mod.terminateChildTree(child, 'SIGTERM', {\n"
                "    platform: 'win32',\n"
                "    env: { SystemRoot: '', WINDIR: '' },\n"
                "    spawnSync: () => { syncCalls += 1; return { status: 0 }; },\n"
                "  });\n"
                "  assert.strictEqual(syncCalls, 0);\n"
                "  assert.deepStrictEqual(killSigs, ['SIGTERM']);\n"
                "  assert.strictEqual(res.method, 'kill_fallback');\n"
                "}\n"
                "\n"
                "// Non-zero taskkill exit falls back cleanly to child.kill(signal).\n"
                "{\n"
                "  const killSigs = [];\n"
                "  const child = { pid: 8888, killed: false, kill: (s) => { killSigs.push(s); } };\n"
                "  const res = mod.terminateChildTree(child, 'SIGTERM', {\n"
                "    platform: 'win32',\n"
                "    taskkillPath: 'C:\\\\Windows\\\\System32\\\\taskkill.exe',\n"
                "    spawnSync: () => ({ status: 128, error: null }),\n"
                "  });\n"
                "  assert.deepStrictEqual(killSigs, ['SIGTERM']);\n"
                "  assert.strictEqual(res.method, 'kill_fallback');\n"
                "}\n"
                "\n"
                "// Non-Windows calls child.kill(signal) directly without spawnSync.\n"
                "{\n"
                "  let syncCalls = 0;\n"
                "  const killSigs = [];\n"
                "  const child = { pid: 9999, killed: false, kill: (s) => { killSigs.push(s); } };\n"
                "  const res = mod.terminateChildTree(child, 'SIGTERM', {\n"
                "    platform: 'linux',\n"
                "    spawnSync: () => { syncCalls += 1; return { status: 0 }; },\n"
                "  });\n"
                "  assert.strictEqual(syncCalls, 0);\n"
                "  assert.deepStrictEqual(killSigs, ['SIGTERM']);\n"
                "  assert.strictEqual(res.method, 'kill');\n"
                "  assert.strictEqual(res.ok, true);\n"
                "}\n"
                "console.log(JSON.stringify({ ok: true }));\n",
                encoding="utf-8",
                newline="\n",
            )
            proc = subprocess.run(
                [node_bin, str(check_script)],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            self.assertTrue(json.loads(proc.stdout)["ok"])

    def test_windows_live_grandchild_process_tree_terminated_without_orphan(self) -> None:
        if os.name != "nt":
            self.skipTest("Live Windows taskkill /T test runs only on Windows")
        node_bin = _find_node()
        if not node_bin:
            self.skipTest("Node runtime not present on PATH")

        with tempfile.TemporaryDirectory(prefix="omnibus-v231-live-tree-") as tmp:
            root = Path(tmp).resolve()
            script = root / "live_tree_test.cjs"
            script.write_text(
                "const assert = require('node:assert');\n"
                "const { spawn } = require('node:child_process');\n"
                f"const mod = require({json.dumps(str(LAUNCHER_SCRIPT))});\n"
                "const parentCode = [\n"
                "  \"const { spawn } = require('node:child_process');\",\n"
                "  \"const gc = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore', windowsHide: true });\",\n"
                "  \"console.log(JSON.stringify({ parentPid: process.pid, grandchildPid: gc.pid }));\",\n"
                "  \"setTimeout(() => {}, 30000);\",\n"
                "].join('\\n');\n"
                "const parent = spawn(process.execPath, ['-e', parentCode], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });\n"
                "let buf = '';\n"
                "let handled = false;\n"
                "const guardTimer = setTimeout(() => {\n"
                "  mod.terminateChildTree(parent, 'SIGTERM');\n"
                "  process.exit(3);\n"
                "}, 8000);\n"
                "parent.stdout.on('data', (chunk) => {\n"
                "  if (handled) return;\n"
                "  buf += chunk.toString('utf8');\n"
                "  const nl = buf.indexOf('\\n');\n"
                "  if (nl === -1) return;\n"
                "  handled = true;\n"
                "  const info = JSON.parse(buf.slice(0, nl));\n"
                "  const res = mod.terminateChildTree(parent, 'SIGTERM');\n"
                "  assert.strictEqual(res.method, 'taskkill');\n"
                "  assert.strictEqual(res.ok, true);\n"
                "  const deadline = Date.now() + 3000;\n"
                "  const poll = () => {\n"
                "    let alive = true;\n"
                "    try { process.kill(info.grandchildPid, 0); } catch (_) { alive = false; }\n"
                "    if (!alive) {\n"
                "      clearTimeout(guardTimer);\n"
                "      console.log(JSON.stringify({ ok: true, grandchildTerminated: true }));\n"
                "      process.exit(0);\n"
                "    }\n"
                "    if (Date.now() > deadline) {\n"
                "      try { process.kill(info.grandchildPid, 'SIGKILL'); } catch (_) {}\n"
                "      clearTimeout(guardTimer);\n"
                "      process.exit(4);\n"
                "    }\n"
                "    setTimeout(poll, 50);\n"
                "  };\n"
                "  poll();\n"
                "});\n",
                encoding="utf-8",
                newline="\n",
            )
            proc = subprocess.run(
                [node_bin, str(script)],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            out = json.loads(proc.stdout.strip())
            self.assertTrue(out["ok"])
            self.assertTrue(out["grandchildTerminated"])


class TestEgressCapabilityStructuralInvariants(unittest.TestCase):
    """Verify strict LF, SPDX Apache-2.0 headers, LOC <= 700, and zero os.name/sys.platform in src/."""

    def test_modified_files_comply_with_repo_invariants(self) -> None:
        egress_capability_files = (
            "src/omnibus_engine/harvesters/registry.py",
            "src/omnibus_engine/harvesters/sources.py",
            "src/omnibus_engine/harvesters/kubernetes.py",
            "src/omnibus_engine/harvesters/prometheus.py",
            "src/omnibus_engine/harvesters/oci_registry.py",
            "src/omnibus_engine/harvesters/gitlab.py",
        )
        all_files = (
            *egress_capability_files,
            "scripts/plugin_dist/launch_python.cjs",
            "tests/unit/test_security_egress_capability_and_launcher.py",
        )
        for rel in all_files:
            fpath = REPO_ROOT / rel
            raw = fpath.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"CRLF detected in {rel}")
            text = raw.decode("utf-8")
            first_line = text.splitlines()[0]
            self.assertIn("SPDX-License-Identifier: Apache-2.0", first_line, f"Missing SPDX header in {rel}")
            if rel.startswith("src/"):
                loc = len(text.splitlines())
                self.assertLessEqual(loc, 700, f"{rel} exceeds 700 LOC ({loc})")
                tree = ast.parse(text, filename=str(fpath))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                        # Disallow os.name and sys.platform branching inside core src/ modules.
                        if (node.value.id == "os" and node.attr == "name") or (
                            node.value.id == "sys" and node.attr == "platform"
                        ):
                            self.fail(f"Forbidden {node.value.id}.{node.attr} in {rel}")


if __name__ == "__main__":
    unittest.main()
