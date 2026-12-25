# SPDX-License-Identifier: Apache-2.0
"""Pure-offline unit tests for ordered local-first GPU failover, health cooldown, and SSRF guards."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import URLError

from omnibus_engine.integrations import meshworks_client
from omnibus_engine.workflows import local_action_router as router_mod
from omnibus_engine.workflows.decision_cascade import decide_task_route
from omnibus_engine.workflows.local_action_router import route_local_action
from omnibus_engine.workflows.local_kg_ingest import ingest_from_text
from omnibus_engine.workflows.local_llm_failover import (
    ALLOWED_PRIVATE_LLM_HOSTS_ENV,
    DEFAULT_LOCAL_LLM_MODEL_ENV,
    DEFAULT_LOCAL_LLM_URL_ENV,
    FALLBACK_LLM_MODELS_ENV,
    FALLBACK_LLM_TOKEN_ENVS_ENV,
    FALLBACK_LLM_URLS_ENV,
    LOCAL_LLM_CA_FILE_ENV,
    LOCAL_LLM_TOKEN_ENV_VAR,
    LOOPBACK_LLM_MODEL_ENV,
    LocalLlmEndpoint,
    LocalLlmHealthCache,
    PREFER_LOOPBACK_LLM_ENV,
    call_local_llm_with_failover,
    get_default_health_cache,
    has_failover_config,
    reset_local_llm_health_cache,
    resolve_local_llm_endpoints,
)


class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, object]) -> None:
        self._data = json.dumps(payload).encode("utf-8")

    def read(self, _limit: int = -1) -> bytes:
        return self._data

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *_args: object) -> bool:
        return False


class TestLocalLlmFailover(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        reset_local_llm_health_cache()
        patcher = patch.dict(os.environ, {}, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        for key in (
            ALLOWED_PRIVATE_LLM_HOSTS_ENV,
            DEFAULT_LOCAL_LLM_URL_ENV,
            DEFAULT_LOCAL_LLM_MODEL_ENV,
            LOCAL_LLM_TOKEN_ENV_VAR,
            LOCAL_LLM_CA_FILE_ENV,
            FALLBACK_LLM_URLS_ENV,
            FALLBACK_LLM_MODELS_ENV,
            FALLBACK_LLM_TOKEN_ENVS_ENV,
            PREFER_LOOPBACK_LLM_ENV,
            LOOPBACK_LLM_MODEL_ENV,
        ):
            os.environ.pop(key, None)

    def tearDown(self) -> None:
        reset_local_llm_health_cache()
        super().tearDown()

    def test_prefer_loopback_preserves_zero_llm_when_unconfigured_and_prepends_when_active(self) -> None:
        unconf_env = {PREFER_LOOPBACK_LLM_ENV: "1"}
        self.assertFalse(has_failover_config(local_llm_url=None, env=unconf_env))
        self.assertEqual(resolve_local_llm_endpoints(None, env=unconf_env), [])

        active_env = {
            ALLOWED_PRIVATE_LLM_HOSTS_ENV: "gpu.example.internal",
            DEFAULT_LOCAL_LLM_URL_ENV: "https://gpu.example.internal/v1",
            DEFAULT_LOCAL_LLM_MODEL_ENV: "nemotron-mini:4b",
            LOCAL_LLM_TOKEN_ENV_VAR: "GPU_TOK",
            PREFER_LOOPBACK_LLM_ENV: "true",
            LOOPBACK_LLM_MODEL_ENV: "phi4-mini:3.8b",
        }
        self.assertTrue(has_failover_config(local_llm_url="auto", env=active_env))
        eps = resolve_local_llm_endpoints("auto", env=active_env)
        self.assertEqual(
            eps,
            [
                LocalLlmEndpoint("http://127.0.0.1:11434", "phi4-mini:3.8b", "", True),
                LocalLlmEndpoint("https://gpu.example.internal/v1", "nemotron-mini:4b", "GPU_TOK", False),
            ],
        )

        # Also activates on local_llm_url='auto' without remote URLs.
        auto_only = resolve_local_llm_endpoints("auto", env=unconf_env)
        self.assertEqual(auto_only, [LocalLlmEndpoint("http://127.0.0.1:11434", "phi4-mini:3.8b", "", True)])

        # Zero-LLM preserved across route_local_action, decide_task_route, and ingest_from_text when unconfigured.
        zero_caller = MagicMock(side_effect=AssertionError("LLM should not be called when unconfigured"))
        with patch.dict(os.environ, unconf_env, clear=False), tempfile.TemporaryDirectory() as tmp:
            r_zero = route_local_action("refactor distributed consensus protocol", llm_caller=zero_caller)
            self.assertEqual(r_zero["stage_used"], "escalate")
            d_zero = decide_task_route("coordinate multi-service rollout plan", enable_cache=False, classifier_fn=None)
            self.assertEqual(d_zero["layer_resolved"], "0B_fallback_heuristic")
            i_zero = ingest_from_text("fix for api: timeout -> bump pool", dry_run=True, llm_caller=zero_caller, home=Path(tmp))
            self.assertFalse(i_zero["extraction"]["used_local_llm"])
        zero_caller.assert_not_called()

    def test_comma_separated_urls_and_per_endpoint_models_tokens_ca_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ca_path = Path(tmp) / "ca.crt"
            ca_path.write_text("dummy-ca", encoding="utf-8", newline="\n")
            env = {
                ALLOWED_PRIVATE_LLM_HOSTS_ENV: "gpu1.example.internal,gpu2.example.internal",
                DEFAULT_LOCAL_LLM_URL_ENV: "http://127.0.0.1:11434,https://gpu1.example.internal/v1",
                DEFAULT_LOCAL_LLM_MODEL_ENV: "qwen2.5:3b",
                LOCAL_LLM_TOKEN_ENV_VAR: "PRIMARY_TOK",
                "PRIMARY_TOK": "tok-primary",
                FALLBACK_LLM_URLS_ENV: "https://gpu2.example.internal/v1",
                FALLBACK_LLM_MODELS_ENV: "nemotron-mini:4b",
                FALLBACK_LLM_TOKEN_ENVS_ENV: "FB_TOK",
                "FB_TOK": "tok-fallback",
                LOCAL_LLM_CA_FILE_ENV: str(ca_path),
            }
            eps = resolve_local_llm_endpoints("auto", env=env)
            self.assertEqual(len(eps), 3)
            self.assertEqual(eps[0], LocalLlmEndpoint("http://127.0.0.1:11434", "qwen2.5:3b", "PRIMARY_TOK", True))
            self.assertEqual(eps[1], LocalLlmEndpoint("https://gpu1.example.internal/v1", "qwen2.5:3b", "PRIMARY_TOK", False))
            self.assertEqual(eps[2], LocalLlmEndpoint("https://gpu2.example.internal/v1", "nemotron-mini:4b", "FB_TOK", False))

            calls: list[dict[str, object]] = []

            def _fake_open(req: object, timeout: float = 8.0) -> _FakeHTTPResponse:
                url = str(getattr(req, "full_url", ""))
                body = json.loads(getattr(req, "data", b"{}").decode("utf-8"))
                auth = req.get_header("Authorization")  # type: ignore[attr-defined]
                calls.append({"url": url, "model": body.get("model"), "auth": auth})
                if "127.0.0.1" in url:
                    raise URLError("loopback offline")
                if "gpu1.example.internal" in url:
                    raise TimeoutError("gpu1 busy")
                return _FakeHTTPResponse({
                    "choices": [{"message": {"content": '{"action_id": "git_status", "confidence": 0.95}'}}],
                    "usage": {"total_tokens": 33},
                })

            fake_opener = MagicMock()
            fake_opener.open.side_effect = _fake_open
            ca_seen: list[str | None] = []

            def _spy_ssl_ctx(*, cafile: str | None = None, **kwargs: object) -> object:
                ca_seen.append(cafile)
                return MagicMock()

            with patch.dict(os.environ, env, clear=False), patch.object(
                router_mod, "build_opener", return_value=fake_opener
            ), patch.object(router_mod.ssl, "create_default_context", side_effect=_spy_ssl_ctx):
                res, toks, chosen = call_local_llm_with_failover(eps, "check status")

            self.assertEqual(res["action_id"], "git_status")
            self.assertEqual(toks, 33)
            self.assertEqual(chosen.url, "https://gpu2.example.internal/v1")
            self.assertEqual(calls[0]["auth"], "Bearer tok-primary")
            self.assertEqual(calls[2]["auth"], "Bearer tok-fallback")
            self.assertEqual(calls[2]["model"], "nemotron-mini:4b")
            self.assertEqual(ca_seen, [str(ca_path), str(ca_path), str(ca_path)])

    def test_health_cache_cooldown_recovery_all_unhealthy_and_mock_isolation(self) -> None:
        now = [100.0]
        cache = LocalLlmHealthCache(cooldown_seconds=30.0, clock=lambda: now[0])
        ep1 = LocalLlmEndpoint("http://127.0.0.1:11434", "phi4-mini:3.8b", "", True)
        ep2 = LocalLlmEndpoint("https://gpu.example.internal/v1", "nemotron-mini:4b", "", False)
        eps = [ep1, ep2]
        env = {ALLOWED_PRIVATE_LLM_HOSTS_ENV: "gpu.example.internal"}

        seen: list[str] = []

        def _flaky_caller(url: str, _model: str, _prompt: str, _t: float) -> tuple[dict[str, object], int]:
            seen.append(url)
            if "127.0.0.1" in url and now[0] < 120.0:
                raise ConnectionRefusedError("down")
            return {"ok": True}, 12

        # First call fails ep1 -> fails over to ep2 -> marks ep1 unhealthy in explicit cache.
        _res, _toks, chosen = call_local_llm_with_failover(eps, "p1", caller_fn=_flaky_caller, health_cache=cache, env=env)
        self.assertEqual(chosen, ep2)
        self.assertEqual(seen, [ep1.url, ep2.url])
        self.assertFalse(cache.is_healthy(ep1.url))

        # Second call during cooldown skips ep1 and goes straight to ep2.
        seen.clear()
        _res, _toks, chosen = call_local_llm_with_failover(eps, "p2", caller_fn=_flaky_caller, health_cache=cache, env=env)
        self.assertEqual(chosen, ep2)
        self.assertEqual(seen, [ep2.url])

        # Advance monotonic clock past cooldown -> ep1 recovers and is tried first.
        now[0] = 131.0
        seen.clear()
        _res, _toks, chosen = call_local_llm_with_failover(eps, "p3", caller_fn=_flaky_caller, health_cache=cache, env=env)
        self.assertEqual(chosen, ep1)
        self.assertEqual(seen, [ep1.url])

        # If all endpoints are unhealthy, select_candidates still probes the full ordered list.
        cache.mark_unhealthy(ep1.url)
        cache.mark_unhealthy(ep2.url)
        self.assertEqual(cache.select_candidates(eps), eps)

        # Custom mock caller_fn without explicit health_cache must NOT mutate global default cache.
        def _fail_ep1(url: str, _m: str, _p: str, _t: float) -> tuple[dict[str, object], int]:
            if "127.0.0.1" in url:
                raise TimeoutError("mock transient")
            return {"ok": True}, 5

        call_local_llm_with_failover(eps, "p4", caller_fn=_fail_ep1, env=env)
        self.assertTrue(get_default_health_cache().is_healthy(ep1.url))

    def test_permission_error_fails_closed_upfront_and_mid_failover(self) -> None:
        # Bad fallback URL fails closed upfront before any endpoint is invoked.
        bad_env = {
            DEFAULT_LOCAL_LLM_URL_ENV: "http://127.0.0.1:11434",
            FALLBACK_LLM_URLS_ENV: "http://169.254.169.254/v1",
        }
        with self.assertRaises(PermissionError):
            resolve_local_llm_endpoints("auto", env=bad_env)

        # Mid-call PermissionError (e.g., SSRF redirect) must NOT fail over to secondary endpoint.
        good_env = {
            ALLOWED_PRIVATE_LLM_HOSTS_ENV: "gpu.example.internal",
            DEFAULT_LOCAL_LLM_URL_ENV: "http://127.0.0.1:11434",
            FALLBACK_LLM_URLS_ENV: "https://gpu.example.internal/v1",
        }
        eps = resolve_local_llm_endpoints("auto", env=good_env)
        called: list[str] = []

        def _redirect_abort(url: str, _m: str, _p: str, _t: float) -> tuple[dict[str, object], int]:
            called.append(url)
            raise PermissionError("HTTP redirects are blocked")

        with self.assertRaises(PermissionError):
            call_local_llm_with_failover(eps, "p", caller_fn=_redirect_abort, env=good_env)
        self.assertEqual(called, ["http://127.0.0.1:11434"])

    def test_workflows_failover_with_and_without_meshworks_present(self) -> None:
        env = {
            ALLOWED_PRIVATE_LLM_HOSTS_ENV: "gpu.example.internal",
            DEFAULT_LOCAL_LLM_URL_ENV: "http://127.0.0.1:11434",
            DEFAULT_LOCAL_LLM_MODEL_ENV: "phi4-mini:3.8b",
            FALLBACK_LLM_URLS_ENV: "https://gpu.example.internal/v1",
            FALLBACK_LLM_MODELS_ENV: "nemotron-mini:4b",
            PREFER_LOOPBACK_LLM_ENV: "1",
        }

        for mw_present in (False, True):
            def _has_mw(alias: str, *, _present: bool = mw_present) -> bool:
                return _present and alias in {"mw_local_router", "mw_decision_cascade"}

            with self.subTest(meshworks_present=mw_present), patch.dict(os.environ, env, clear=False), patch.object(
                meshworks_client, "has_meshworks_submodule", side_effect=_has_mw
            ), patch.object(meshworks_client, "route_local_action") as mw_route, patch.object(
                meshworks_client, "decide_task_route"
            ) as mw_decide:
                # 1. route_local_action Stage-1 failover (loopback fails -> private GPU succeeds).
                route_calls: list[tuple[str, str]] = []

                def _route_caller(url: str, model: str, _p: str, _t: float) -> tuple[dict[str, object], int]:
                    route_calls.append((url, model))
                    if "127.0.0.1" in url:
                        raise TimeoutError("loopback down")
                    return {"action_id": "ci_pipeline_status", "confidence": 0.94, "escalate": False}, 21

                r_stage1 = route_local_action(
                    "are my builds finished yet?",
                    local_llm_url="auto",
                    project_id="team/api",
                    ci_status_fetcher=lambda p, ref: {"pipeline_id": 55, "project": p, "ref": ref, "status": "success"},
                    llm_caller=_route_caller,
                )
                self.assertEqual(r_stage1["stage_used"], "local_llm")
                self.assertEqual(r_stage1["action_id"], "ci_pipeline_status")
                self.assertEqual(r_stage1["llm_tokens_local"], 21)
                self.assertEqual(
                    route_calls,
                    [("http://127.0.0.1:11434", "phi4-mini:3.8b"), ("https://gpu.example.internal/v1", "nemotron-mini:4b")],
                )
                mw_route.assert_not_called()

                # 2. ci_failed_job_summary failover through single validated primary + failover caller.
                sum_calls: list[str] = []

                def _sum_caller(url: str, _m: str, _p: str, _t: float) -> tuple[dict[str, object], int]:
                    sum_calls.append(url)
                    if "127.0.0.1" in url:
                        raise URLError("loopback offline")
                    return {"bullets": ["Timeout in integration step", "Retry succeeded on GPU"]}, 19

                r_sum = route_local_action(
                    "why did the pipeline fail? summarize failed job log",
                    local_llm_url="auto",
                    log_text="ERROR job timed out\nFAILED test_auth\n",
                    llm_caller=_sum_caller,
                )
                self.assertTrue(r_sum["ok"])
                self.assertEqual(r_sum["action_id"], "ci_failed_job_summary")
                self.assertIn("Timeout in integration step", r_sum["summary"])
                self.assertEqual(sum_calls, ["http://127.0.0.1:11434", "https://gpu.example.internal/v1"])

                # 3. decide_task_route Layer 0D failover.
                dec_calls: list[tuple[str, str]] = []

                def _dec_caller(url: str, model: str, _p: str, _t: float) -> tuple[dict[str, object], int]:
                    dec_calls.append((url, model))
                    if "127.0.0.1" in url:
                        raise OSError("loopback unreachable")
                    return {
                        "tier": "tier_1_local",
                        "action_id": None,
                        "harness": "awl",
                        "confidence": 0.91,
                        "rationale": "bounded local edit",
                    }, 17

                dec = decide_task_route(
                    "coordinate multi-service rollout plan",
                    enable_cache=False,
                    local_llm_url="auto",
                    classifier_fn=_dec_caller,
                )
                self.assertEqual(dec["layer_resolved"], "0D_local_classifier")
                self.assertEqual(dec["target_tier"], "tier_1_local")
                self.assertEqual(dec["llm_tokens_local"], 17)
                self.assertEqual(
                    dec_calls,
                    [("http://127.0.0.1:11434", "phi4-mini:3.8b"), ("https://gpu.example.internal/v1", "nemotron-mini:4b")],
                )
                mw_decide.assert_not_called()

                # 4. ingest_from_text failover (comma-separated and auto).
                ing_calls: list[str] = []

                def _ing_caller(url: str, _m: str, _p: str, _t: float) -> tuple[dict[str, object], int]:
                    ing_calls.append(url)
                    if "127.0.0.1" in url:
                        raise TimeoutError("loopback down")
                    return {"title": "Failover Note", "kind": "runbook", "tags": ["gpu"]}, 14

                with tempfile.TemporaryDirectory() as tmp:
                    ing = ingest_from_text(
                        "fix for cache: stale -> flush",
                        local_llm_url="http://127.0.0.1:11434,https://gpu.example.internal/v1",
                        llm_caller=_ing_caller,
                        dry_run=True,
                        home=Path(tmp),
                    )
                self.assertTrue(ing["extraction"]["used_local_llm"])
                self.assertEqual(ing["extraction"]["llm_tokens_local"], 14)
                self.assertEqual(ing["extraction"]["parsed_title"], "Failover Note")
                self.assertEqual(ing_calls, ["http://127.0.0.1:11434", "https://gpu.example.internal/v1"])


if __name__ == "__main__":
    unittest.main()
