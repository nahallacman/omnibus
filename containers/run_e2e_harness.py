# SPDX-License-Identifier: Apache-2.0
"""End-to-end E2E harness for Omnibus self-initialization, auto-OIDC login, and storage isolation.

Drives real ``python -m omnibus_engine.cli`` subprocesses with isolated ``OMNIBUS_HOME``
directories and zero ``OMNIBUS_OIDC_TOKEN`` or ``OMNIBUS_LOCAL_CACHE_KEY`` environment
variables. Works against an external Compose central server (``--central-url``) or
spawns ephemeral loopback ``dev_idp`` + ``central serve`` processes (``--spawn-local``).
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from omnibus_engine.platform.keystore import load_local_key  # noqa: E402
from omnibus_engine.workflows.oidc_login import load_device_session as load_session  # noqa: E402

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
_STRIPPED_ENV_KEYS = (
    "OMNIBUS_HOME",
    "OMNIBUS_CENTRAL_URL",
    "OMNIBUS_CENTRAL_CACHE_DIR",
    "OMNIBUS_LOCAL_CACHE_KEY",
    "OMNIBUS_OIDC_TOKEN",
    "OMNIBUS_OIDC_TOKEN_FILE",
    "OMNIBUS_AUTO_LOGIN",
    "OMNIBUS_LOGIN_HINT",
    "OMNIBUS_CENTRAL_ALLOW_INSECURE_HTTP",
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_health(url: str, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    last_err: Any = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url.rstrip("/") + "/healthz", timeout=2.0) as resp:  # noqa: S310
                if resp.status == 200:
                    return
        except Exception as exc:
            last_err = exc
            time.sleep(0.15)
    raise RuntimeError(f"Service at {url} did not become healthy within {timeout}s ({last_err})")


def _clean_env(home_dir: Path, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = dict(os.environ)
    for key in _STRIPPED_ENV_KEYS:
        env.pop(key, None)
    env["OMNIBUS_HOME"] = str(home_dir)
    env["PYTHONIOENCODING"] = "utf-8"
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_DIR)
    if extra:
        env.update(extra)
    return env


def _run_cli(
    home_dir: Path,
    args: List[str],
    expect_ok: bool = True,
    extra_env: Optional[Dict[str, str]] = None,
) -> Tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "omnibus_engine.cli", *args],
        cwd=str(REPO_ROOT),
        env=_clean_env(home_dir, extra_env),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )
    if expect_ok and proc.returncode != 0:
        raise AssertionError(
            f"CLI `omnibus {' '.join(args)}` failed (exit={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    if not expect_ok and proc.returncode == 0:
        raise AssertionError(f"Expected failure for `omnibus {' '.join(args)}`, got exit=0:\n{proc.stdout}")
    return proc.returncode, proc.stdout, proc.stderr


def _run_cli_json(home_dir: Path, args: List[str], extra_env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    _, out, err = _run_cli(home_dir, args, expect_ok=True, extra_env=extra_env)
    try:
        return json.loads(out)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"Non-JSON stdout from `omnibus {' '.join(args)}`:\nSTDOUT:\n{out}\nSTDERR:\n{err}") from exc


def _assert_disk_clean(user_home: Path, forbidden: List[bytes], label: str) -> None:
    raw = b"".join(p.read_bytes() for p in user_home.rglob("*") if p.is_file())
    for needle in forbidden:
        if needle in raw:
            raise AssertionError(f"Plaintext/token needle {needle!r} leaked to disk in {label} ({user_home})")


def run_suite(central_url: str, test_refresh: bool = False, refresh_wait_seconds: float = 2.4) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="omnibus-e2e-") as tmp_root:
        root = Path(tmp_root)
        alice_home = root / "alice-home"
        bob_home = root / "bob-home"
        contractor_home = root / "contractor-home"
        local_home = root / "local-home"

        # 1. Zero-config self-init + auto-login for alice
        alice_init = _run_cli_json(
            alice_home,
            ["init", "--url", central_url, "--allow-insecure-http", "--login-hint", "alice", "--no-browser"],
        )
        assert alice_init["ready"] is True, alice_init
        assert alice_init["mode"] == "remote", alice_init
        assert alice_init["authenticated"] is True, alice_init
        for required in (
            alice_home / "local.key",
            alice_home / "session.json",
            alice_home / "config.json",
            alice_home / "central-cache" / "slice.aead.json",
            alice_home / "central-cache" / "manifest.json",
        ):
            assert required.is_file(), f"Missing initialized file: {required}"

        q_text = "handbookpublicphrase onboardinginternalphrase alphahermeticsecret crownjewelsecretphrase betahermeticsecret"
        alice_q = _run_cli_json(alice_home, ["kg", "query", q_text, "--no-jev"])
        alice_ids = {m["id"] for m in alice_q["brain_matches"]}
        assert alice_ids == {
            "public:handbook",
            "internal:onboarding",
            "alpha:architecture",
            "alpha:crown-jewel",
        }, alice_ids
        assert alice_q["shared_source"] == "central", alice_q
        assert alice_q["stream_only_included"] is True, alice_q

        _assert_disk_clean(
            alice_home,
            [
                b"alphahermeticsecret",
                b"crownjewelsecretphrase",
                b"betahermeticsecret",
                b"alpha:crown-jewel",
                b"alpha:architecture",
                b"eyJ",
            ],
            "alice_home",
        )

        # 2. bob isolation + write rejection
        _run_cli_json(
            bob_home,
            ["init", "--url", central_url, "--allow-insecure-http", "--login-hint", "bob", "--no-browser"],
        )
        bob_q = _run_cli_json(bob_home, ["kg", "query", q_text, "--no-jev"])
        bob_ids = {m["id"] for m in bob_q["brain_matches"]}
        assert bob_ids == {"public:handbook", "internal:onboarding", "beta:roadmap"}, bob_ids
        _assert_disk_clean(
            bob_home,
            [b"alphahermeticsecret", b"crownjewelsecretphrase", b"betahermeticsecret", b"alpha:crown-jewel", b"eyJ"],
            "bob_home",
        )
        _run_cli(
            bob_home,
            [
                "kg",
                "upsert-node",
                "--tier",
                "group",
                "--id",
                "beta:denied",
                "--label",
                "Denied",
                "--kind",
                "knowledge_article",
                "--domain",
                "processes_workflows",
                "--summary",
                "shouldfail",
                "--rank",
                "20",
                "--compartments",
                "beta",
            ],
            expect_ok=False,
        )

        # 3. contractor sees only rank-0 public node
        _run_cli_json(
            contractor_home,
            ["init", "--url", central_url, "--allow-insecure-http", "--login-hint", "contractor", "--no-browser"],
        )
        c_q = _run_cli_json(contractor_home, ["kg", "query", q_text, "--no-jev"])
        c_ids = {m["id"] for m in c_q["brain_matches"]}
        assert c_ids == {"public:handbook"}, c_ids

        # 4. alice writes a new alpha node; bob re-syncs and remains isolated
        postmortem_id = f"alpha:postmortem-{secrets.token_hex(4)}"
        write_res = _run_cli_json(
            alice_home,
            [
                "kg",
                "upsert-node",
                "--tier",
                "group",
                "--id",
                postmortem_id,
                "--label",
                "Alpha Postmortem",
                "--kind",
                "knowledge_article",
                "--domain",
                "processes_workflows",
                "--summary",
                "postmortemphrase only for alpha",
                "--rank",
                "30",
                "--compartments",
                "alpha",
            ],
        )
        assert write_res["central"] is True and write_res["ok"] is True, write_res
        alice_pm = _run_cli_json(alice_home, ["kg", "query", "postmortemphrase", "--no-jev"])
        assert postmortem_id in {m["id"] for m in alice_pm["brain_matches"]}, alice_pm

        _run_cli_json(bob_home, ["central", "sync"])
        bob_pm = _run_cli_json(bob_home, ["kg", "query", "postmortemphrase", "--no-jev"])
        assert postmortem_id not in {m["id"] for m in bob_pm["brain_matches"]}, bob_pm

        # 5. Optional silent token refresh test when id_token_ttl is short
        refreshed = False
        if test_refresh:
            key_a = load_local_key(home=alice_home, create=False)
            assert key_a is not None
            before_sess = load_session(alice_home, key_a)
            assert before_sess is not None
            if refresh_wait_seconds > 0:
                time.sleep(refresh_wait_seconds)
            alice_live = _run_cli_json(alice_home, ["kg", "query", "crownjewelsecretphrase", "--no-jev"])
            assert "alpha:crown-jewel" in {m["id"] for m in alice_live["brain_matches"]}, alice_live
            after_sess = load_session(alice_home, key_a)
            assert after_sess is not None
            assert after_sess["id_token"] != before_sess["id_token"], "Expected refreshed id_token"
            assert after_sess["refresh_token"] != before_sess["refresh_token"], "Expected rotated refresh_token"
            refreshed = True

        # 6. logout purges session + encrypted cache
        logout_res = _run_cli_json(alice_home, ["logout"])
        assert logout_res["session_removed"] is True, logout_res
        assert not (alice_home / "session.json").exists()
        assert not (alice_home / "central-cache" / "slice.aead.json").exists()

        # 7. Standalone local init works without central server
        local_init = _run_cli_json(local_home, ["init", "--mode", "local"])
        assert local_init["ready"] is True and local_init["mode"] == "local", local_init
        local_status = _run_cli_json(local_home, ["kg", "status"], extra_env={"OMNIBUS_CENTRAL_URL": "local"})
        assert local_status["central"]["enabled"] is False, local_status

        return {
            "passed": True,
            "central_url": central_url,
            "alice_visible_ids": sorted(alice_ids),
            "bob_visible_ids": sorted(bob_ids),
            "contractor_visible_ids": sorted(c_ids),
            "written_node_id": postmortem_id,
            "token_refresh_verified": refreshed,
            "logout_purged_files": logout_res["purged_files"],
            "local_mode_ready": local_init["ready"],
        }


def run_with_local_servers(test_refresh: bool = False, id_token_ttl: Optional[int] = None) -> Dict[str, Any]:
    idp_port = _free_port()
    central_port = _free_port()
    eff_ttl = id_token_ttl if id_token_ttl is not None else (2 if test_refresh else 300)
    issuer_url = f"http://127.0.0.1:{idp_port}"
    central_url = f"http://127.0.0.1:{central_port}"

    with tempfile.TemporaryDirectory(prefix="omnibus-e2e-srv-") as srv_dir:
        sdir = Path(srv_dir)
        policy = json.loads((FIXTURES_DIR / "central-policy.json").read_text(encoding="utf-8"))
        policy["oidc"]["issuer"] = issuer_url
        policy["oidc"]["allow_insecure_http"] = True
        policy_path = sdir / "policy.json"
        policy_path.write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8", newline="\n")

        graph_path = sdir / "knowledge-graph.json"
        shutil.copyfile(FIXTURES_DIR / "seed-graph.json", graph_path)

        srv_env = dict(os.environ)
        srv_env["OMNIBUS_CENTRAL_LEASE_SECRET"] = secrets.token_hex(32)
        srv_env["PYTHONUNBUFFERED"] = "1"
        existing_pp = srv_env.get("PYTHONPATH", "")
        srv_env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_DIR)

        with ExitStack() as stack:
            idp_log = stack.enter_context(open(sdir / "idp.log", "w", encoding="utf-8"))
            central_log = stack.enter_context(open(sdir / "central.log", "w", encoding="utf-8"))
            idp_proc = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "omnibus_engine.dev_idp",
                    "--issuer",
                    issuer_url,
                    "--users",
                    str(FIXTURES_DIR / "users.json"),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(idp_port),
                    "--auto-approve",
                    "--id-token-ttl",
                    str(eff_ttl),
                ],
                cwd=str(REPO_ROOT),
                env=srv_env,
                stdout=idp_log,
                stderr=subprocess.STDOUT,
            )
            try:
                _wait_health(issuer_url)
                central_proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "omnibus_engine.cli",
                        "central",
                        "serve",
                        "--graph",
                        str(graph_path),
                        "--policy",
                        str(policy_path),
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(central_port),
                    ],
                    cwd=str(REPO_ROOT),
                    env=srv_env,
                    stdout=central_log,
                    stderr=subprocess.STDOUT,
                )
                try:
                    _wait_health(central_url)
                    return run_suite(
                        central_url,
                        test_refresh=test_refresh,
                        refresh_wait_seconds=max(0.5, float(eff_ttl) + 0.3) if test_refresh else 0.0,
                    )
                finally:
                    central_proc.terminate()
                    try:
                        central_proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        central_proc.kill()
                        central_proc.wait(timeout=5)
            finally:
                idp_proc.terminate()
                try:
                    idp_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    idp_proc.kill()
                    idp_proc.wait(timeout=5)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="E2E verification harness for Omnibus central isolation & auto-login")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--central-url", help="Base URL of an already running Omnibus server")
    group.add_argument("--spawn-local", action="store_true", help="Spawn temporary loopback dev_idp and central serve processes")
    parser.add_argument("--test-refresh", action="store_true", help="Verify silent refresh_token rotation after ID token expiry")
    parser.add_argument("--id-token-ttl", type=int, default=None, help="Override dev_idp ID token TTL seconds (with --spawn-local)")
    args = parser.parse_args(argv)

    try:
        if args.spawn_local:
            report = run_with_local_servers(test_refresh=bool(args.test_refresh), id_token_ttl=args.id_token_ttl)
        else:
            report = run_suite(args.central_url, test_refresh=bool(args.test_refresh))
        print(json.dumps(report, indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"passed": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
