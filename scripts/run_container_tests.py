# SPDX-License-Identifier: Apache-2.0
"""Cross-platform container test runner for company laptops (Docker Desktop or Podman)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import py_compile
import shutil
import subprocess
import sys
from typing import List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
CONTAINERS_DIR = REPO_ROOT / "containers"
COMPOSE_FILE = CONTAINERS_DIR / "docker-compose.test.yml"
CONTAINERFILE = CONTAINERS_DIR / "Containerfile"

SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def check_container_assets() -> dict:
    """Validate Containerfile, compose manifest, fixtures, and Python syntax offline."""
    from omnibus_engine.api.central_sync import CentralPolicy

    for req in (CONTAINERFILE, COMPOSE_FILE, REPO_ROOT / "requirements.txt", CONTAINERS_DIR / "Dockerfile.api"):
        if not req.is_file():
            raise FileNotFoundError(f"Missing container test file: {req}")

    users_path = CONTAINERS_DIR / "fixtures" / "users.json"
    policy_path = CONTAINERS_DIR / "fixtures" / "central-policy.json"
    graph_path = CONTAINERS_DIR / "fixtures" / "seed-graph.json"

    users = json.loads(users_path.read_text(encoding="utf-8"))
    if not isinstance(users, dict) or "alice" not in users:
        raise ValueError("containers/fixtures/users.json must map users to group lists")

    policy_doc = json.loads(policy_path.read_text(encoding="utf-8"))
    policy = CentralPolicy(org_name=str(policy_doc.get("org_name") or "omnibus"))
    oidc_cfg = policy_doc.get("oidc") if isinstance(policy_doc.get("oidc"), dict) else {}
    issuer = str(oidc_cfg.get("issuer") or "")
    audience = str(oidc_cfg.get("audience") or "")
    if not issuer or not audience:
        raise ValueError("containers/fixtures/central-policy.json requires oidc.issuer and oidc.audience")

    graph_doc = json.loads(graph_path.read_text(encoding="utf-8"))
    if not isinstance(graph_doc.get("nodes"), dict) or not graph_doc["nodes"]:
        raise ValueError("containers/fixtures/seed-graph.json must contain seeded nodes")

    for py_path in (CONTAINERS_DIR / "run_e2e_harness.py", Path(__file__).resolve()):
        if py_path.is_file():
            py_compile.compile(str(py_path), doraise=True)

    return {
        "valid": True,
        "org_name": policy.org_name,
        "users_count": len(users),
        "seed_nodes_count": len(graph_doc["nodes"]),
        "policy_issuer": issuer,
        "compose_file": str(COMPOSE_FILE.relative_to(REPO_ROOT).as_posix()),
    }


def detect_engine(preferred: str) -> str:
    order = ["docker", "podman"] if preferred == "auto" else [preferred]
    for candidate in order:
        if shutil.which(candidate):
            return candidate
    raise RuntimeError(f"Neither Docker nor Podman CLI was found on PATH (requested: {preferred})")


def _run(cmd: List[str]) -> int:
    print(f"+ {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), check=False)
    return int(proc.returncode)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run Omnibus test suite in clean Linux containers")
    parser.add_argument("--engine", default="auto", choices=["auto", "docker", "podman"], help="Container runtime")
    parser.add_argument("--suite", default="all", choices=["all", "unit", "compose"], help="Test suite to run in containers")
    parser.add_argument("--check-only", action="store_true", help="Validate container manifests and fixtures without starting containers")
    args = parser.parse_args(argv)

    try:
        summary = check_container_assets()
    except Exception as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    if args.check_only:
        print(json.dumps(summary, indent=2))
        return 0

    try:
        engine = detect_engine(args.engine)
    except RuntimeError as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    rc = 0
    if args.suite in {"all", "unit"}:
        tag = "brain-ci-test:local"
        rc = _run([engine, "build", "-f", str(CONTAINERFILE), "-t", tag, "."])
        if rc != 0:
            return rc
        rc = _run([engine, "run", "--rm", tag])
        if rc != 0:
            return rc

    if args.suite in {"all", "compose"}:
        compose_base = [engine, "compose", "-f", str(COMPOSE_FILE)]
        try:
            rc = _run([*compose_base, "up", "--build", "--abort-on-container-exit", "--exit-code-from", "verifier"])
        finally:
            subprocess.run([*compose_base, "down", "-v", "--remove-orphans"], cwd=str(REPO_ROOT), check=False)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
