#!/usr/bin/env bash
# Bootstrap the 3-repo ecosystem (opscryer, omnibus, meshworks) inside Herdr workspaces/panes.
set -euo pipefail

export HOME="${HOME:-/home/dev}"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp/herdr-runtime}"
export PATH="/home/dev/.local/bin:${PATH}"
export BIND_HOST="${BIND_HOST:-127.0.0.1}"

mkdir -p "${XDG_RUNTIME_DIR}"
chmod 0700 "${XDG_RUNTIME_DIR}"

if ! herdr api snapshot >/dev/null 2>&1; then
    nohup herdr server >/tmp/herdr-server.log 2>&1 </dev/null &
    for _ in $(seq 1 50); do
        if herdr api snapshot >/dev/null 2>&1; then
            break
        fi
        sleep 0.2
    done
fi

python3 - "$@" <<'PY'
import json
import os
import subprocess
import sys
import time


def run_herdr(args, ignore_error=False):
    proc = subprocess.run(
        ["herdr", *args],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        if ignore_error:
            return {}
        raise RuntimeError(f"herdr {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return json.loads(proc.stdout) if proc.stdout.strip() else {}


bind_host = os.environ.get("BIND_HOST", "127.0.0.1")
allowed_suffixes = os.environ.get("OPSCRYER_ALLOWED_HOST_SUFFIXES", ".cluster.local,.internal,.local")
reset_mode = "--reset" in sys.argv[1:]
snapshot = run_herdr(["api", "snapshot"])["result"]["snapshot"]

if reset_mode:
    for ws in snapshot.get("workspaces") or []:
        lbl = str(ws.get("label") or "")
        wid = str(ws.get("workspace_id") or "")
        # Close core ecosystem workspaces and dynamic skill-watch alert workspaces on --reset.
        if wid and (lbl in {"opscryer", "omnibus", "meshworks"} or lbl.startswith("skill-watch-")):
            run_herdr(["workspace", "close", wid], ignore_error=True)
    for pattern in ("opscryer_browser.py --serve", "omnibus_engine.cli serve", "omnibus_engine.cli skills watch --loop", "engine.cli serve", "engine.cli skills watch --loop"):
        subprocess.run(["pkill", "-f", pattern], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    snapshot = run_herdr(["api", "snapshot"])["result"]["snapshot"]

existing_labels = {
    w.get("label"): w.get("workspace_id")
    for w in (snapshot.get("workspaces") or [])
    if w.get("label")
}


def ensure_workspace(label, cwd):
    if label in existing_labels:
        return None
    created = run_herdr(["workspace", "create", "--cwd", cwd, "--label", label, "--no-focus"])
    return created["result"]["root_pane"]["pane_id"]


# 1. opscryer workspace: Cockpit HTTP UI (:8088) + Herdr Omnibus zero-guessing demo split pane
op_root = ensure_workspace("opscryer", "/workspace/opscryer")
if op_root:
    run_herdr(["pane", "rename", op_root, "opscryer-ui-8088"])
    run_herdr(
        [
            "pane",
            "run",
            op_root,
            f"OPSCRYER_ALLOWED_HOST_SUFFIXES={allowed_suffixes} OPSCRYER_ECOSYSTEM_OVERLAY=1 python3 opscryer_browser.py --serve --host {bind_host} --port 8088",
        ]
    )
    split = run_herdr(
        [
            "pane",
            "split",
            op_root,
            "--direction",
            "right",
            "--cwd",
            "/workspace/opscryer",
            "--no-focus",
        ]
    )
    split_id = split["result"]["pane"]["pane_id"]
    run_herdr(["pane", "rename", split_id, "opscryer-herdr-omnibus"])
    run_herdr(["pane", "run", split_id, "python3 opscryer_abstraction.py --herdr-brain-test"])

# 2. brain workspace: Sync example skills, launch Live Console (:8089), and start continuous watcher
omnibus_root = ensure_workspace("omnibus", "/workspace/omnibus")
if omnibus_root:
    run_herdr(["pane", "rename", omnibus_root, "omnibus-console-8089"])
    run_herdr(
        [
            "pane",
            "run",
            omnibus_root,
            f"python3 -m omnibus_engine.cli skills sync && python3 -m omnibus_engine.cli serve --host {bind_host} --port 8089",
        ]
    )
    omnibus_split = run_herdr(
        [
            "pane",
            "split",
            omnibus_root,
            "--direction",
            "right",
            "--cwd",
            "/workspace/omnibus",
            "--no-focus",
        ]
    )
    watcher_pane_id = omnibus_split["result"]["pane"]["pane_id"]
    run_herdr(["pane", "rename", watcher_pane_id, "omnibus-skill-watcher"])
    run_herdr(
        [
            "pane",
            "run",
            watcher_pane_id,
            "python3 -m omnibus_engine.cli skills watch --loop --interval 2",
        ]
    )

# 3. meshworks workspace: Build KnowledgeGraph, run grounded workflow sample & keep interactive shell ready
mesh_root = ensure_workspace("meshworks", "/workspace/meshworks")
if mesh_root:
    run_herdr(["pane", "rename", mesh_root, "meshworks-workflow"])
    run_herdr(
        [
            "pane",
            "run",
            mesh_root,
            'python3 -m meshworks.company_knowledge_graph && python3 -m meshworks.agent_workflow --task "deploy k8s rollout status" --output-text "Verified Kubernetes deployment rollout succeeded."',
        ]
    )

final_snap = run_herdr(["api", "snapshot"])["result"]["snapshot"]
print(
    json.dumps(
        {
            "version": final_snap.get("version"),
            "workspaces": [
                {"id": w.get("workspace_id"), "label": w.get("label"), "panes": w.get("pane_count")}
                for w in (final_snap.get("workspaces") or [])
            ],
        },
        indent=2,
    )
)
PY
