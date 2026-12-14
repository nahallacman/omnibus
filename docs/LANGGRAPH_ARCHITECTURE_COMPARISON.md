<!-- SPDX-License-Identifier: Apache-2.0 -->
# Architecture Comparison: Omnibus & MeshWorks vs. LangGraph

> **Scope:** Evidence-backed engineering trade-off analysis for build-vs-buy and runtime boundary decisions (zero hype, zero strawmanning).

---

## 1. Executive Verdict (TL;DR)

**LangGraph and Omnibus/MeshWorks solve different layers of the AI engineering stack.** Treating them as direct substitutes leads to bad architectural choices in both directions:

- **LangGraph** is an **in-process stateful execution runtime** (`StateGraph` + superstep checkpointers + `interrupt()` + `BaseStore`) built to run **cyclic, multi-turn LLM workflows** inside a Python/JS application.
- **Omnibus & MeshWorks** form a **pre-execution deterministic control plane, MLS Knowledge Graph, and OS/git verification harness** designed to:
  1. **Deflect work away from LLMs entirely** via System 1 decision trees and deterministic CLI tooling,
  2. **Compile tier-adaptive, clearance-filtered context packs** from a persistent 3-tier + 4th-layer Knowledge Graph — ultra-compact (`<350` tokens, or `<280` for `npu_local`) for small/local models, while scaling up to richer multi-hop subgraphs, ADRs, and full file slices (up to `32k`–`128k` `max_prompt_tokens` per `config/cast-models.json`) for frontier models when complex tasks genuinely need broader starting context, and
  3. **Orchestrate and independently verify external coding agents** (`agy`, `omp`, or any CLI/API agent) across isolated git worktrees before accepting changes.

| Decision | Verdict | Why |
|---|---|---|
| Replace all of Omnibus/MeshWorks with LangGraph | **No** | Loses zero-LLM System 1 deflection, MLS lattice isolation (`~10–14µs`), air-gapped stdlib CLI portability, and OS/git Return-to-Truth attestation. |
| Rebuild cyclic graph orchestration inside Omnibus | **No** | Hand-rolling durable checkpointers, time-travel replay, and HITL `interrupt()`/`resume` reinvents the wheel. |
| **Selective Integration (Keep Omnibus's core + replace bespoke cyclic orchestration with MIT `langgraph`)** | **Recommended** | Replace bespoke multi-step/cyclic orchestration layers (`meshworks_agent_workflow.py`, `omp/orchestration.py`, complex wave loops) with MIT-licensed `langgraph` core as an optional `brain[langgraph]` extra — while keeping Omnibus's MLS KG, System 1 decision tree, and OS/git harness intact. |

---

## 2. Side-by-Side Technical Comparison

| Dimension | Omnibus & MeshWorks (Current Architecture) | LangGraph (2025–2026 v1.x Ecosystem) | Advantage |
|---|---|---|---|
| **Core Abstraction** | Persistent **Knowledge Graph** (`omnibus_engine/knowledge_graph.py`) + **Decision Tree Router** (`omnibus_engine/context_tree.py`, `bridge/decision_tree_router.py`) + **Disjoint Wave Scheduler** (`engine/swarm.py`) + **Harness Verifier** (`omnibus_engine/harness_invariants.py`) | **Directed Cyclic Execution Graph** (`StateGraph` with `TypedDict` state + reducers, or Functional API `@entrypoint`/`@task`) | **Different layers** |
| **Routing & Token Cost** | Deterministic token/predicate matching over `dtree:*` nodes compiles tier-budgeted `ctxpack:*` slices in `<1ms` with **`0` LLM tokens** (`<280–350` tokens for local/micro tiers, scaling dynamically up to `32k`–`128k` `max_prompt_tokens` for larger models via `config/cast-models.json` when task complexity warrants broader context); escalates along `system1 → npu_local → on_prem → agy` (`bridge/cast_harness.py`) | Conditional edges (`add_conditional_edges`) support deterministic Python functions *or* LLM router nodes; typical agent loops still incur per-step LLM orchestration turns (~14ms framework overhead + LLM latency) | **Omnibus** (for deflection & tier-adaptive pre-execution context budgeting) |
| **Knowledge Representation** | First-class typed **entity/edge Knowledge Graph** across 3 persistent tiers (`company > group > personal`) + 4th-layer repo `.ai/` `ProjectSlot`, compiled into portable offline `decision-tree.json` & `context_anchor.json` (`omnibus_engine/predump.py`) | **`BaseStore`** key-value / semantic vector store for cross-thread memories (e.g., `InMemoryStore`, Postgres/Oracle backends); no built-in 3-tier precedence resolver, schema-enforced topology graph, or offline bundle compiler | **Omnibus** (for structured enterprise topology & offline packs) |
| **Security & Multi-Level Access Control** | Native **Bell-LaPadula MLS lattice** `(rank, compartments)` in `omnibus_engine/mls_lattice.py`, hash-pinned consent, compartment diodes, M-of-N human-signed `DeclassificationCapsule`, `~10–14µs` warm slot resolution | Application-defined auth/RBAC around checkpointer & store APIs; no native MLS clearance lattice or M-of-N declassification; historical checkpointer serialization/auth CVEs require version pinning | **Omnibus** (critical for defense / STIG / multi-enclave) |
| **Execution Durability & Time Travel** | Coarse-grained atomic JSON files (`data/tasks.json`, `data/runs.json`) + `tmpfs` RAM cache; recovery happens at task/wave boundaries or inside the external CLI agent | **Superstep checkpointers** (`PostgresSaver`, `SqliteSaver`, `InMemorySaver`) serialize full state after every graph node; native **replay, fork, and time-travel debugging** | **LangGraph** (decisive win for in-process workflows) |
| **Human-in-the-Loop (HITL)** | Reactive monitoring (`engine/slack_watcher.py` 5m/1h FSM + Herdr pane status/tail polling) + manual pre-push gates (`herdr-reviewr`, `omnibus reconcile`) | First-class **`interrupt()` / `interrupt_before` / `Command(resume=...)`** pauses graph execution cleanly mid-node and resumes with typed human input | **LangGraph** (cleaner state pause/resume semantics) |
| **OS / Git Verification & Isolation** | Kernel-level `(st_dev, st_ino)` checks, `git_dir != common_dir` worktree proof, automaton scope intersection, `/proc` inspection, SHA-256 receipts (`omnibus_engine/harness_invariants.py`, `harness/bin/omnibus-attest`) | Not provided — LangGraph orchestrates Python callables/tools and trusts tool return values unless you build an external sandbox/verifier | **Omnibus** (essential for untrusted coding agents) |
| **Dependencies & Footprint** | **Zero third-party Python dependencies** for core stdlib execution; runs offline/air-gapped on any Python 3.10+ workstation or minimal CI container | Python/JS package tree (`langgraph`, `langchain-core`, checkpointer drivers); core library is MIT open source, but production Platform/LangSmith self-hosting requires Postgres + Redis + ClickHouse + K8s (16+ vCPU, 64GB+ RAM) | **Omnibus** (zero-infra local/air-gapped portability) |
| **Licensing & TCO** | Apache-2.0, `$0` license fees, zero telemetry egress; cost is internal engineering maintenance | MIT core (`$0`), but **LangGraph Platform / self-hosted LangSmith** requires **Enterprise commercial licensing** (often `$100k+/yr` + `~$1k+/mo` self-hosted infra; license beacon egress unless offline-negotiated) | **Omnibus** (or MIT `langgraph` core + OSS Langfuse if ever needed) |

---

## 3. Sparring-Partner Reality Check

### Where LangGraph Is Genuinely Stronger Than Us

1. **Step-level durability & time-travel replay:** If a 12-step agent workflow fails on step 9 (network blip, rate limit, bad tool call), LangGraph's checkpointer resumes cleanly from step 9 or lets you fork state at step 7 to test a different prompt. Omnibus tracks task status (`ready → in_progress → review → done`), not fine-grained sub-step checkpoints inside an agent run.
2. **First-class typed `interrupt()` / `resume`:** Pausing a workflow to ask a human for approval is a single primitive in LangGraph (`interrupt(payload)`). In Omnibus today, pausing relies on interactive CLI prompts (`agy`/`omp`), external Herdr pane polling (`engine/slack_watcher.py`), and manual operator gates.
3. **In-process cyclic state machines with reducers:** For tightly coupled iterative loops (e.g., `draft → critique → revise → verify` inside one service), `StateGraph` + typed state deltas beat ad-hoc `while` loops and custom glue code.
4. **Industry familiarity & maintenance burden:** Any Python AI engineer can read a `StateGraph` in 10 minutes. Omnibus's bespoke concepts (`dtree:*`, `ctxpack:*`, `cast_harness`, `golf_score`, `MLS ProjectSlot`, `predump`) carry real onboarding and maintenance costs — every line we own is a line we must test and keep clean.

### Where Omnibus & MeshWorks Are Genuinely Stronger Than LangGraph

1. **Solving the *pre-LLM* problem (System 1 deflection + tier-adaptive context sizing):** LangGraph assumes you are already inside an LLM-centric graph. Omnibus's biggest ROI comes from **never calling an LLM** for deterministic operations (`omnibus task`, `omnibus slack watch`, `omnibus reconcile`, `context route`, pre-dumped `decision-tree.json`), keeping context ultra-lean (`<280–350` tokens) for small/local tiers, and **expanding starting context intentionally for larger models** (`16k`–`128k` budgets in `config/cast-models.json`) only when multi-repo or architectural complexity calls for it.
2. **Real Knowledge Graph vs. flat key-value/vector memory:** `BaseStore` stores snippets and embeddings. Omnibus's Knowledge Graph models explicit **dependency topology, network isolation boundaries** (e.g., an isolated Kubernetes enclave cannot reach the on-prem inference cluster), **3-tier precedence** (`company > group > personal`), and **4th-layer `.ai/` repo overrides** with fail-closed conflict detection.
3. **Mandatory Access Control (MLS) built into context compilation:** Filtering knowledge by `(rank, compartments)` at `~10–14µs` before an LLM ever sees a token — plus M-of-N human `DeclassificationCapsule` releases — is fundamentally different from bolting RBAC onto an API gateway after the fact.
4. **External coding-agent Return-to-Truth governance:** Modern developer workflows run full autonomous CLIs (`agy`, `omp`, and other terminal coding-agent CLIs) in git worktrees. LangGraph doesn't wrap external terminal coding agents with kernel-level worktree proofs, scope-boundary diff audits, or test-gated completion receipts — Omnibus does.
5. **Air-gapped & per-request quota sovereignty:** Omnibus runs with zero external packages, zero license beacons, and routes explicitly around per-request billing quotas (`carbon_high` vs. free on-prem vs. local NPU vs. System 1).

---

## 4. Concrete Architectural Recommendations: Keep vs. Replace with LangGraph

### 1. Module-by-Module Replacement Matrix (Don't Reinvent the Wheel)

Rather than treating LangGraph as all-or-nothing, we should explicitly split our codebase into **what MIT `langgraph` core SHOULD replace** vs. **what Omnibus/MeshWorks MUST keep**:

| Current Subsystem / Module | Action | Rationale |
|---|---|---|
| `bridge/meshworks_agent_workflow.py` & `omp/orchestration.py` (planner → executor → reviewer → fixer loops) | **Replace with MIT `langgraph` (`StateGraph`)** | Exact sweet spot for LangGraph: cyclic multi-agent turns, typed state reducers, bounded retries, and `SqliteSaver`/`PostgresSaver` checkpoints without hand-rolling a workflow engine. |
| Multi-step `engine/swarm.py` wave execution (when waves need mid-wave pause/approval/retry) | **Replace/Back with `langgraph` + `interrupt()`** | Replaces ad-hoc polling + manual wave recovery with native superstep checkpoints, typed human approval gates (`interrupt()`/`Command(resume=...)`), and replay from failed steps. |
| `bridge/cast_harness.py` (`execute_hybrid_with_fallback` if expanded past single-hop escalation) | **Migrate loop layer to `langgraph`** | Keep the pure `npu_local`/`system1` guardrails and strict JSON validator, but let LangGraph manage multi-hop escalation state and checkpointing instead of growing a custom state machine. |
| `omnibus_engine/knowledge_graph.py`, `omnibus_engine/mls_lattice.py`, `omnibus_engine/predump.py` | **KEEP in Omnibus** | LangGraph's `BaseStore` does not provide 3-tier `company > group > personal` + 4th-layer `.ai/` precedence, Bell-LaPadula `(rank, compartments)` dominance (`~10–14µs`), M-of-N human declassification capsules, or offline pre-dumped bundles. |
| `omnibus_engine/context_tree.py`, `bridge/decision_tree_router.py` | **KEEP in Omnibus (feed into LangGraph)** | `<1ms`, `0`-token deterministic pre-LLM routing (`dtree:*` → tier-sized `ctxpack:*`, from `<350`-token micro-packs for small models up to rich multi-hop packs for frontier models) — acts as the zero-cost entry router before entering a `StateGraph`. |
| `omnibus_engine/harness_invariants.py`, `harness/bin/omnibus-attest`, `engine/reconciler.py` | **KEEP in Omnibus** | Kernel `(st_dev, st_ino)`, `git_dir != common_dir`, scope-boundary diff audit, and SHA-256 test receipts — LangGraph has zero OS/git worktree sandbox or verification plane. |
| Thin CLI & daemons (`engine/cli.py`, `engine/slack_watcher.py`, `engine/npu_probe.py`) | **KEEP stdlib-only** | Preserves zero-dependency workstation/air-gap operation; isolate LangGraph behind an optional extra (`pip install brain[langgraph]`) so core CLI never breaks without third-party packages. |

### 2. Target Composed Architecture (Optional `brain[langgraph]` Layer)

```mermaid
flowchart LR
    DT["Omnibus System 1 Router (context_tree / dtree:*) — 0 LLM tokens"] -->|"Deterministic hit"| S1["Direct CLI / Script Execution"]
    DT -->|"Needs multi-step agent loop + tier-sized MLS ctxpack"| LG["MIT LangGraph Runtime (StateGraph + Sqlite/PostgresSaver + interrupt())"]
    LG -->|"HITL Approval Gate"| HR["Operator (herdr-reviewr / Slack)"]
    HR -->|"Command(resume=...)"| LG
    LG -->|"Proposed worktree diff"| H["Omnibus Return-to-Truth Harness (brain attest + brain reconcile)"]
    H -->|"Verified GPG MR + Receipt"| G["Self-Hosted GitLab"]
```

- **Zero vendor lock-in:** Use **MIT-licensed `langgraph` core** + `SqliteSaver` (local) / `PostgresSaver` (shared) + open-source **Langfuse** if tracing is needed — explicitly avoiding `$100k+/yr` LangSmith Enterprise licensing and `beacon.langchain.com` egress.
- **Zero-dependency core preserved:** Core `omnibus` CLI, MLS KG, and verification harness remain 100% Python stdlib; `langgraph` lives behind an optional dependency boundary (`brain[langgraph]`) with graceful fallback when absent.

### 3. Near-Term Pilot If You Want to Validate Replacement First
Before rewriting anything big, run a small, time-boxed spike replacing **`omp/orchestration.py` / `bridge/meshworks_agent_workflow.py`** (planner → executor → reviewer → `reconcile` loop) with a ~120-line MIT `langgraph` `StateGraph` + `SqliteSaver` + `interrupt()` approval node before `git push` / MR open, measured head-to-head on reliability, LOC deleted, and crash-resume ergonomics.

---

## 5. Executive Build-vs-Buy Summary

| Executive Question | Grounded Answer |
|---|---|
| *"Why didn't we just buy/use LangGraph instead of building Omnibus?"* | LangGraph is a **runtime framework for building cyclic LLM apps**; Omnibus is our **zero-dependency developer control plane, MLS Knowledge Graph, and agent verification harness**. Buying LangGraph Enterprise solves app-level checkpointing/tracing — it does **not** give us deterministic System 1 deflection, 3-tier MLS context compilation, multi-repo worktree isolation, or Return-to-Truth verification across `agy`/`omp`. |
| *"Are we reinventing the wheel?"* | **Not on the core control plane** — and we explicitly commit **not** to reinvent LangGraph if/when we build stateful Python agent services (we'll compose MIT `langgraph` core under Omnibus's harness instead). |
| *"What is our maintenance risk?"* | Real and worth managing: keep Omnibus modular, stdlib-only, well-tested across automated CI suites, and prune unused abstractions rather than growing a competing workflow DSL. |
