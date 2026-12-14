# SPDX-License-Identifier: Apache-2.0
"""Live cluster and curated-KG harvester loader driven by Kubernetes ConfigMaps."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import ssl
from typing import Any, Callable, Mapping
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from omnibus_engine.kg.curator import load_tier_graph
from omnibus_engine.security.harness_guard import GitAndEgressGuard

HttpFetcher = Callable[[str, dict[str, str], ssl.SSLContext | None, float], tuple[int, bytes]]


def has_live_harvester_config(env: Mapping[str, str] | None = None) -> bool:
    """Return True iff ``OMNIBUS_HARVESTER_CONFIG`` or ``OMNIBUS_COMPANY_KG_FILE`` points to an existing file."""
    source = os.environ if env is None else env
    for key in ("OMNIBUS_HARVESTER_CONFIG", "OMNIBUS_COMPANY_KG_FILE"):
        raw = str(source.get(key) or "").strip()
        if raw and Path(raw).is_file():
            return True
    return False


def _default_fetch(
    url: str,
    headers: dict[str, str],
    ssl_ctx: ssl.SSLContext | None,
    timeout: float,
) -> tuple[int, bytes]:
    req = Request(url, headers=headers)
    try:
        with urlopen(req, timeout=timeout, context=ssl_ctx) as resp:  # noqa: S310
            return int(getattr(resp, "status", 200)), resp.read()
    except HTTPError as exc:
        return int(exc.code), b""


def _build_ssl_context(ca_path: str | None = None) -> ssl.SSLContext:
    if ca_path and Path(ca_path).is_file():
        return ssl.create_default_context(cafile=ca_path)
    return ssl.create_default_context()


def _merge_control_plane_urls(
    existing: list[dict[str, Any]] | None,
    incoming: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen: set[str] = set()
    for bucket in (existing or [], incoming or []):
        for item in bucket:
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "").strip()
            if not url or url in seen:
                continue
            seen.add(url)
            merged.append(
                {
                    "label": str(item.get("label") or url).strip(),
                    "url": url,
                    "system": str(item.get("system") or "web").strip(),
                }
            )
    return merged


def _merge_node(nodes_by_id: dict[str, dict[str, Any]], incoming: dict[str, Any]) -> None:
    nid = str(incoming.get("id") or "").strip()
    if not nid:
        return
    prev = nodes_by_id.get(nid)
    if prev is None:
        nodes_by_id[nid] = dict(incoming)
        return
    merged = dict(prev)
    for key, val in incoming.items():
        if key == "control_plane_urls":
            merged[key] = _merge_control_plane_urls(prev.get(key), val)
        elif key == "metadata" and isinstance(val, dict):
            m = dict(prev.get("metadata") or {})
            m.update(val)
            merged[key] = m
        elif key == "drilldown_children" and isinstance(val, list):
            combined = list(prev.get("drilldown_children") or []) + [str(c) for c in val if str(c)]
            merged[key] = list(dict.fromkeys(combined))
        elif key in {"summary", "label", "primary_url"}:
            # Prefer existing curated text/URLs when incoming values are blank or generic placeholders.
            if val and (not prev.get(key) or str(prev.get(key)).startswith("https://brain.local/")):
                merged[key] = val
        elif val is not None and val != "":
            merged[key] = val
    nodes_by_id[nid] = merged


def _k8s_get_json(
    base_url: str,
    path: str,
    token: str,
    ssl_ctx: ssl.SSLContext | None,
    fetcher: HttpFetcher,
) -> tuple[int, dict[str, Any]]:
    url = f"{base_url}{path}"
    headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
    try:
        status, raw = fetcher(url, headers, ssl_ctx, 4.0)
    except (URLError, OSError, ValueError):
        return 0, {}
    if status < 200 or status >= 300 or not raw:
        return status, {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
        return status, parsed if isinstance(parsed, dict) else {}
    except ValueError:
        return 0, {}


def _harvest_kubernetes_live(
    cfg: dict[str, Any],
    env: Mapping[str, str],
    fetcher: HttpFetcher,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    api_host = str(env.get("KUBERNETES_SERVICE_HOST") or "").strip()
    if not api_host:
        return [], [], []
    api_port = str(env.get("KUBERNETES_SERVICE_PORT") or "443").strip() or "443"
    host_fmt = f"[{api_host}]" if ":" in api_host and not api_host.startswith("[") else api_host
    base_url = f"https://{host_fmt}:{api_port}"

    token_path = Path(str(cfg.get("sa_token_path") or "/var/run/secrets/kubernetes.io/serviceaccount/token"))
    if not token_path.is_file():
        return [], [], ["kubernetes_live: service account token file missing"]
    token = token_path.read_text(encoding="utf-8").strip()
    if not token:
        return [], [], ["kubernetes_live: empty service account token"]
    ssl_ctx = _build_ssl_context(str(cfg.get("sa_ca_path") or "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"))

    exclude_ns = {str(n).strip() for n in (cfg.get("exclude_namespaces") or []) if str(n).strip()}
    service_links = cfg.get("service_links") if isinstance(cfg.get("service_links"), dict) else {}
    grafana_base = str(cfg.get("grafana_base_url") or env.get("OMNIBUS_GRAFANA_URL") or "").rstrip("/")
    node_dash_tpl = str(cfg.get("grafana_node_dashboard_path") or "")

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    warnings: list[str] = []

    # 1. Harvest Kubernetes nodes when ClusterRole permits cluster-wide node listing.
    n_status, n_doc = _k8s_get_json(base_url, "/api/v1/nodes", token, ssl_ctx, fetcher)
    if n_status == 200:
        for item in n_doc.get("items") or []:
            meta = item.get("metadata") or {}
            st = item.get("status") or {}
            name = str(meta.get("name") or "").strip()
            if not name:
                continue
            ready = any(
                c.get("type") == "Ready" and c.get("status") == "True"
                for c in (st.get("conditions") or [])
                if isinstance(c, dict)
            )
            ip = next(
                (str(a.get("address")) for a in (st.get("addresses") or []) if isinstance(a, dict) and a.get("type") == "InternalIP"),
                "",
            )
            cp_urls: list[dict[str, Any]] = []
            if grafana_base and node_dash_tpl and ip:
                cp_urls.append(
                    {
                        "label": f"Grafana Node ({name})",
                        "url": f"{grafana_base}{node_dash_tpl.replace('{ip}', ip)}",
                        "system": "grafana",
                    }
                )
            nodes.append(
                {
                    "id": f"k8s-node-{name}",
                    "label": f"Node: {name}",
                    "kind": "physical_hardware",
                    "domain": "hardware_topology",
                    "section": "z1_hardware",
                    "level_index": 1,
                    "status": "healthy" if ready else "degraded",
                    "source_system": "kubernetes_live",
                    "primary_url": cp_urls[0]["url"] if cp_urls else "",
                    "control_plane_urls": cp_urls,
                    "metadata": {"node_name": name, "internal_ip": ip, "ready": ready},
                }
            )

    # 2. Discover namespaces: cluster-wide in prod, graceful namespace-Role fallback in dev.
    ns_status, ns_doc = _k8s_get_json(base_url, "/api/v1/namespaces", token, ssl_ctx, fetcher)
    namespaces: list[str] = []
    if ns_status == 200:
        for item in ns_doc.get("items") or []:
            name = str((item.get("metadata") or {}).get("name") or "").strip()
            if name and name not in exclude_ns:
                namespaces.append(name)
    else:
        fallback_ns = {
            n.strip()
            for n in str(env.get("OMNIBUS_K8S_DISCOVERY_NAMESPACES") or "").split(",")
            if n.strip()
        }
        # Include namespaces referenced by service_links plus standard dev namespaces.
        for key in service_links:
            if "/" in str(key):
                fallback_ns.add(str(key).split("/", 1)[0].strip())
        fallback_ns |= {"brain-dev", "opscryer-dev", "dev-envs"}
        namespaces = sorted(n for n in fallback_ns if n and n not in exclude_ns)

    # 3. Harvest deployments and statefulsets per permitted namespace.
    for ns in sorted(set(namespaces)):
        ns_id = f"k8s-ns-{ns}"
        ns_children: list[str] = []
        for api_path, kind_label in (
            (f"/apis/apps/v1/namespaces/{ns}/deployments", "deployment"),
            (f"/apis/apps/v1/namespaces/{ns}/statefulsets", "statefulset"),
        ):
            w_status, w_doc = _k8s_get_json(base_url, api_path, token, ssl_ctx, fetcher)
            if w_status != 200:
                continue
            for item in w_doc.get("items") or []:
                meta = item.get("metadata") or {}
                spec = item.get("spec") or {}
                st = item.get("status") or {}
                name = str(meta.get("name") or "").strip()
                if not name:
                    continue
                desired = int(spec.get("replicas", 1) if spec.get("replicas") is not None else 1)
                ready_reps = int(st.get("readyReplicas", 0) or 0)
                dep_id = f"k8s-deploy-{ns}-{name}"
                links = service_links.get(f"{ns}/{name}")
                cp_urls = list(links) if isinstance(links, list) else []
                primary_url = str(cp_urls[0].get("url") or "") if cp_urls and isinstance(cp_urls[0], dict) else ""
                nodes.append(
                    {
                        "id": dep_id,
                        "label": f"{name} ({ns})",
                        "kind": "service",
                        "domain": "deployments_k8s",
                        "section": "z2_workloads",
                        "level_index": 2,
                        "summary": f"Kubernetes {kind_label} in {ns} ({ready_reps}/{desired} ready).",
                        "status": "healthy" if (desired == 0 or ready_reps >= desired) else "degraded",
                        "source_system": "kubernetes_live",
                        "primary_url": primary_url,
                        "control_plane_urls": cp_urls,
                        "metadata": {
                            "namespace": ns,
                            "workload_kind": kind_label,
                            "replicas": desired,
                            "ready_replicas": ready_reps,
                        },
                    }
                )
                ns_children.append(dep_id)
                edges.append({"source": ns_id, "target": dep_id, "relation": "contains"})

        if ns_children:
            nodes.append(
                {
                    "id": ns_id,
                    "label": f"Namespace: {ns}",
                    "kind": "namespace",
                    "domain": "deployments_k8s",
                    "section": "z1_namespaces",
                    "level_index": 1,
                    "summary": f"Live Kubernetes namespace '{ns}' ({len(ns_children)} workloads).",
                    "status": "healthy",
                    "source_system": "kubernetes_live",
                    "drilldown_children": sorted(ns_children),
                    "metadata": {"namespace": ns, "workload_count": len(ns_children)},
                }
            )
    return nodes, edges, warnings


def _harvest_http_probes(
    cfg: dict[str, Any],
    env: Mapping[str, str],
    fetcher: HttpFetcher,
) -> tuple[list[dict[str, Any]], list[str]]:
    guard = GitAndEgressGuard()
    ssl_ctx = _build_ssl_context(str(env.get("SSL_CERT_FILE") or ""))
    raw_targets = [t for t in (cfg.get("targets") or []) if isinstance(t, dict)]
    if not raw_targets:
        return [], []

    def _probe_one(target: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        name = str(target.get("name") or "").strip()
        url = str(target.get("url") or "").strip()
        if not name or not url:
            return None, None
        warning: str | None = None
        try:
            guard.validate_outbound_url(url)
            code, _ = fetcher(url, {"Accept": "application/json"}, ssl_ctx, 1.5)
            status = "healthy" if 200 <= code < 400 else "degraded"
        except (URLError, OSError, PermissionError, ValueError) as exc:
            code = 0
            status = "unreachable"
            warning = f"probe:{name}: {exc}"
        nid = str(target.get("node_id") or f"probe-{name}").strip()
        cp_urls = target.get("control_plane_urls") if isinstance(target.get("control_plane_urls"), list) else []
        node = {
            "id": nid,
            "label": name,
            "kind": "service",
            "domain": "deployments_k8s",
            "status": status,
            "source_system": "http_probes",
            "primary_url": str(target.get("primary_url") or ""),
            "control_plane_urls": cp_urls,
            "metadata": {"probe_name": name, "probe_url": url, "http_status": code},
        }
        return node, warning

    nodes: list[dict[str, Any]] = []
    warnings: list[str] = []
    # Probe endpoints concurrently with a tight 1.5s budget so upstream API gateways never time out.
    with ThreadPoolExecutor(max_workers=min(6, len(raw_targets))) as pool:
        futures = [pool.submit(_probe_one, t) for t in raw_targets]
        for fut in as_completed(futures):
            node, warn = fut.result()
            if node is not None:
                nodes.append(node)
            if warn:
                warnings.append(warn)
    nodes.sort(key=lambda item: str(item.get("id") or ""))
    return nodes, warnings


def collect_live_cluster_graph(
    env: Mapping[str, str] | None = None,
    *,
    http_fetcher: HttpFetcher | None = None,
) -> dict[str, Any] | None:
    """Collect and merge mounted curated KG and live cluster harvesters into one graph payload."""
    source = os.environ if env is None else env
    if not has_live_harvester_config(source):
        return None
    fetcher = http_fetcher or _default_fetch
    nodes_by_id: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    warnings: list[str] = []

    # 1. Load mounted company curated KG file when present.
    company_kg_raw = str(source.get("OMNIBUS_COMPANY_KG_FILE") or "").strip()
    loaded_kg_paths: set[str] = set()
    if company_kg_raw and Path(company_kg_raw).is_file():
        loaded_kg_paths.add(str(Path(company_kg_raw).resolve()))
        doc = load_tier_graph("company", explicit_path=Path(company_kg_raw))
        for n in doc.get("nodes") or []:
            if isinstance(n, dict):
                n_copy = dict(n)
                n_copy.setdefault("source_system", "brain_curated_kg")
                _merge_node(nodes_by_id, n_copy)
        edges.extend(e for e in (doc.get("edges") or []) if isinstance(e, dict))

    # 2. Execute enabled plugins from OMNIBUS_HARVESTER_CONFIG.
    cfg_raw = str(source.get("OMNIBUS_HARVESTER_CONFIG") or "").strip()
    if cfg_raw and Path(cfg_raw).is_file():
        try:
            harvester_doc = json.loads(Path(cfg_raw).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            harvester_doc = {}
        for plugin in harvester_doc.get("plugins") or []:
            if not isinstance(plugin, dict) or not plugin.get("enabled", True):
                continue
            ptype = str(plugin.get("type") or "").strip().lower()
            pcfg = plugin.get("config") if isinstance(plugin.get("config"), dict) else {}
            if ptype == "brain_curated_kg":
                tier_paths = pcfg.get("tier_paths") if isinstance(pcfg.get("tier_paths"), dict) else {}
                for tier, path_str in tier_paths.items():
                    p = Path(str(path_str))
                    if p.is_file() and str(p.resolve()) not in loaded_kg_paths:
                        loaded_kg_paths.add(str(p.resolve()))
                        doc = load_tier_graph(str(tier), explicit_path=p)
                        for n in doc.get("nodes") or []:
                            if isinstance(n, dict):
                                n_copy = dict(n)
                                n_copy.setdefault("source_system", "brain_curated_kg")
                                _merge_node(nodes_by_id, n_copy)
                        edges.extend(e for e in (doc.get("edges") or []) if isinstance(e, dict))
            elif ptype == "kubernetes_live":
                k_nodes, k_edges, k_warn = _harvest_kubernetes_live(pcfg, source, fetcher)
                for n in k_nodes:
                    _merge_node(nodes_by_id, n)
                edges.extend(k_edges)
                warnings.extend(k_warn)
            elif ptype == "http_probes":
                p_nodes, p_warn = _harvest_http_probes(pcfg, source, fetcher)
                for n in p_nodes:
                    _merge_node(nodes_by_id, n)
                warnings.extend(p_warn)

    if not nodes_by_id:
        return None

    # 3. Synthesize organization root node linking hardware & namespace groups for spatial navigation.
    org_name = str(source.get("OMNIBUS_ORG_NAME") or "Platform Operations").strip()
    top_children = sorted(
        nid
        for nid, node in nodes_by_id.items()
        if node.get("kind") in {"physical_hardware", "namespace", "company_team", "system"}
    )
    if not top_children:
        top_children = sorted(nodes_by_id.keys())
    root_id = "org-root"
    if root_id not in nodes_by_id:
        nodes_by_id[root_id] = {
            "id": root_id,
            "label": org_name,
            "kind": "company_root",
            "domain": "company_org",
            "section": "z0_overview",
            "level_index": 0,
            "summary": f"Live cluster and curated knowledge graph root for {org_name}.",
            "status": "healthy",
            "source_system": "live-cluster",
            "drilldown_children": top_children,
            "primary_url": str(source.get("OMNIBUS_GRAFANA_URL") or source.get("OMNIBUS_ARGOCD_URL") or ""),
        }
        for cid in top_children:
            edges.append({"source": root_id, "target": cid, "relation": "owns"})

    return {
        "schema_version": "2.0.0",
        "title": f"{org_name} Live Cluster Graph",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ai_invoked": False,
        "warnings": warnings,
        "nodes": [nodes_by_id[k] for k in sorted(nodes_by_id)],
        "edges": edges,
    }


__all__ = [
    "collect_live_cluster_graph",
    "has_live_harvester_config",
]
