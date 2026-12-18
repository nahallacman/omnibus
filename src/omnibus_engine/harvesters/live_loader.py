# SPDX-License-Identifier: Apache-2.0
"""Live cluster and curated-KG harvester loader driven by Kubernetes ConfigMaps."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import ssl
from typing import Any, Callable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request

from omnibus_engine.harvesters._http import guarded_urlopen
from omnibus_engine.harvesters.live_plugins import (
    harvest_backstage_live,
    harvest_gitlab_live,
    harvest_harbor_live,
    harvest_prometheus_live,
)
from omnibus_engine.kg.curator import load_tier_graph
from omnibus_engine.security.harness_guard import GitAndEgressGuard

_RFC1123_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")

HttpFetcher = Callable[[str, dict[str, str], ssl.SSLContext | None, float], tuple[int, bytes]]


def has_live_harvester_config(env: Mapping[str, str] | None = None) -> bool:
    """Return True iff ``OMNIBUS_HARVESTER_CONFIG`` or ``OMNIBUS_COMPANY_KG_FILE`` points to an existing file."""
    source = os.environ if env is None else env
    for key in ("OMNIBUS_HARVESTER_CONFIG", "OMNIBUS_COMPANY_KG_FILE"):
        raw = str(source.get(key) or "").strip()
        if raw and Path(raw).is_file():
            return True
    return False


def _host_allowlist(url: str) -> frozenset[str]:
    host = (urlparse(str(url or "").strip()).hostname or "").strip().lower().rstrip(".")
    return frozenset({host}) if host else frozenset()


def _default_fetch(
    url: str,
    headers: dict[str, str],
    ssl_ctx: ssl.SSLContext | None,
    timeout: float,
) -> tuple[int, bytes]:
    req = Request(url, headers=headers)
    try:
        return guarded_urlopen(
            req,
            guard=GitAndEgressGuard(allowed_egress_hosts=_host_allowlist(url)),
            timeout=timeout,
            ssl_context=ssl_ctx,
        )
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
        elif key == "metrics" and isinstance(val, dict):
            mm = dict(prev.get("metrics") or {})
            mm.update(val)
            merged[key] = mm
        elif key in {"summary", "label", "primary_url"}:
            # Prefer existing curated text/URLs when incoming values are blank or generic placeholders.
            prev_s = str(prev.get(key) or "")
            if val and (not prev_s or prev_s.startswith(("https://brain.local/", "https://omnibus.local/"))):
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
        GitAndEgressGuard(allowed_egress_hosts=_host_allowlist(base_url)).validate_outbound_url(url)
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


def _extract_pod_faults(pod: Mapping[str, Any]) -> tuple[str | None, int]:
    st = pod.get("status") if isinstance(pod.get("status"), Mapping) else {}
    phase = str(st.get("phase") or "Unknown")
    restarts = 0
    reason: str | None = None
    for c_key in ("initContainerStatuses", "containerStatuses"):
        for cs in st.get(c_key) or ():
            if not isinstance(cs, Mapping):
                continue
            restarts += int(cs.get("restartCount") or 0)
            state = cs.get("state") if isinstance(cs.get("state"), Mapping) else {}
            waiting = state.get("waiting") if isinstance(state.get("waiting"), Mapping) else {}
            terminated = state.get("terminated") if isinstance(state.get("terminated"), Mapping) else {}
            last_term = (
                cs.get("lastState", {}).get("terminated", {})
                if isinstance(cs.get("lastState"), Mapping)
                else {}
            )
            if waiting.get("reason"):
                reason = str(waiting["reason"])
            elif terminated.get("reason") and terminated.get("reason") != "Completed":
                reason = str(terminated["reason"])
            elif last_term.get("reason") == "OOMKilled" and not cs.get("ready"):
                reason = "OOMKilled"
    if reason is None and phase in {"Failed", "Pending", "Unknown"}:
        reason = phase
    return reason, restarts


def _harvest_kubernetes_live(
    cfg: dict[str, Any],
    env: Mapping[str, str],
    fetcher: HttpFetcher,
    *,
    shared_meta: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    api_host = str(env.get("KUBERNETES_SERVICE_HOST") or "").strip()
    if not api_host:
        return [], [], []
    api_port = str(env.get("KUBERNETES_SERVICE_PORT") or "443").strip() or "443"
    host_fmt = f"[{api_host}]" if ":" in api_host and not api_host.startswith("[") else api_host
    base_url = f"https://{host_fmt}:{api_port}"
    parsed_base = urlparse(base_url)
    # Fail closed if KUBERNETES_SERVICE_HOST/PORT contains non-numeric port or URL path/query/fragment injection.
    if (
        not api_port.isdigit()
        or parsed_base.path
        or parsed_base.params
        or parsed_base.query
        or parsed_base.fragment
    ):
        return [], [], ["kubernetes_live: invalid KUBERNETES_SERVICE_HOST or KUBERNETES_SERVICE_PORT"]
    try:
        GitAndEgressGuard(allowed_egress_hosts=_host_allowlist(base_url)).validate_outbound_url(base_url)
    except (PermissionError, ValueError) as exc:
        return [], [], [f"kubernetes_live: blocked Kubernetes API endpoint ({exc})"]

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
    argocd_base = str(cfg.get("argocd_base_url") or env.get("OMNIBUS_ARGOCD_URL") or "").rstrip("/")
    node_dash_tpl = str(cfg.get("grafana_node_dashboard_path") or "")

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    warnings: list[str] = []
    node_ips: dict[str, str] = {}
    k8s_nodes_meta: dict[str, dict[str, Any]] = {}
    workloads_map: dict[tuple[str, str], str] = {}

    # 1. Harvest Kubernetes nodes (with CPU/Memory/GPU capacity) when ClusterRole permits.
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
            cap = st.get("capacity") if isinstance(st.get("capacity"), dict) else {}
            gpu_count = int(str(cap.get("nvidia.com/gpu") or cap.get("amd.com/gpu") or "0") or 0)
            if ip:
                node_ips[ip] = name
            k8s_nodes_meta[name] = {
                "internal_ip": ip,
                "ready": ready,
                "gpu_count": gpu_count,
                "cpu_capacity": str(cap.get("cpu") or ""),
                "memory_capacity": str(cap.get("memory") or ""),
            }
            cp_urls: list[dict[str, Any]] = []
            if grafana_base and node_dash_tpl and ip:
                cp_urls.append({
                    "label": f"Grafana Node ({name})",
                    "url": f"{grafana_base}{node_dash_tpl.replace('{ip}', ip).replace('{node}', name)}",
                    "system": "grafana",
                })
            nodes.append({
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
                "metadata": {"node_name": name, "internal_ip": ip, "ready": ready, "gpu_count": gpu_count},
                "metrics": k8s_nodes_meta[name],
            })

    # 2. Best-effort HTTPRoutes & Ingresses discovery for real clickable web UI URLs.
    svc_urls: dict[tuple[str, str], list[str]] = {}
    hr_status, hr_doc = _k8s_get_json(base_url, "/apis/gateway.networking.k8s.io/v1/httproutes", token, ssl_ctx, fetcher)
    if hr_status == 200:
        for hr in hr_doc.get("items") or []:
            hmeta = hr.get("metadata") or {}
            hspec = hr.get("spec") or {}
            hns = str(hmeta.get("namespace") or "default")
            hosts = [str(h).strip() for h in (hspec.get("hostnames") or []) if str(h).strip()]
            for rule in hspec.get("rules") or []:
                for backend in (rule.get("backendRefs") or []) if isinstance(rule, dict) else []:
                    bname = str(backend.get("name") or "").strip() if isinstance(backend, dict) else ""
                    bns = str(backend.get("namespace") or hns).strip() if isinstance(backend, dict) else hns
                    if bname and hosts:
                        svc_urls.setdefault((bns, bname), []).extend(f"https://{h}" for h in hosts)

    ing_status, ing_doc = _k8s_get_json(base_url, "/apis/networking.k8s.io/v1/ingresses", token, ssl_ctx, fetcher)
    if ing_status == 200:
        for ing in ing_doc.get("items") or []:
            imeta = ing.get("metadata") or {}
            ispec = ing.get("spec") or {}
            ins = str(imeta.get("namespace") or "default")
            for rule in ispec.get("rules") or []:
                host = str(rule.get("host") or "").strip() if isinstance(rule, dict) else ""
                for path_obj in ((rule.get("http") or {}).get("paths") or []) if isinstance(rule, dict) else []:
                    bname = str(((path_obj.get("backend") or {}).get("service") or {}).get("name") or "").strip() if isinstance(path_obj, dict) else ""
                    if host and bname:
                        svc_urls.setdefault((ins, bname), []).append(f"https://{host}")

    # 3. Best-effort Pods indexing for workload->node placement and CrashLoop/OOM faults.
    workload_nodes: dict[tuple[str, str], set[str]] = {}
    workload_faults: dict[tuple[str, str], list[dict[str, Any]]] = {}
    p_status, p_doc = _k8s_get_json(base_url, "/api/v1/pods", token, ssl_ctx, fetcher)
    if p_status == 200:
        for pod in p_doc.get("items") or []:
            if not isinstance(pod, dict):
                continue
            pmeta = pod.get("metadata") or {}
            pspec = pod.get("spec") or {}
            pns = str(pmeta.get("namespace") or "default")
            plbls = pmeta.get("labels") if isinstance(pmeta.get("labels"), dict) else {}
            owner = str(plbls.get("app.kubernetes.io/name") or plbls.get("app") or "").strip()
            for oref in pmeta.get("ownerReferences") or []:
                if not isinstance(oref, dict):
                    continue
                okind, oname = str(oref.get("kind") or ""), str(oref.get("name") or "")
                if okind == "StatefulSet" and oname:
                    owner = oname
                    break
                if okind == "ReplicaSet" and "-" in oname:
                    owner = oname.rsplit("-", 1)[0]
                    break
            if not owner:
                continue
            nname = str(pspec.get("nodeName") or "").strip()
            if nname:
                workload_nodes.setdefault((pns, owner), set()).add(nname)
            fault_reason, restarts = _extract_pod_faults(pod)
            if fault_reason:
                workload_faults.setdefault((pns, owner), []).append({
                    "pod": str(pmeta.get("name") or ""),
                    "reason": fault_reason,
                    "restarts": restarts,
                })

    # 4. Discover namespaces: cluster-wide in prod, graceful namespace-Role fallback in dev.
    ns_status, ns_doc = _k8s_get_json(base_url, "/api/v1/namespaces", token, ssl_ctx, fetcher)
    namespaces: list[str] = []
    if ns_status == 200:
        for item in ns_doc.get("items") or []:
            name = str((item.get("metadata") or {}).get("name") or "").strip(" ")
            if name and name not in exclude_ns:
                namespaces.append(name)
    else:
        fallback_ns = {
            n.strip(" ")
            for n in str(env.get("OMNIBUS_K8S_DISCOVERY_NAMESPACES") or "").split(",")
            if n.strip(" ")
        }
        for key in service_links:
            if "/" in str(key):
                fallback_ns.add(str(key).split("/", 1)[0].strip(" "))
        fallback_ns |= {"omnibus-dev", "opscryer-dev", "dev-envs", "brain-dev"}
        namespaces = sorted(n for n in fallback_ns if n and n not in exclude_ns)

    # 5. Harvest deployments and statefulsets per permitted namespace.
    for ns in sorted(set(namespaces)):
        # Enforce strict RFC-1123 DNS label validation before interpolating namespace into API paths.
        if not _RFC1123_LABEL_RE.fullmatch(ns):
            warnings.append(f"kubernetes_live: skipped invalid namespace {ns!r}")
            continue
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
                labels = meta.get("labels") if isinstance(meta.get("labels"), dict) else {}
                app_label = str(labels.get("app.kubernetes.io/name") or labels.get("app") or name).strip()
                faults = workload_faults.get((ns, name)) or workload_faults.get((ns, app_label)) or []
                placed = workload_nodes.get((ns, name)) or workload_nodes.get((ns, app_label)) or set()

                dep_id = f"k8s-deploy-{ns}-{name}"
                workloads_map[(ns, name)] = dep_id
                workloads_map.setdefault((ns, app_label), dep_id)

                cp_urls = list(service_links.get(f"{ns}/{name}") or [])
                for rurl in dict.fromkeys(svc_urls.get((ns, name)) or svc_urls.get((ns, app_label)) or []):
                    cp_urls.append({"label": f"{name} Web UI", "url": rurl, "system": "web"})
                argo_inst = str(labels.get("argocd.argoproj.io/instance") or "").strip()
                if argocd_base and argo_inst:
                    cp_urls.append({"label": f"ArgoCD: {argo_inst}", "url": f"{argocd_base}/applications/{argo_inst}", "system": "argocd"})
                primary_url = str(cp_urls[0].get("url") or "") if cp_urls and isinstance(cp_urls[0], dict) else ""

                if desired == 0:
                    w_status_str = "offline"
                elif ready_reps == 0 or any(f["reason"] in {"CrashLoopBackOff", "OOMKilled", "ImagePullBackOff"} for f in faults):
                    w_status_str = "failed"
                elif ready_reps < desired or faults:
                    w_status_str = "degraded"
                else:
                    w_status_str = "healthy"
                fault_suffix = f" | faults={','.join(f['reason'] for f in faults[:3])}" if faults else ""
                nodes.append({
                    "id": dep_id,
                    "label": f"{name} ({ns})",
                    "kind": "service",
                    "domain": "deployments_k8s",
                    "section": "z2_workloads",
                    "level_index": 2,
                    "summary": f"Kubernetes {kind_label} in {ns} ({ready_reps}/{desired} ready){fault_suffix}.",
                    "status": w_status_str,
                    "source_system": "kubernetes_live",
                    "primary_url": primary_url,
                    "control_plane_urls": cp_urls,
                    "metadata": {
                        "namespace": ns,
                        "workload_kind": kind_label,
                        "replicas": desired,
                        "ready_replicas": ready_reps,
                        "failing_pods_count": len(faults),
                    },
                })
                ns_children.append(dep_id)
                edges.append({"source": ns_id, "target": dep_id, "relation": "contains"})
                for pn in sorted(placed):
                    edges.append({"source": dep_id, "target": f"k8s-node-{pn}", "relation": "runs_on"})

        if ns_children:
            nodes.append({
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
            })

    if shared_meta is not None:
        shared_meta["k8s_node_ips"] = node_ips
        shared_meta["k8s_nodes"] = k8s_nodes_meta
        shared_meta["k8s_workloads"] = workloads_map
    return nodes, edges, warnings


def _harvest_http_probes(
    cfg: dict[str, Any],
    env: Mapping[str, str],
    fetcher: HttpFetcher,
) -> tuple[list[dict[str, Any]], list[str]]:
    raw_hosts = cfg.get("allowed_egress_hosts")
    cfg_hosts = (
        frozenset(str(h).strip().lower().rstrip(".") for h in ([raw_hosts] if isinstance(raw_hosts, str) else raw_hosts) if str(h).strip())
        if raw_hosts is not None
        else None
    )
    ssl_ctx = _build_ssl_context(str(env.get("SSL_CERT_FILE") or ""))
    # Accept both canonical 'probes' and legacy 'targets' lists plus string 'name=url' entries.
    raw_items = list(cfg.get("probes") or []) + list(cfg.get("targets") or [])
    raw_targets: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_items, start=1):
        if isinstance(item, dict):
            raw_targets.append(item)
        elif isinstance(item, str) and item.strip():
            txt = item.strip()
            if "=" in txt and not txt.startswith(("http://", "https://")):
                pname, purl = txt.split("=", 1)
                raw_targets.append({"name": pname.strip(), "url": purl.strip(), "primary_url": purl.strip()})
            else:
                raw_targets.append({"name": f"probe-{idx}", "url": txt, "primary_url": txt})
    if not raw_targets:
        return [], []

    def _probe_one(target: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        name = str(target.get("name") or "").strip()
        url = str(target.get("url") or "").strip()
        if not name or not url:
            return None, None
        warning: str | None = None
        try:
            eff_hosts = cfg_hosts if cfg_hosts is not None else _host_allowlist(url)
            GitAndEgressGuard(allowed_egress_hosts=eff_hosts).validate_outbound_url(url)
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
    delegated_tokens: Mapping[str, str] | None = None,
) -> dict[str, Any] | None:
    """Collect and merge mounted curated KG and live cluster harvesters into one graph payload."""
    source = os.environ if env is None else env
    if not has_live_harvester_config(source):
        return None
    fetcher = http_fetcher or _default_fetch
    ssl_ctx = _build_ssl_context(str(source.get("SSL_CERT_FILE") or ""))
    d_tokens = dict(delegated_tokens or {})
    nodes_by_id: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    warnings: list[str] = []
    shared_meta: dict[str, Any] = {}
    telemetry_stats: dict[str, Any] = {"gpu_hosts_measured": 0, "firing_alerts_count": 0, "open_mrs_count": 0}

    # 1. Load mounted company curated KG file when present.
    company_kg_raw = str(source.get("OMNIBUS_COMPANY_KG_FILE") or "").strip()
    loaded_kg_paths: set[str] = set()
    if company_kg_raw and Path(company_kg_raw).is_file():
        loaded_kg_paths.add(str(Path(company_kg_raw).resolve()))
        doc = load_tier_graph("company", explicit_path=Path(company_kg_raw))
        for n in doc.get("nodes") or []:
            if isinstance(n, dict):
                n_copy = dict(n)
                n_copy.setdefault("source_system", "omnibus_curated_kg")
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
            if ptype in {"brain_curated_kg", "omnibus_curated_kg"}:
                tier_paths = pcfg.get("tier_paths") if isinstance(pcfg.get("tier_paths"), dict) else {}
                for tier, path_str in tier_paths.items():
                    p = Path(str(path_str))
                    if p.is_file() and str(p.resolve()) not in loaded_kg_paths:
                        loaded_kg_paths.add(str(p.resolve()))
                        doc = load_tier_graph(str(tier), explicit_path=p)
                        for n in doc.get("nodes") or []:
                            if isinstance(n, dict):
                                n_copy = dict(n)
                                n_copy.setdefault("source_system", "omnibus_curated_kg")
                                _merge_node(nodes_by_id, n_copy)
                        edges.extend(e for e in (doc.get("edges") or []) if isinstance(e, dict))
            elif ptype == "kubernetes_live":
                k_nodes, k_edges, k_warn = _harvest_kubernetes_live(pcfg, source, fetcher, shared_meta=shared_meta)
                for n in k_nodes:
                    _merge_node(nodes_by_id, n)
                edges.extend(k_edges)
                warnings.extend(k_warn)
            elif ptype == "http_probes":
                p_nodes, p_warn = _harvest_http_probes(pcfg, source, fetcher)
                for n in p_nodes:
                    _merge_node(nodes_by_id, n)
                warnings.extend(p_warn)
            elif ptype == "prometheus_metrics":
                pr_nodes, pr_edges, pr_stats, pr_warn = harvest_prometheus_live(
                    pcfg, source, fetcher, ssl_ctx,
                    node_ips=shared_meta.get("k8s_node_ips") or {},
                    k8s_nodes_meta=shared_meta.get("k8s_nodes") or {},
                    workloads_map=shared_meta.get("k8s_workloads") or {},
                    delegated_tokens=d_tokens,
                )
                for n in pr_nodes:
                    _merge_node(nodes_by_id, n)
                edges.extend(pr_edges)
                warnings.extend(pr_warn)
                telemetry_stats["gpu_hosts_measured"] += int(pr_stats.get("gpu_hosts_measured", 0))
                telemetry_stats["firing_alerts_count"] += int(pr_stats.get("firing_alerts_count", 0))
            elif ptype in {"gitlab_direct", "backstage_gitlab"}:
                gl_nodes, gl_edges, gl_stats, gl_warn = harvest_gitlab_live(
                    pcfg, source, fetcher, ssl_ctx, delegated_tokens=d_tokens
                )
                for n in gl_nodes:
                    _merge_node(nodes_by_id, n)
                edges.extend(gl_edges)
                warnings.extend(gl_warn)
                telemetry_stats["open_mrs_count"] += int(gl_stats.get("open_mrs_count", 0))
            elif ptype == "harbor_registry":
                hb_nodes, hb_warn = harvest_harbor_live(pcfg, source, fetcher, ssl_ctx, delegated_tokens=d_tokens)
                for n in hb_nodes:
                    _merge_node(nodes_by_id, n)
                warnings.extend(hb_warn)
            elif ptype == "backstage_catalog":
                bs_nodes, bs_edges, bs_warn = harvest_backstage_live(
                    pcfg, source, fetcher, ssl_ctx, delegated_tokens=d_tokens
                )
                for n in bs_nodes:
                    _merge_node(nodes_by_id, n)
                edges.extend(bs_edges)
                warnings.extend(bs_warn)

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
        "telemetry_summary": telemetry_stats,
        "nodes": [nodes_by_id[k] for k in sorted(nodes_by_id)],
        "edges": edges,
    }


__all__ = [
    "collect_live_cluster_graph",
    "has_live_harvester_config",
]
