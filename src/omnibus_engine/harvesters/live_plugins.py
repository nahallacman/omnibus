# SPDX-License-Identifier: Apache-2.0
"""Live cluster plugin runners (Prometheus GPU/VRAM/CPU/RAM + alerts, GitLab CI, Harbor, Backstage)."""

from __future__ import annotations

import json
import re
import ssl
from typing import Any, Callable, Mapping
from urllib.error import URLError
from urllib.parse import quote, urlencode

from omnibus_engine.security.harness_guard import GitAndEgressGuard
from omnibus_engine.security.path_and_dlp_guards import redact_sensitive_text, sanitize_untrusted_text

HttpFetcher = Callable[[str, dict[str, str], ssl.SSLContext | None, float], tuple[int, bytes]]
_SLUG_RE = re.compile(r"[^a-zA-Z0-9_.-]+")
_BS_REF_RE = re.compile(r"^(?:(?P<kind>[a-zA-Z0-9_-]+):)?(?:(?P<ns>[a-zA-Z0-9_.-]+)/)?(?P<name>[a-zA-Z0-9_.-]+)$")


def _slug(value: str) -> str:
    return _SLUG_RE.sub("-", str(value or "").strip().lower()).strip("-") or "item"


def _resolve_tok(delegated: Mapping[str, str], *keys: str) -> str:
    lowered = {str(k).strip().lower(): str(v).strip() for k, v in (delegated or {}).items() if str(v).strip()}
    for key in keys:
        if lowered.get(key.lower()):
            return lowered[key.lower()]
    return ""


def _safe_get_json(
    url: str,
    headers: dict[str, str],
    ssl_ctx: ssl.SSLContext | None,
    fetcher: HttpFetcher,
    guard: GitAndEgressGuard,
    timeout: float = 4.0,
) -> tuple[int, Any]:
    guard.validate_outbound_url(url)
    try:
        code, raw = fetcher(url, headers, ssl_ctx, timeout)
    except (URLError, OSError, ValueError):
        return 0, None
    if code < 200 or code >= 300 or not raw:
        return code, None
    try:
        return code, json.loads(raw.decode("utf-8"))
    except ValueError:
        return code, None


def harvest_prometheus_live(
    cfg: dict[str, Any],
    env: Mapping[str, str],
    fetcher: HttpFetcher,
    ssl_ctx: ssl.SSLContext | None,
    *,
    node_ips: Mapping[str, str] = (),  # type: ignore[assignment]
    k8s_nodes_meta: Mapping[str, Mapping[str, Any]] = (),  # type: ignore[assignment]
    workloads_map: Mapping[tuple[str, str], str] = (),  # type: ignore[assignment]
    delegated_tokens: Mapping[str, str] = (),  # type: ignore[assignment]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any], list[str]]:
    """Harvest Prometheus host CPU/RAM/GPU/VRAM/Temp (DCGM + nvidia-smi fallback) and firing alerts."""
    guard = GitAndEgressGuard()
    api_url = str(
        cfg.get("api_url") or env.get("OMNIBUS_PROMETHEUS_API_URL") or env.get("BRAIN_PROMETHEUS_API_URL") or ""
    ).strip().rstrip("/")
    if not api_url and cfg.get("base_url"):
        proxy = str(cfg.get("proxy_path") or "/api/proxy/prometheus").strip()
        api_url = f"{str(cfg['base_url']).rstrip('/')}/{proxy.lstrip('/')}"
    if not api_url:
        return [], [], {"hosts_measured": 0, "gpu_hosts_measured": 0, "firing_alerts_count": 0}, []

    tok = _resolve_tok(delegated_tokens, "prometheus_metrics", "prometheus", "default") or str(
        env.get(str(cfg.get("token_env") or "OMNIBUS_PROMETHEUS_TOKEN")) or ""
    ).strip()
    headers = {"Accept": "application/json", **({"Authorization": f"Bearer {tok}"} if tok else {})}
    grafana_base = str(cfg.get("grafana_base_url") or env.get("OMNIBUS_GRAFANA_URL") or "").strip().rstrip("/")
    n_ips = dict(node_ips or {})
    k_meta = dict(k8s_nodes_meta or {})
    w_map = dict(workloads_map or {})
    warnings: list[str] = []
    auth_error_code: int | None = None

    def _prom_query(expr: str) -> list[dict[str, Any]]:
        nonlocal auth_error_code
        if auth_error_code is not None:
            return []
        url = f"{api_url}/api/v1/query?{urlencode({'query': expr})}"
        code, doc = _safe_get_json(url, headers, ssl_ctx, fetcher, guard)
        if code in {401, 403}:
            auth_error_code = code
            return []
        if code < 200 or code >= 300 or not isinstance(doc, Mapping):
            return []
        res = (doc.get("data") or {}).get("result") if isinstance(doc.get("data"), Mapping) else []
        return [item for item in res if isinstance(item, Mapping)] if isinstance(res, list) else []

    def _resolve_node_name(metric: Mapping[str, Any]) -> str:
        for k in ("exported_node", "node", "nodename", "Hostname", "hostname"):
            val = str(metric.get(k) or "").strip()
            if val:
                return val
        inst_ip = str(metric.get("instance") or "").strip().split(":", 1)[0]
        return n_ips.get(inst_ip, inst_ip or "host")

    host_stats: dict[str, dict[str, Any]] = {}

    def _collect(expr: str, field_name: str, scale: float = 1.0) -> int:
        hits = 0
        for item in _prom_query(expr):
            metric = item.get("metric") if isinstance(item.get("metric"), Mapping) else {}
            val = item.get("value")
            if isinstance(val, list) and len(val) >= 2:
                try:
                    parsed = float(val[1]) * scale
                    if parsed != parsed:
                        continue
                    host_stats.setdefault(_resolve_node_name(metric), {})[field_name] = round(parsed, 1)
                    hits += 1
                except (TypeError, ValueError):
                    continue
        return hits

    _collect(
        str(cfg.get("cpu_query") or '100 - (avg by (instance,node) (rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)'),
        "cpu_pct",
    )
    _collect(
        str(cfg.get("mem_query") or "(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100"),
        "mem_pct",
    )
    gpu_hits = _collect(
        str(cfg.get("gpu_util_query") or "avg by (Hostname,exported_node,node,instance) (DCGM_FI_DEV_GPU_UTIL)"),
        "gpu_util_pct",
    )
    if gpu_hits == 0 and not cfg.get("gpu_util_query"):
        _collect("avg by (node,instance) (nvidia_smi_utilization_gpu_ratio * 100)", "gpu_util_pct")

    v_used = _collect(
        str(cfg.get("gpu_vram_used_query") or "sum by (Hostname,exported_node,node,instance) (DCGM_FI_DEV_FB_USED)"),
        "gpu_vram_used_mib",
    )
    v_free = _collect(
        str(cfg.get("gpu_vram_free_query") or "sum by (Hostname,exported_node,node,instance) (DCGM_FI_DEV_FB_FREE)"),
        "gpu_vram_free_mib",
    )
    if v_used == 0 and not cfg.get("gpu_vram_used_query"):
        _collect("sum by (node,instance) (nvidia_smi_memory_used_bytes) / 1048576", "gpu_vram_used_mib")
        _collect("sum by (node,instance) (nvidia_smi_memory_total_bytes) / 1048576", "gpu_vram_total_mib")
    elif v_used > 0 and v_free > 0:
        for st in host_stats.values():
            if "gpu_vram_used_mib" in st and "gpu_vram_free_mib" in st:
                st["gpu_vram_total_mib"] = round(float(st["gpu_vram_used_mib"]) + float(st["gpu_vram_free_mib"]), 1)

    t_hits = _collect(
        str(cfg.get("gpu_temp_query") or "max by (Hostname,exported_node,node,instance) (DCGM_FI_DEV_GPU_TEMP)"),
        "gpu_temp_c",
    )
    if t_hits == 0 and not cfg.get("gpu_temp_query"):
        _collect("max by (node,instance) (nvidia_smi_temperature_gpu)", "gpu_temp_c")

    if auth_error_code is not None:
        return [], [], {"hosts_measured": 0, "gpu_hosts_measured": 0, "firing_alerts_count": 0}, [f"prometheus_auth_required:{auth_error_code}"]

    nodes_out: list[dict[str, Any]] = []
    edges_out: list[dict[str, Any]] = []
    gpu_hosts_measured = 0
    for n_name in sorted(set(host_stats.keys()) | set(k_meta.keys())):
        st = dict(host_stats.get(n_name) or {})
        cpu_p, mem_p, gpu_p = st.get("cpu_pct"), st.get("mem_pct"), st.get("gpu_util_pct")
        v_u, v_t, g_temp = st.get("gpu_vram_used_mib"), st.get("gpu_vram_total_mib"), st.get("gpu_temp_c")
        vram_pct = round((float(v_u) / float(v_t)) * 100.0, 1) if (v_u is not None and v_t and float(v_t) > 0) else None
        cpu_st = "OK" if cpu_p is not None else "UNAVAILABLE_NO_EXPORTER"
        ram_st = "OK" if mem_p is not None else "UNAVAILABLE_NO_EXPORTER"
        gpu_st = "OK" if any(v is not None for v in (gpu_p, vram_pct, v_u, g_temp)) else "UNAVAILABLE_NO_EXPORTER"
        if gpu_st == "OK":
            gpu_hosts_measured += 1
        ok_cnt = sum(1 for s in (cpu_st, ram_st, gpu_st) if s == "OK")
        exp_st = "COMPLETE" if ok_cnt == 3 else ("PARTIAL_EXPORTERS" if ok_cnt > 0 else "UNAVAILABLE_NO_EXPORTER")
        hot = (
            (cpu_p is not None and float(cpu_p) >= 90.0)
            or (mem_p is not None and float(mem_p) >= 90.0)
            or (gpu_p is not None and float(gpu_p) >= 95.0)
            or (g_temp is not None and float(g_temp) >= 88.0)
        )
        links = [{"label": "Grafana Dashboards", "url": f"{grafana_base}/dashboards", "system": "grafana"}] if grafana_base else []
        nodes_out.append({
            "id": f"k8s-node-{_slug(n_name)}",
            "label": f"Node: {n_name}",
            "kind": "physical_hardware",
            "domain": "hardware_topology",
            "section": "z1_hardware",
            "level_index": 1,
            "summary": (
                f"Live metrics for {n_name} | cpu={f'{cpu_p}%' if cpu_p is not None else cpu_st} | "
                f"mem={f'{mem_p}%' if mem_p is not None else ram_st} | gpu={f'{gpu_p}%' if gpu_p is not None else gpu_st}"
            ),
            "status": "degraded" if hot else "healthy",
            "source_system": "prometheus_metrics",
            "primary_url": links[0]["url"] if links else "",
            "control_plane_urls": links,
            "metrics": {
                "cpu_pct": cpu_p,
                "mem_pct": mem_p,
                "gpu_util_pct": gpu_p,
                "gpu_vram_used_mib": v_u,
                "gpu_vram_total_mib": v_t,
                "gpu_vram_pct": vram_pct,
                "gpu_temp_c": g_temp,
                "cpu_status": cpu_st,
                "ram_status": ram_st,
                "gpu_status": gpu_st,
                "exporter_status": exp_st,
            },
        })

    # Firing alerts overlay
    firing_count = 0
    a_code, a_doc = _safe_get_json(f"{api_url}/api/v1/alerts", headers, ssl_ctx, fetcher, guard)
    if a_code == 200 and isinstance(a_doc, Mapping):
        raw_alerts = (a_doc.get("data") or {}).get("alerts") if isinstance(a_doc.get("data"), Mapping) else []
        for al in raw_alerts or ():
            if not isinstance(al, Mapping) or str(al.get("state") or "").lower() != "firing":
                continue
            firing_count += 1
            lbls = al.get("labels") if isinstance(al.get("labels"), Mapping) else {}
            ann = al.get("annotations") if isinstance(al.get("annotations"), Mapping) else {}
            a_name = str(lbls.get("alertname") or "Alert").strip()
            sev = str(lbls.get("severity") or "warning").lower()
            ns = str(lbls.get("namespace") or "").strip()
            dep = str(lbls.get("deployment") or lbls.get("statefulset") or lbls.get("service") or "").strip()
            summary = str(ann.get("summary") or ann.get("description") or a_name).strip()
            aid = f"alert-{_slug(a_name)}-{_slug(ns or dep or str(firing_count))}"
            nodes_out.append({
                "id": aid,
                "label": f"ALERT [{sev.upper()}]: {a_name}",
                "kind": "operational_process",
                "domain": "deployments_k8s",
                "status": "failed" if sev == "critical" else "degraded",
                "summary": f"Firing Prometheus alert {a_name} ({sev}): {summary}",
                "source_system": "prometheus_metrics",
                "metrics": {"alertname": a_name, "severity": sev, "firing": True},
            })
            target_id = w_map.get((ns, dep)) if (ns and dep) else None
            if target_id is None and lbls.get("instance"):
                inst_ip = str(lbls["instance"]).split(":", 1)[0]
                if inst_ip in n_ips:
                    target_id = f"k8s-node-{_slug(n_ips[inst_ip])}"
            if target_id:
                edges_out.append({"source": target_id, "target": aid, "relation": "firing_alert"})
    elif a_code in {401, 403}:
        return [], [], {"hosts_measured": 0, "gpu_hosts_measured": 0, "firing_alerts_count": 0}, [f"prometheus_auth_required:{a_code}"]
    elif a_code not in (0, 200):
        warnings.append(f"prometheus_alerts_http_{a_code}")

    stats = {"hosts_measured": len(host_stats), "gpu_hosts_measured": gpu_hosts_measured, "firing_alerts_count": firing_count}
    return nodes_out, edges_out, stats, warnings


def harvest_gitlab_live(
    cfg: dict[str, Any],
    env: Mapping[str, str],
    fetcher: HttpFetcher,
    ssl_ctx: ssl.SSLContext | None,
    *,
    delegated_tokens: Mapping[str, str] = (),  # type: ignore[assignment]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any], list[str]]:
    """Harvest GitLab v4 repositories, latest CI pipeline gates, and open MRs (suppresses 401/403 skeletons)."""
    guard = GitAndEgressGuard()
    api_url = str(
        cfg.get("api_url") or env.get("OMNIBUS_GITLAB_API_URL") or env.get("BRAIN_GITLAB_API_URL") or ""
    ).strip().rstrip("/")
    if not api_url:
        return [], [], {"open_mrs_count": 0, "tracked_projects": 0}, []
    tok = _resolve_tok(delegated_tokens, "gitlab_direct", "gitlab", "default") or str(
        env.get(str(cfg.get("token_env") or "GITLAB_TOKEN")) or env.get("GITLAB_READ_TOKEN") or ""
    ).strip()
    headers = {"Accept": "application/json", **({"PRIVATE-TOKEN": tok} if tok else {})}
    projects = [str(p).strip().strip("/") for p in (cfg.get("projects") or []) if str(p).strip()]
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    warnings: list[str] = []
    open_mrs_total = 0

    for proj in projects:
        enc = quote(proj, safe="")
        code, data = _safe_get_json(f"{api_url}/projects/{enc}", headers, ssl_ctx, fetcher, guard)
        if code in (401, 403):
            warnings.append(f"gitlab_auth_required:{proj}:{code}")
            continue
        if code != 200 or not isinstance(data, Mapping):
            warnings.append(f"gitlab_project_unavailable:{proj}:{code}")
            continue
        web_url = str(data.get("web_url") or "")
        p_code, p_data = _safe_get_json(f"{api_url}/projects/{enc}/pipelines?per_page=1", headers, ssl_ctx, fetcher, guard)
        p_status = "unknown"
        p_web = ""
        p_ref = ""
        p_sha = ""
        if p_code == 200 and isinstance(p_data, list) and p_data and isinstance(p_data[0], Mapping):
            p_status = str(p_data[0].get("status") or "unknown").lower()
            p_web = str(p_data[0].get("web_url") or "")
            raw_ref, _ = redact_sensitive_text(p_data[0].get("ref") or "")
            p_ref = sanitize_untrusted_text(raw_ref, max_len=80)
            raw_sha = str(p_data[0].get("sha") or "").strip()
            p_sha = sanitize_untrusted_text(raw_sha[:8], max_len=8) if raw_sha else ""

        open_mrs = 0
        open_mr_titles: list[str] = []
        if tok:
            m_code, m_data = _safe_get_json(
                f"{api_url}/projects/{enc}/merge_requests?state=opened&per_page=20", headers, ssl_ctx, fetcher, guard
            )
            if m_code == 200 and isinstance(m_data, list):
                open_mrs = len(m_data)
                open_mrs_total += open_mrs
                for mr_item in m_data:
                    if not isinstance(mr_item, Mapping):
                        continue
                    raw_title = str(mr_item.get("title") or "").strip()
                    if not raw_title:
                        continue
                    redacted_title, _ = redact_sensitive_text(raw_title)
                    clean_title = sanitize_untrusted_text(redacted_title, max_len=120)
                    if clean_title:
                        open_mr_titles.append(clean_title)
                    if len(open_mr_titles) >= 5:
                        break

        proj_id = f"proj-{_slug(proj)}"
        ci_id = f"test-ci-{_slug(proj)}"
        nodes.append({
            "id": proj_id,
            "label": f"Project: {proj}",
            "kind": "engineering_project",
            "domain": "company_org",
            "status": "healthy",
            "summary": f"GitLab repo {proj} | pipeline={p_status} | open_mrs={open_mrs}",
            "primary_url": web_url,
            "source_system": "gitlab_direct",
            "metrics": {
                "open_mrs": open_mrs,
                "pipeline_status": p_status,
                "pipeline_ref": p_ref,
                "pipeline_sha": p_sha,
                "open_mr_titles": open_mr_titles,
            },
        })
        ver_state = "VERIFIED_PASS" if p_status == "success" else ("FAILED" if p_status in {"failed", "canceled"} else "UNVERIFIED_NOT_RUN")
        nodes.append({
            "id": ci_id,
            "label": f"CI Gate: {proj} ({p_status})",
            "kind": "test_suite",
            "domain": "verification",
            "status": "healthy" if p_status == "success" else ("failed" if p_status in {"failed", "canceled"} else "pending"),
            "summary": f"Latest GitLab CI pipeline for {proj}: {p_status} ({ver_state})",
            "primary_url": p_web or (f"{web_url}/-/pipelines" if web_url else ""),
            "source_system": "gitlab_direct",
            "test_results": {"passed": 1 if p_status == "success" else 0, "failed": 1 if ver_state == "FAILED" else 0, "verification_state": ver_state},
        })
        edges.append({"source": proj_id, "target": ci_id, "relation": "verified_by"})

    return nodes, edges, {"open_mrs_count": open_mrs_total, "tracked_projects": len(projects)}, warnings


def harvest_harbor_live(
    cfg: dict[str, Any],
    env: Mapping[str, str],
    fetcher: HttpFetcher,
    ssl_ctx: ssl.SSLContext | None,
    *,
    delegated_tokens: Mapping[str, str] = (),  # type: ignore[assignment]
) -> tuple[list[dict[str, Any]], list[str]]:
    """Harvest Harbor / OCI v2 ``/health`` and project repository counts with offline fallback."""
    guard = GitAndEgressGuard()
    api_url = str(
        cfg.get("api_url") or env.get("OMNIBUS_REGISTRY_API_URL") or env.get("BRAIN_REGISTRY_API_URL") or ""
    ).strip().rstrip("/")
    if not api_url:
        return [], []
    tok = _resolve_tok(delegated_tokens, "harbor_registry", "harbor", "default")
    headers = {"Accept": "application/json", **({"Authorization": f"Bearer {tok}"} if tok else {})}
    projects = [str(p).strip() for p in (cfg.get("projects") or ("platform",)) if str(p).strip()]
    h_code, h_doc = _safe_get_json(f"{api_url}/health", headers, ssl_ctx, fetcher, guard)
    if h_code in {401, 403}:
        return [], [f"harbor_auth_required:{h_code}"]
    healthy = h_code == 200 and (not isinstance(h_doc, Mapping) or str(h_doc.get("status") or "healthy").lower() == "healthy")
    nodes: list[dict[str, Any]] = []
    warnings: list[str] = [] if h_code == 200 else [f"harbor_health_http_{h_code}"]
    for proj in projects:
        p_code, p_doc = _safe_get_json(f"{api_url}/projects?name={quote(proj, safe='')}", headers, ssl_ctx, fetcher, guard)
        if p_code in {401, 403}:
            warnings.append(f"harbor_auth_required:{proj}:{p_code}")
            continue
        repo_count = 0
        if p_code == 200 and isinstance(p_doc, list):
            for item in p_doc:
                if isinstance(item, Mapping) and item.get("name") == proj:
                    repo_count = int(item.get("repo_count") or 0)
                    break
        nodes.append({
            "id": f"dep-registry-{_slug(proj)}",
            "label": f"OCI Registry: {proj} ({repo_count} repos)",
            "kind": "dependency",
            "domain": "dependencies",
            "status": "healthy" if healthy else "offline",
            "summary": f"Container registry project '{proj}' (healthy={healthy}, repos={repo_count}).",
            "primary_url": api_url,
            "source_system": "harbor_registry",
            "metrics": {"repo_count": repo_count, "healthy": healthy},
        })
    return nodes, warnings


def harvest_backstage_live(
    cfg: dict[str, Any],
    env: Mapping[str, str],
    fetcher: HttpFetcher,
    ssl_ctx: ssl.SSLContext | None,
    *,
    delegated_tokens: Mapping[str, str] = (),  # type: ignore[assignment]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Harvest Backstage Software Catalog HTTP entities and relations."""
    guard = GitAndEgressGuard()
    base_url = str(cfg.get("base_url") or env.get("OMNIBUS_BACKSTAGE_URL") or env.get("BRAIN_BACKSTAGE_URL") or "").strip().rstrip("/")
    if not base_url:
        return [], [], []
    tok = _resolve_tok(delegated_tokens, "backstage_catalog", "backstage", "default") or str(
        env.get(str(cfg.get("token_env") or "OMNIBUS_BACKSTAGE_TOKEN")) or ""
    ).strip()
    headers = {"Accept": "application/json", **({"Authorization": f"Bearer {tok}"} if tok else {})}
    catalog_path = str(cfg.get("catalog_path") or "/api/catalog/entities").strip()
    code, doc = _safe_get_json(f"{base_url}/{catalog_path.lstrip('/')}?limit=200", headers, ssl_ctx, fetcher, guard)
    if code != 200:
        return [], [], [f"backstage_catalog_http_{code}"]
    entities = doc if isinstance(doc, list) else (doc.get("items") if isinstance(doc, Mapping) else [])
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    for ent in entities or ():
        if not isinstance(ent, Mapping):
            continue
        bs_kind = str(ent.get("kind") or "Component").strip()
        meta = ent.get("metadata") if isinstance(ent.get("metadata"), Mapping) else {}
        name = str(meta.get("name") or "").strip()
        if not name:
            continue
        ns = str(meta.get("namespace") or "default").strip() or "default"
        nid = f"backstage-{_slug(bs_kind)}-{_slug(ns)}-{_slug(name)}"
        page_url = f"{base_url}/catalog/{quote(ns, safe='')}/{quote(bs_kind.lower(), safe='')}/{quote(name, safe='')}"
        nodes.append({
            "id": nid,
            "label": str(meta.get("title") or name),
            "kind": "service",
            "domain": "deployments_k8s",
            "status": "healthy",
            "summary": str(meta.get("description") or f"Backstage {bs_kind} {ns}/{name}"),
            "primary_url": page_url,
            "source_system": "backstage_catalog",
        })
        for rel in ent.get("relations") or ():
            if not isinstance(rel, Mapping):
                continue
            m = _BS_REF_RE.match(str(rel.get("targetRef") or "").strip())
            if m and rel.get("type"):
                tid = f"backstage-{_slug(m.group('kind') or 'component')}-{_slug(m.group('ns') or 'default')}-{_slug(m.group('name') or '')}"
                edges.append({"source": nid, "target": tid, "relation": _slug(str(rel["type"])).replace("-", "_")})
    return nodes, edges, []
