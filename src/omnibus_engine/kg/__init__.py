# SPDX-License-Identifier: Apache-2.0
"""Knowledge Graph curation, worktree MR staging, Backstage export, and OpsCryer views."""

from __future__ import annotations

from omnibus_engine.kg.backstage_export import (
    BACKSTAGE_API_VERSION,
    dump_backstage_yaml,
    export_backstage_entities,
)
from omnibus_engine.kg.context_tree import (
    CONTEXT_TREE_SCHEMA,
    build_default_decision_tree,
    compile_tailored_agent_context,
    evaluate_decision_tree,
    export_predumped_decision_tree,
    extract_task_parameters,
    rank_diagnostic_options,
    route_predumped_decision_tree,
    validate_context_decision_tree,
)
from omnibus_engine.kg.curator import (
    VALID_TIERS,
    add_curated_edge,
    curator_status,
    load_tier_graph,
    query_unified_knowledge,
    record_jev_observation,
    remove_curated_node,
    resolve_tier_graph_path,
    upsert_curated_node,
    validate_all_tiers,
)
from omnibus_engine.kg.external_graphs import (
    DEFAULT_AI_FOUNDATIONS_SPEC,
    ExternalGraphRegistry,
    ExternalGraphSourceSpec,
    build_ai_foundations_graph,
    validate_ai_foundations_graph,
    validate_external_graph,
)
from omnibus_engine.kg.graph import (
    SPATIAL_SCHEMA_VERSION,
    KnowledgeGraph,
    build_ecosystem_knowledge_graph,
    compute_graph_revision,
    to_spatial_graph_contract,
    write_ecosystem_knowledge_graph,
)
from omnibus_engine.kg.mr_stager import (
    clear_staged_preview,
    is_passive_mr_path,
    list_staged_mrs,
    stage_curated_mutation_mr,
    verify_passive_mr_diff,
)
from omnibus_engine.kg.opscryer_view import (
    build_spatial_graph_catalog,
    export_spatial_graph,
    filter_spatial_catalog_by_clearance,
    get_opscryer_integration_manifest,
)
from omnibus_engine.kg.profiler import (
    compute_raw_corpus_baseline,
    profile_operation,
    profile_span,
    run_curator_profile_suite,
)

__all__ = [
    "BACKSTAGE_API_VERSION",
    "CONTEXT_TREE_SCHEMA",
    "DEFAULT_AI_FOUNDATIONS_SPEC",
    "ExternalGraphRegistry",
    "ExternalGraphSourceSpec",
    "KnowledgeGraph",
    "SPATIAL_SCHEMA_VERSION",
    "VALID_TIERS",
    "add_curated_edge",
    "build_ai_foundations_graph",
    "build_ecosystem_knowledge_graph",
    "build_spatial_graph_catalog",
    "clear_staged_preview",
    "compile_tailored_agent_context",
    "compute_graph_revision",
    "compute_raw_corpus_baseline",
    "curator_status",
    "dump_backstage_yaml",
    "evaluate_decision_tree",
    "export_backstage_entities",
    "export_predumped_decision_tree",
    "export_spatial_graph",
    "extract_task_parameters",
    "filter_spatial_catalog_by_clearance",
    "get_opscryer_integration_manifest",
    "is_passive_mr_path",
    "list_staged_mrs",
    "load_tier_graph",
    "profile_operation",
    "profile_span",
    "query_unified_knowledge",
    "rank_diagnostic_options",
    "record_jev_observation",
    "remove_curated_node",
    "resolve_tier_graph_path",
    "route_predumped_decision_tree",
    "run_curator_profile_suite",
    "stage_curated_mutation_mr",
    "to_spatial_graph_contract",
    "upsert_curated_node",
    "validate_ai_foundations_graph",
    "validate_all_tiers",
    "validate_context_decision_tree",
    "validate_external_graph",
    "verify_passive_mr_diff",
    "write_ecosystem_knowledge_graph",
]
