# SPDX-License-Identifier: Apache-2.0
"""Deterministic Zero-AI Knowledge Graph harvesters and ask engine."""

from __future__ import annotations

from omnibus_engine.harvesters.ask_engine import answer_graph_question, tokenize_question
from omnibus_engine.harvesters.git_layers import (
    FOUR_LAYER_ORDER,
    GitLayersHarvester,
    GitRepoHarvester,
    harvest_four_layer_git_repos,
    harvest_git_repository,
)
from omnibus_engine.harvesters.markdown_docs import MarkdownDocsHarvester, harvest_markdown_directory
from omnibus_engine.harvesters.gitlab import (
    BackstageGitLabHarvester,
    GitLabDirectHarvester,
)
from omnibus_engine.harvesters.kubernetes import KubernetesLiveHarvester
from omnibus_engine.harvesters.obsidian import (
    DEFAULT_OBSIDIAN_EXCLUDE_DIRS,
    ObsidianVaultHarvester,
    harvest_obsidian_vault,
)
from omnibus_engine.harvesters.oci_registry import HarborRegistryHarvester
from omnibus_engine.harvesters.prometheus import PrometheusMetricsHarvester
from omnibus_engine.harvesters.registry import (
    BackstageCatalogHarvester,
    OmnibusCuratedKGHarvester,
    HarvestContext,
    HarvesterPlugin,
    HarvesterRegistry,
    HarvestResult,
    HttpProbesHarvester,
    WorkspaceAstHarvester,
    build_harvester_ssl_context,
    load_harvester_pipeline,
    merge_harvest_results,
    run_harvester_pipeline,
)
from omnibus_engine.harvesters.sources import (
    list_harvester_types,
    load_sources_registry,
    merge_source_result_into_tiers,
    register_source,
    remove_source,
    resolve_sources_file,
    summarize_indexed_corpus,
    sync_sources,
)

__all__ = [
    "BackstageCatalogHarvester",
    "BackstageGitLabHarvester",
    "DEFAULT_OBSIDIAN_EXCLUDE_DIRS",
    "FOUR_LAYER_ORDER",
    "GitLabDirectHarvester",
    "GitLayersHarvester",
    "GitRepoHarvester",
    "HarborRegistryHarvester",
    "HarvestContext",
    "HarvestResult",
    "HarvesterPlugin",
    "HarvesterRegistry",
    "HttpProbesHarvester",
    "KubernetesLiveHarvester",
    "MarkdownDocsHarvester",
    "ObsidianVaultHarvester",
    "OmnibusCuratedKGHarvester",
    "PrometheusMetricsHarvester",
    "WorkspaceAstHarvester",
    "answer_graph_question",
    "build_harvester_ssl_context",
    "harvest_four_layer_git_repos",
    "harvest_git_repository",
    "harvest_markdown_directory",
    "harvest_obsidian_vault",
    "list_harvester_types",
    "load_harvester_pipeline",
    "load_sources_registry",
    "merge_harvest_results",
    "merge_source_result_into_tiers",
    "register_source",
    "remove_source",
    "resolve_sources_file",
    "run_harvester_pipeline",
    "summarize_indexed_corpus",
    "sync_sources",
    "tokenize_question",
]
