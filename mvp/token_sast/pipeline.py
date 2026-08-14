"""End-to-end orchestration for the token-efficient SAST MVP."""

from __future__ import annotations

import json
from collections import Counter
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .agent_cache import AgentCallBudget, BudgetExceeded, CachedAgentRuntime
from .agent_roles import MultiAgentCoordinator
from .batch_scope import SelectedBatchScope
from .cache import FunctionSummaryCache
from .candidate_families import coalesce_selected_candidate_families
from .clang_analyzer import ClangAnalyzerAdapter, ClangAnalyzerConfig, deep_validation_reasons
from .clang_mapper import ClangASTMapper
from .exploration import expand_callee_summaries
from .graph import GraphQuerySession, RepositoryGraph, SemanticBatchBuilder, shard_batch
from .judge_routing import JudgeRoutingPolicy, deterministic_judge_decision
from .normalizers import load_candidates, semgrep_successful_paths
from .queueing import RiskQueue, SQLiteLeaseQueue
from .repository import RepositoryMap
from .routing import RoutingPolicy
from .schema import merge_findings, validate_finding
from .spec_collection import collect_specification_evidence
from .statistics import RunStatistics
from .validator import DeterministicFixtureValidator


@dataclass(frozen=True)
class PipelineConfig:
    analysis_root: Path
    raw_results: Path
    semgrep_results: Path
    ai_candidates: Path | None
    cache_path: Path
    output_path: Path | None = None
    high_uncertainty_threshold: float = 0.65
    max_candidates: int = 100
    max_functions: int = 100
    max_agent_calls: int = 50
    max_estimated_tokens: int = 100_000
    mapper_backend: str = "regex"
    require_clang_ast: bool = False
    semantic_batch_mode: str = "plan-only"
    shard_max_functions: int = 25
    shard_max_lines: int = 2_000
    shard_max_estimated_tokens: int = 24_000
    iterative_explorer: bool = False
    max_graph_queries_per_candidate: int = 3
    max_graph_functions_per_candidate: int = 5
    max_caller_depth_per_candidate: int = 4
    judge_routing_mode: str = "conditional"
    judge_high_uncertainty_threshold: float = 0.35
    clang_analyzer: ClangAnalyzerConfig = field(default_factory=ClangAnalyzerConfig)
    lease_queue_path: Path | None = None
    lease_seconds: float = 120.0
    worker_id: str = "pipeline-worker"
    batch_selection_path: Path | None = None
    selected_batch_ids: tuple[str, ...] = ()
    selected_candidate_ids: tuple[str, ...] = ()
    coalesce_candidate_families: bool = True
    code_disclosure_mode: str = "progressive-summary"
    reuse_function_summaries: bool = True
    precomputed_repository_specification: dict[str, Any] | None = None


def _tracked_value(finding: dict[str, Any]) -> str | None:
    source = finding.get("source") or {}
    return source.get("symbol") or finding.get("metadata", {}).get("tracked_value")


def run_pipeline(
    config: PipelineConfig, agent_runtime: CachedAgentRuntime | None = None
) -> dict[str, Any]:
    if config.code_disclosure_mode not in {"progressive-summary", "full-function"}:
        raise ValueError(
            "code_disclosure_mode must be 'progressive-summary' or 'full-function'"
        )
    stats = RunStatistics()
    if agent_runtime is not None:
        agent_runtime.budget = AgentCallBudget(
            max_calls=config.max_agent_calls,
            max_tokens=config.max_estimated_tokens,
            default_max_output_tokens=int(
                getattr(agent_runtime.backend, "max_output_tokens", 2_048)
            ),
        )
    repository_map = RepositoryMap.build(config.analysis_root)
    map_metadata = repository_map.metadata()
    batch_scope = (
        SelectedBatchScope.load(
            config.batch_selection_path,
            repository_id=repository_map.repository_id,
            requested_batch_ids=config.selected_batch_ids,
        )
        if config.batch_selection_path is not None
        else None
    )
    scoped_map_metadata = (
        batch_scope.scoped_repository_metadata(map_metadata)
        if batch_scope is not None
        else map_metadata
    )
    stats.record(
        "repository_mapper",
        input_value={"root": str(config.analysis_root), "operation": "rg_symbol_map"},
        output_value=map_metadata,
        count_tokens=False,
    )
    raw_findings, collection_stats = load_candidates(
        config.raw_results,
        config.semgrep_results,
        config.ai_candidates,
        config.analysis_root,
        include_initial_clang=not config.clang_analyzer.enabled,
    )
    static_tool_covered_paths = {
        "semgrep-ce": semgrep_successful_paths(
            config.semgrep_results, config.analysis_root
        )
    }
    specification_seed_findings = raw_findings
    if batch_scope is not None:
        scoped_properties = {str(batch["property"]) for batch in batch_scope.batches}
        specification_seed_findings = [
            finding
            for finding in raw_findings
            if finding.get("location", {}).get("path") in batch_scope.allowed_paths
            and finding.get("kind") in scoped_properties
            and batch_scope.contains_location(finding.get("location", {}))
        ]
    coordinator = MultiAgentCoordinator(agent_runtime, stats) if agent_runtime is not None else None
    agent_budget_error: BudgetExceeded | None = None
    specification_source = "deterministic-default"
    if config.precomputed_repository_specification is not None:
        specification = deepcopy(config.precomputed_repository_specification)
        specification_source = "precomputed-security-model-adapter"
        stats.record(
            "repository_specification",
            input_value={"source": specification_source},
            output_value=specification,
            count_tokens=False,
        )
    elif coordinator is not None:
        try:
            specification = coordinator.create_specification(
                scoped_map_metadata,
                specification_seed_findings,
                static_tool_covered_paths=static_tool_covered_paths,
                allowed_paths=(
                    batch_scope.allowed_paths if batch_scope is not None else None
                ),
            )
            specification_source = "agent"
        except BudgetExceeded as error:
            agent_budget_error = error
            specification = {
                "model_version": "not-generated-budget-exhausted",
                "focus_kinds": [],
                "sources": [],
                "sinks": [],
                "barriers": [],
                "wrapper_sinks": [],
                "variant_queries": [],
                "notes": ["Repository specification AI call was denied before dispatch."],
            }
            specification_source = "agent-budget-exhausted"
    else:
        specification = {
            "model_version": "deterministic-mvp",
            "focus_kinds": [],
            "sources": [],
            "sinks": [],
            "barriers": [],
            "wrapper_sinks": [],
            "variant_queries": [],
            "notes": ["No AI repository specification call was enabled."],
        }

    if config.mapper_backend == "clang":
        repository_graph = ClangASTMapper(
            config.analysis_root,
            extra_compile_args=config.clang_analyzer.compile_args,
        ).build(
            specification=specification,
            allow_regex_fallback=not config.require_clang_ast,
            allowed_paths=(batch_scope.allowed_paths if batch_scope is not None else None),
        )
    elif config.mapper_backend == "regex":
        repository_graph = RepositoryGraph.from_repository_map(
            repository_map, specification=specification
        )
    else:
        raise ValueError("mapper_backend must be 'regex' or 'clang'")
    if batch_scope is not None:
        batch_scope.validate_graph(repository_graph)
    stats.record(
        "repository_graph",
        input_value={"mapper_backend": config.mapper_backend},
        output_value=repository_graph.metadata(),
        count_tokens=False,
    )

    specification_findings, specification_collection = collect_specification_evidence(
        config.analysis_root,
        raw_findings,
        specification,
        repository_map,
        allowed_paths=batch_scope.allowed_paths if batch_scope is not None else None,
        static_tool_covered_paths=static_tool_covered_paths,
    )
    attached = repository_map.attach_functions(specification_findings)
    unique_findings, duplicates_removed = merge_findings(attached)
    origins_after_specification = Counter(
        origin for finding in unique_findings for origin in finding.get("origins", [])
    )
    candidates_before_scope = len(unique_findings)
    if batch_scope is not None:
        scoped_findings: list[dict[str, Any]] = []
        for finding in unique_findings:
            refs = batch_scope.refs_for_finding(finding, repository_graph)
            if not refs:
                continue
            finding["metadata"]["selected_batch_refs"] = refs
            scoped_findings.append(finding)
        unique_findings = scoped_findings
    if config.selected_candidate_ids:
        requested_candidate_ids = set(config.selected_candidate_ids)
        available_candidate_ids = {finding["id"] for finding in unique_findings}
        missing_candidate_ids = sorted(requested_candidate_ids - available_candidate_ids)
        if missing_candidate_ids:
            raise ValueError(
                "requested candidate ids not found after normalization and batch scope: "
                + ", ".join(missing_candidate_ids)
            )
        unique_findings = [
            finding for finding in unique_findings if finding["id"] in requested_candidate_ids
        ]
    repository_graph.add_critical_operations_from_findings(unique_findings)
    candidates_after_scope = len(unique_findings)
    if batch_scope is not None and config.coalesce_candidate_families:
        unique_findings, coalesced_candidates = coalesce_selected_candidate_families(
            unique_findings
        )
    else:
        coalesced_candidates = []
    if config.semantic_batch_mode not in {"off", "plan-only"}:
        raise ValueError("semantic_batch_mode must be 'off' or 'plan-only' in this stage")
    semantic_batches = (
        []
        if batch_scope is not None
        else SemanticBatchBuilder(repository_graph).build_catalog()
        if config.semantic_batch_mode == "plan-only"
        else []
    )
    execution_shards = [
        shard
        for batch in semantic_batches
        for shard in shard_batch(
            repository_graph,
            batch,
            max_functions=config.shard_max_functions,
            max_lines=config.shard_max_lines,
            max_estimated_tokens=config.shard_max_estimated_tokens,
        )
    ]
    batch_refs_by_function_property: dict[tuple[str, str], list[str]] = {}
    for batch in semantic_batches:
        for function_id in batch.function_ids:
            batch_refs_by_function_property.setdefault((function_id, batch.property), []).append(batch.id)
    if batch_scope is None:
        for finding in unique_findings:
            node = repository_graph.function_by_location(
                finding["location"]["path"], int(finding["location"]["line"])
            )
            if node is not None:
                refs = sorted(batch_refs_by_function_property.get((node.id, finding["kind"]), []))
                if refs:
                    finding["metadata"]["semantic_batch_refs"] = refs
    stats.record(
        "batch_builder",
        input_value={"entry_points": len(repository_graph.entry_points)},
        output_value={
            "batches": len(batch_scope.batches) if batch_scope is not None else len(semantic_batches),
            "shards": len(execution_shards),
            "selected": batch_scope is not None,
        },
        count_tokens=False,
    )
    stats.record(
        "orchestrator",
        input_value={"candidate_count": len(attached)},
        output_value={"unique_count": len(unique_findings)},
        candidates_in=len(attached),
        candidates_out=len(unique_findings),
        count_tokens=False,
    )

    cache = FunctionSummaryCache(config.cache_path)
    queue = RiskQueue(unique_findings)
    routing = RoutingPolicy(config.high_uncertainty_threshold)
    validator = DeterministicFixtureValidator()
    processed: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    unprocessed: list[dict[str, Any]] = []
    claimed_fingerprints: set[str] = set()
    discovered_functions: set[str] = set()
    discovered_facts: set[str] = set()
    validator_reason_counts: dict[str, int] = {}
    functions_disclosed = 0
    processed_candidates = 0
    stop_reason: str | None = None
    unresolved_edges: set[str] = set()
    pruned_edges: set[str] = set()

    if agent_budget_error is not None:
        stop_reason = "agent_budget_exhausted_before_repository_specification"

    while queue and agent_budget_error is None:
        if processed_candidates >= config.max_candidates:
            stop_reason = "candidate_budget_exhausted"
            break
        if stats.output()["totals"]["tokens"] >= config.max_estimated_tokens:
            stop_reason = "token_budget_exhausted"
            break

        finding = queue.pop()
        if finding["fingerprint"] in claimed_fingerprints:
            continue

        location = finding["location"]
        record = repository_map.function_at(location["path"], int(location["line"]))
        summary: dict[str, Any]
        if record is None:
            summary = {
                "function": None,
                "tracked_value": _tracked_value(finding) or "*",
                "property": finding["kind"],
                "sources": [],
                "sinks": [finding.get("sink")] if finding.get("sink") else [],
                "barriers": [],
                "unresolved_edges": [{"reason": "function_not_mapped"}],
                "evidence_lines": [],
                "producer": "deterministic-repository-mapper",
                "disclosed_line_count": 0,
                "estimated_input_tokens": 0,
            }
        else:
            discovered_functions.add(record.identity)
            key, key_data = cache.make_key(
                repository_id=repository_map.repository_id,
                path=record.path,
                function=record.name,
                body_hash=record.body_hash,
                tracked_value=_tracked_value(finding),
                property_name=finding["kind"],
            )
            cached = cache.get(key) if config.reuse_function_summaries else None
            if cached is not None:
                summary = cached
            else:
                if functions_disclosed >= config.max_functions:
                    stop_reason = "function_budget_exhausted"
                    unprocessed.append(finding)
                    break
                summary = repository_map.summarize(
                    record,
                    tracked_value=_tracked_value(finding),
                    property_name=finding["kind"],
                )
                if config.reuse_function_summaries:
                    cache.put(key, key_data, summary)
                functions_disclosed += 1
                stats.record(
                    "candidate_explorer",
                    input_value=record.body,
                    output_value=summary,
                    candidates_in=1,
                    candidates_out=1,
                    functions_disclosed=1,
                )

        expansion = expand_callee_summaries(
            repository_map,
            cache,
            summary,
            tracked_value=_tracked_value(finding),
            property_name=finding["kind"],
            remaining_disclosures=max(0, config.max_functions - functions_disclosed),
            allowed_functions=(
                batch_scope.function_keys if batch_scope is not None else None
            ),
        )
        summary = expansion["summary"]
        discovered_functions.update(expansion["discovered_functions"])
        discovered_facts.update(expansion["discovered_facts"])
        for edge in expansion["pruned_edges"]:
            pruned_edges.add(json.dumps(edge, sort_keys=True, separators=(",", ":")))
        for disclosure in expansion["disclosures"]:
            functions_disclosed += 1
            stats.record(
                "candidate_explorer",
                input_value=disclosure["body"],
                output_value=disclosure["summary"],
                candidates_in=0,
                candidates_out=0,
                functions_disclosed=1,
            )
        if expansion["budget_exhausted"]:
            stop_reason = "function_budget_exhausted_during_edge_traversal"
            unprocessed.append(finding)
            break

        graph_node = repository_graph.function_by_location(
            finding["location"]["path"], int(finding["location"]["line"])
        )
        if graph_node is not None:
            tracked_value = _tracked_value(finding)
            value_facts = repository_graph.value_evidence(graph_node.id, tracked_value)
            caller_trace = repository_graph.trace_callers(
                graph_node.id,
                tracked_value,
                max_depth=config.max_caller_depth_per_candidate,
                allowed_function_ids=(
                    set(batch_scope.function_ids) if batch_scope is not None else None
                ),
            )
            summary = deepcopy(summary)
            summary["graph_evidence"] = {
                "analysis_context_id": repository_graph.analysis_context_id,
                "mapper": repository_graph.mapper,
                "value_facts": value_facts,
                "caller_trace": caller_trace,
                "bounded": True,
            }
            finding["metadata"]["deterministic_graph_evidence"] = deepcopy(
                summary["graph_evidence"]
            )
            for fact in value_facts:
                discovered_facts.add(
                    json.dumps({"graph_value_fact": fact}, sort_keys=True, separators=(",", ":"))
                )
            for trace in caller_trace["traces"]:
                discovered_facts.add(
                    json.dumps({"caller_trace": trace}, sort_keys=True, separators=(",", ":"))
                )

        if record is not None and config.code_disclosure_mode == "full-function":
            summary = deepcopy(summary)
            summary["ablation_full_function"] = {
                "path": record.path,
                "symbol": record.name,
                "start_line": record.start_line,
                "end_line": record.end_line,
                "body": record.body,
                "purpose": "naive-cold-ablation-only",
            }
            summary["disclosed_line_count"] = len(record.body.splitlines())
            summary["estimated_input_tokens"] = max(
                1,
                (
                    len(json.dumps(summary, sort_keys=True, separators=(",", ":")))
                    + 3
                )
                // 4,
            )

        discovered_facts.add(finding["fingerprint"])
        for edge in expansion["unresolved_edges"]:
            unresolved_edges.add(json.dumps(edge, sort_keys=True, separators=(",", ":")))

        route = routing.decide(finding)
        finding["validation"].update(route)
        for reason in route["reasons"]:
            validator_reason_counts[reason] = validator_reason_counts.get(reason, 0) + 1
        if route["route"]:
            if coordinator is not None:
                try:
                    if config.iterative_explorer and graph_node is not None:
                        exploration = coordinator.explore_iteratively(
                            finding,
                            summary,
                            specification,
                            GraphQuerySession(
                                repository_graph,
                                max_queries=config.max_graph_queries_per_candidate,
                                max_functions_disclosed=config.max_graph_functions_per_candidate,
                                tracked_value=_tracked_value(finding),
                                allowed_function_ids=(
                                    set(batch_scope.function_ids)
                                    if batch_scope is not None
                                    else None
                                ),
                                max_caller_depth=config.max_caller_depth_per_candidate,
                            ),
                            seed_function_id=graph_node.id,
                        )
                    else:
                        exploration = coordinator.explore(finding, summary, specification)
                except BudgetExceeded as error:
                    agent_budget_error = error
                    stop_reason = "agent_budget_exhausted_before_candidate_explorer"
                    unprocessed.append(finding)
                    break
                for fact in exploration.get("security_facts", []):
                    discovered_facts.add(
                        json.dumps(
                            {"agent": "candidate_explorer", "fact": fact},
                            sort_keys=True,
                            separators=(",", ":"),
                        )
                    )
                for edge in exploration.get("unresolved_edges", []):
                    unresolved_edges.add(
                        json.dumps(
                            {"agent": "candidate_explorer", "edge": edge},
                            sort_keys=True,
                            separators=(",", ":"),
                        )
                    )
                try:
                    validated = coordinator.validate(
                        finding, summary, specification, exploration
                    )
                except BudgetExceeded as error:
                    agent_budget_error = error
                    stop_reason = "agent_budget_exhausted_before_path_validator"
                    unprocessed.append(finding)
                    break
            else:
                validated = validator.validate(finding, summary)
                stats.record(
                    "path_validator",
                    input_value={"finding": finding, "summary": summary},
                    output_value=validated["validation"],
                    candidates_in=1,
                    candidates_out=1,
                )
            processed.append(validated)
        else:
            finding["status"] = "skipped"
            finding["validation"].update(
                {"backend": None, "mocked": False, "verdict": "skipped", "rationale": route["reasons"][0]}
            )
            skipped.append(finding)
        claimed_fingerprints.add(finding["fingerprint"])
        processed_candidates += 1

    if queue:
        unprocessed.extend(queue.drain())
    if stop_reason is None:
        stop_reason = (
            "fixpoint_no_new_functions_or_security_facts"
            if not unresolved_edges
            else "bounded_traversal_exhausted_with_unresolved_edges"
        )

    processed.sort(key=lambda item: (item["location"]["path"], item["location"]["line"], item["kind"]))
    skipped.sort(key=lambda item: (item["location"]["path"], item["location"]["line"], item["kind"]))
    unprocessed.sort(key=lambda item: (item["location"]["path"], item["location"]["line"], item["kind"]))
    for finding in [*processed, *skipped]:
        validate_finding(finding)

    analyzer = ClangAnalyzerAdapter(config.clang_analyzer)
    deep_candidates = (
        [finding for finding in processed if deep_validation_reasons(finding)]
        if config.clang_analyzer.enabled
        else []
    )
    if config.clang_analyzer.enabled and config.lease_queue_path is not None:
        if config.lease_seconds < config.clang_analyzer.timeout_seconds + 5.0:
            raise ValueError(
                "lease_seconds must be at least clang analyzer timeout + 5 seconds"
            )
        lease_queue = SQLiteLeaseQueue(config.lease_queue_path)
        deep_repository_id = (
            f"{repository_map.repository_id}:"
            f"{analyzer.analysis_context_id(config.analysis_root)}"
        )
        lease_queue.seed(deep_repository_id, deep_candidates)
        by_fingerprint = {finding["fingerprint"]: finding for finding in deep_candidates}
        reused_results = 0
        for finding in deep_candidates:
            completed = lease_queue.completed_result(
                deep_repository_id, finding["fingerprint"]
            )
            if completed is not None:
                finding["metadata"]["deep_validation"] = completed | {"lease_cache_hit": True}
                reused_results += 1
        while True:
            lease = lease_queue.claim(
                config.worker_id,
                config.lease_seconds,
                repository_id=deep_repository_id,
            )
            if lease is None:
                break
            deep_result = analyzer.analyze(config.analysis_root, lease.payload)
            completed = lease_queue.complete(lease, deep_result)
            current = by_fingerprint.get(lease.payload.get("fingerprint"))
            if current is not None and completed:
                current["metadata"]["deep_validation"] = deep_result
            elif current is not None:
                current["metadata"]["deep_validation"] = {
                    "backend": analyzer.name,
                    "status": "lease_lost",
                    "trigger_reasons": deep_result.get("trigger_reasons", []),
                    "matched_diagnostics": 0,
                }
            stats.record(
                "clang_analyzer",
                input_value={"finding": lease.payload.get("id"), "reasons": deep_result["trigger_reasons"]},
                output_value=deep_result,
                candidates_in=1,
                candidates_out=1,
                count_tokens=False,
            )
        for finding in deep_candidates:
            if "deep_validation" in finding["metadata"]:
                continue
            completed = lease_queue.completed_result(
                deep_repository_id, finding["fingerprint"]
            )
            if completed is not None:
                finding["metadata"]["deep_validation"] = completed | {"lease_cache_hit": True}
                reused_results += 1
        lease_stats = lease_queue.stats() | {"reused_completed_results": reused_results}
    else:
        lease_stats = None
        for finding in deep_candidates:
            deep_result = analyzer.analyze(config.analysis_root, finding)
            finding["metadata"]["deep_validation"] = deep_result
            if config.clang_analyzer.enabled:
                stats.record(
                    "clang_analyzer",
                    input_value={"finding": finding["id"], "reasons": deep_result["trigger_reasons"]},
                    output_value=deep_result,
                    candidates_in=1,
                    candidates_out=1,
                    count_tokens=False,
                )

    judge_policy = JudgeRoutingPolicy(
        mode=config.judge_routing_mode,
        high_uncertainty_threshold=config.judge_high_uncertainty_threshold,
    )
    judge_reason_counts: dict[str, int] = {}
    judge_candidates: list[dict[str, Any]] = []
    deterministic_judge_candidates: list[dict[str, Any]] = []
    for finding in processed:
        judge_route = judge_policy.decide(finding)
        judge_route["ai_available"] = coordinator is not None
        finding["metadata"]["judge_routing"] = judge_route
        for reason in judge_route["reasons"]:
            judge_reason_counts[reason] = judge_reason_counts.get(reason, 0) + 1
        if judge_route["route"]:
            judge_candidates.append(finding)
        else:
            finding["metadata"]["judge_reporter"] = {
                "backend": "deterministic-conditional-reporter",
                "model": None,
                "response_id": None,
                "mocked": False,
                "cached": False,
                "decision": deterministic_judge_decision(finding, judge_route),
            }
            deterministic_judge_candidates.append(finding)

    if coordinator is None and judge_candidates:
        for finding in judge_candidates:
            judge_route = finding["metadata"]["judge_routing"]
            finding["metadata"]["judge_reporter"] = {
                "backend": "deterministic-mvp-reporter",
                "model": None,
                "response_id": None,
                "mocked": True,
                "cached": False,
                "decision": deterministic_judge_decision(finding, judge_route),
            }
        deterministic_judge_candidates = list(processed)
        judge_candidates = []

    judge_summary: dict[str, Any]
    if coordinator is not None and judge_candidates and agent_budget_error is None:
        try:
            judged, judge_summary = coordinator.judge(judge_candidates)
            judged_by_id = {finding["id"]: finding for finding in judged}
            processed = [judged_by_id.get(finding["id"], finding) for finding in processed]
        except BudgetExceeded as error:
            agent_budget_error = error
            stop_reason = "agent_budget_exhausted_before_judge_reporter"
            for finding in judge_candidates:
                finding["metadata"]["judge_reporter"] = {
                    "backend": None,
                    "model": None,
                    "response_id": None,
                    "mocked": False,
                    "cached": False,
                    "decision": {
                        "finding_id": finding["id"],
                        "disposition": "defer",
                        "severity": finding["severity"],
                        "confidence": finding["confidence"],
                        "summary": finding["title"],
                        "rationale": "Judge/Reporter call was denied by the agent budget.",
                    },
                }
            judge_summary = {
                "backend": None,
                "model": None,
                "response_id": None,
                "mocked": False,
                "cached": False,
                "run_summary": "Validated candidates were deferred because Judge/Reporter was not called.",
                "unresolved_risks": ["Agent budget exhausted before final reporting."],
            }
    elif coordinator is not None:
        judge_summary = {
            "backend": (
                "deterministic-conditional-reporter"
                if processed and not judge_candidates and agent_budget_error is None
                else None
            ),
            "model": None,
            "response_id": None,
            "mocked": False,
            "cached": False,
            "run_summary": (
                "AI Judge/Reporter was skipped because deterministic routing found no escalation candidates."
                if processed and not judge_candidates and agent_budget_error is None
                else "Judge/Reporter was not called because no AI-validated candidates were available."
            ),
            "unresolved_risks": (
                ["Agent budget exhausted before candidate completion."]
                if agent_budget_error is not None
                else []
            ),
        }
    else:
        stats.record(
            "judge_reporter",
            input_value={"findings": processed, "skipped": skipped},
            output_value={"reported_ids": [finding["id"] for finding in processed]},
            candidates_in=len(processed) + len(skipped),
            candidates_out=len(processed),
        )
        judge_summary = {
            "backend": "deterministic-mvp-reporter",
            "model": None,
            "response_id": None,
            "mocked": True,
            "cached": False,
            "run_summary": "Deterministic MVP preserved every validated synthetic finding.",
            "unresolved_risks": [],
        }
    reported = [
        finding
        for finding in processed
        if finding.get("metadata", {}).get("judge_reporter", {}).get("decision", {}).get(
            "disposition", "report"
        )
        == "report"
    ]
    deferred = [
        finding
        for finding in processed
        if finding.get("metadata", {}).get("judge_reporter", {}).get("decision", {}).get(
            "disposition"
        )
        == "defer"
    ]
    dropped = [
        finding
        for finding in processed
        if finding.get("metadata", {}).get("judge_reporter", {}).get("decision", {}).get(
            "disposition"
        )
        == "drop"
    ]
    statistics = stats.output()
    statistics.update(
        {
            "cache": cache.stats(),
            "candidates": {
                **{key: value for key, value in collection_stats.items() if key not in {"tools"}},
                "duplicates_removed": duplicates_removed,
                "by_origin_after_specification": dict(
                    sorted(origins_after_specification.items())
                ),
                "unique_candidates": len(unique_findings),
                "selected_scope_candidates": candidates_after_scope,
                "selected_candidate_ids": list(config.selected_candidate_ids),
                "coalesced_candidates": len(coalesced_candidates),
                "processed_candidates": processed_candidates,
                "validator_calls": statistics["roles"]["path_validator"]["calls"],
                "validator_requests": statistics["roles"]["path_validator"]["requests"],
                "validator_skips": len(skipped),
                "reported_findings": len(reported),
                "deferred_findings": len(deferred),
                "dropped_findings": len(dropped),
                "unprocessed_candidates": len(unprocessed),
            },
            "validator": {
                "backend": (
                    agent_runtime.backend.name if agent_runtime is not None else validator.backend
                ),
                "model": (
                    agent_runtime.backend.model if agent_runtime is not None else None
                ),
                "mocked": (
                    agent_runtime.backend.mocked if agent_runtime is not None else validator.mocked
                ),
                "routing_reasons": dict(sorted(validator_reason_counts.items())),
            },
            "judge_routing": {
                "mode": config.judge_routing_mode,
                "high_uncertainty_threshold": config.judge_high_uncertainty_threshold,
                "ai_candidates": len(judge_candidates),
                "deterministic_candidates": len(deterministic_judge_candidates),
                "ai_calls": statistics["roles"]["judge_reporter"]["agent_calls"],
                "ai_requests": statistics["roles"]["judge_reporter"]["agent_requests"],
                "reasons": dict(sorted(judge_reason_counts.items())),
            },
            "tools": collection_stats["tools"],
            "specification_collection": specification_collection,
            "agent_cache": (
                agent_runtime.cache.stats() if agent_runtime is not None else None
            ),
            "agent_budget": (
                agent_runtime.budget.stats()
                if agent_runtime is not None and agent_runtime.budget is not None
                else None
            ),
            "exploration": {
                "discovered_functions": len(discovered_functions),
                "discovered_security_facts": len(discovered_facts),
                "claimed_fingerprints": len(claimed_fingerprints),
                "stop_reason": stop_reason,
                "unresolved_edges": len(unresolved_edges),
                "pruned_edges": len(pruned_edges),
                "scope": "bounded-on-demand-callee-and-caller-traversal",
                "iterative_graph_queries": config.iterative_explorer,
                "budgets": {
                    "max_candidates": config.max_candidates,
                    "max_functions": config.max_functions,
                    "max_agent_calls": config.max_agent_calls,
                    "max_estimated_tokens": config.max_estimated_tokens,
                    "estimated_tokens_consumed": statistics["totals"]["tokens"],
                },
            },
        }
    )
    result = {
        "schema_version": "1.0.0",
        "policy": {
            "skill": "token-efficient-sast",
            "progressive_disclosure": config.code_disclosure_mode,
            "cache_key": "repository+path+function+body_hash+tracked_value+property",
            "reuse_function_summaries": config.reuse_function_summaries,
            "coalesce_candidate_families": config.coalesce_candidate_families,
            "validator_routing": "sink_reached_or_conflict_or_high_uncertainty",
            "judge_routing": config.judge_routing_mode,
            "agent_contract": "role prompt + strict JSON Schema",
        },
        "multi_agent": {
            "enabled": agent_runtime is not None,
            "backend": agent_runtime.backend.name if agent_runtime is not None else None,
            "model": agent_runtime.backend.model if agent_runtime is not None else None,
            "mocked": agent_runtime.backend.mocked if agent_runtime is not None else True,
            "reproducibility": (
                agent_runtime.backend.reproducibility_metadata
                if agent_runtime is not None
                else None
            ),
            "roles": [
                "repository_specification",
                "candidate_explorer",
                "path_validator",
                "judge_reporter",
            ],
            "repository_specification": specification,
            "repository_specification_source": specification_source,
            "deterministic_collection": specification_collection,
            "judge_reporter": judge_summary,
            "budget_error": (
                {
                    "role": agent_budget_error.role,
                    "reason": agent_budget_error.reason,
                    "requested": agent_budget_error.requested,
                    "remaining": agent_budget_error.remaining,
                }
                if agent_budget_error is not None
                else None
            ),
        },
        "repository_map": {
            key: value for key, value in map_metadata.items() if key != "root"
        },
        "repository_graph": repository_graph.metadata(include_functions=False),
        "batch_scope": (
            batch_scope.result_metadata(
                candidates_before=candidates_before_scope,
                candidates_after_scope=candidates_after_scope,
                candidates_after_coalescing=len(unique_findings),
            )
            if batch_scope is not None
            else {
                "enabled": False,
                "candidates_before_scope": candidates_before_scope,
                "candidates_after_scope": len(unique_findings),
                "candidates_excluded": 0,
                "candidates_after_family_coalescing": len(unique_findings),
                "candidates_coalesced": 0,
            }
        ),
        "semantic_batch_plan": {
            "mode": "selected" if batch_scope is not None else config.semantic_batch_mode,
            "policy": "entry-point forward reachability intersected with property-specific critical-operation reverse reachability",
            "batches": (
                [deepcopy(batch) for batch in batch_scope.batches]
                if batch_scope is not None
                else [batch.to_dict() for batch in semantic_batches]
            ),
            "shards": [shard.to_dict() for shard in execution_shards],
            "selected_batch_ids": (
                list(batch_scope.batch_ids) if batch_scope is not None else []
            ),
            "selection_deferred": batch_scope is None,
        },
        "deep_validation": {
            "enabled": config.clang_analyzer.enabled,
            "backend": analyzer.name,
            "routed_candidates": len(deep_candidates),
            "lease_queue": lease_stats,
        },
        "findings": reported,
        "deferred_findings": deferred,
        "dropped_findings": dropped,
        "skipped_candidates": skipped,
        "unprocessed_candidates": unprocessed,
        "coalesced_candidates": coalesced_candidates,
        "statistics": statistics,
    }
    if config.output_path is not None:
        config.output_path.parent.mkdir(parents=True, exist_ok=True)
        config.output_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result
