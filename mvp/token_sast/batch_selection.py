"""Deterministic scoring and diverse selection of semantic SAST batches."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

from .graph import RepositoryGraph, SemanticBatch


SELECTION_POLICY_VERSION = "ep-co-tool-evidence-v2"

_PROPERTY_IMPACT = {
    "shell-command-injection": 20.0,
    "out-of-bounds-write": 18.0,
    "double-free": 18.0,
    "unbounded-copy": 17.0,
    "uncontrolled-format-string": 15.0,
    "null-dereference": 14.0,
}

_ENTRY_POINT_WEIGHT = {
    "main": 18.0,
    "callback-handler": 14.0,
    "externally-visible-function": 8.0,
}


def score_batches(
    graph: RepositoryGraph,
    batches: Iterable[SemanticBatch],
    findings: Iterable[dict[str, Any]],
) -> list[dict[str, Any]]:
    evidence_by_property: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for finding in findings:
        location = finding.get("location") or {}
        node = graph.function_by_location(
            str(location.get("path", "")), int(location.get("line", 0))
        )
        if node is not None:
            evidence_by_property.setdefault(str(finding.get("kind")), []).append(
                (node.id, finding)
            )

    scored: list[dict[str, Any]] = []
    for batch in batches:
        function_ids = set(batch.function_ids)
        evidence = [
            finding
            for function_id, finding in evidence_by_property.get(batch.property, [])
            if function_id in function_ids
        ]
        origins = sorted(
            {
                origin
                for finding in evidence
                for origin in finding.get("origins", [])
            }
        )
        function_count = len(batch.function_ids)
        line_count = sum(
            graph.functions[item].end_line - graph.functions[item].start_line + 1
            for item in batch.function_ids
        )
        estimated_tokens = sum(
            graph.functions[item].estimated_tokens for item in batch.function_ids
        )
        resolved = len(batch.edge_ids)
        unresolved = len(batch.unresolved_edge_ids)
        trace_ratio = resolved / (resolved + unresolved) if resolved + unresolved else 1.0
        size_fit = _size_fit(function_count, estimated_tokens)
        components = {
            "property_impact": _PROPERTY_IMPACT.get(batch.property, 10.0),
            "entry_point": _ENTRY_POINT_WEIGHT.get(batch.entry_point.kind, 5.0),
            "entry_confidence": round(batch.entry_point.confidence * 6.0, 4),
            "critical_operations": min(12.0, len(batch.critical_operations) * 4.0),
            "tool_candidate_evidence": min(18.0, len(evidence) * 6.0),
            "independent_tool_bonus": min(6.0, max(0, len(origins) - 1) * 3.0),
            "trace_resolution": round(trace_ratio * 12.0, 4),
            "size_fit": size_fit,
            "unresolved_penalty": -min(10.0, unresolved * 0.5),
        }
        base_score = round(sum(components.values()), 4)
        entry_node = graph.functions[batch.entry_point.function_id]
        scored.append(
            {
                "batch_id": batch.id,
                "policy_version": SELECTION_POLICY_VERSION,
                "property": batch.property,
                "entry_point": {
                    **batch.entry_point.to_dict(),
                    "symbol": entry_node.symbol,
                    "path": entry_node.path,
                    "line": entry_node.start_line,
                },
                "base_score": base_score,
                "score_components": components,
                "function_count": function_count,
                "line_count": line_count,
                "estimated_tokens": estimated_tokens,
                "critical_operation_count": len(batch.critical_operations),
                "critical_operations": [item.to_dict() for item in batch.critical_operations],
                "resolved_edge_count": resolved,
                "unresolved_edge_count": unresolved,
                "trace_resolution_ratio": round(trace_ratio, 4),
                "tool_candidate_count": len(evidence),
                "tool_origins": origins,
                "tool_finding_ids": sorted(finding["id"] for finding in evidence),
                "function_ids": list(batch.function_ids),
            }
        )
    return sorted(scored, key=lambda item: (-item["base_score"], item["batch_id"]))


def select_diverse_batches(
    scored_batches: Iterable[dict[str, Any]], *, count: int = 3
) -> list[dict[str, Any]]:
    catalog = [dict(item) for item in scored_batches]
    evidenced = [item for item in catalog if int(item.get("tool_candidate_count", 0)) > 0]
    # A final experiment batch must have an independent deterministic candidate
    # when enough evidenced batches exist. Zero-evidence graph batches remain in
    # the catalog for later exploration, but cannot displace an evidenced run.
    remaining = evidenced if len(evidenced) >= count else catalog
    selected: list[dict[str, Any]] = []
    used_properties: set[str] = set()
    used_directories: set[str] = set()
    while remaining and len(selected) < count:
        unseen_property_candidates = [
            item for item in remaining if item["property"] not in used_properties
        ]
        # When enough properties exist, representation is a hard selection
        # constraint rather than a bonus that a very dense duplicate property
        # can overwhelm.
        candidate_pool = unseen_property_candidates or remaining
        choices: list[tuple[float, str, dict[str, Any], dict[str, float]]] = []
        for item in candidate_pool:
            entry_path = Path(item["entry_point"]["path"])
            directory = entry_path.parts[0] if entry_path.parts else "."
            diversity = 10.0 if item["property"] not in used_properties else 0.0
            directory_bonus = 4.0 if directory not in used_directories else 0.0
            overlap = max(
                (_jaccard(item["function_ids"], chosen["function_ids"]) for chosen in selected),
                default=0.0,
            )
            overlap_penalty = round(overlap * 15.0, 4)
            selection_score = round(
                float(item["base_score"]) + diversity + directory_bonus - overlap_penalty,
                4,
            )
            choices.append(
                (
                    -selection_score,
                    item["batch_id"],
                    item,
                    {
                        "property_diversity_bonus": diversity,
                        "directory_diversity_bonus": directory_bonus,
                        "overlap_penalty": -overlap_penalty,
                    },
                )
            )
        _, _, chosen, selection_components = min(choices, key=lambda value: (value[0], value[1]))
        chosen["selection_rank"] = len(selected) + 1
        chosen["selection_components"] = selection_components
        chosen["selection_score"] = round(
            chosen["base_score"] + sum(selection_components.values()), 4
        )
        selected.append(chosen)
        used_properties.add(chosen["property"])
        entry_parts = Path(chosen["entry_point"]["path"]).parts
        used_directories.add(entry_parts[0] if entry_parts else ".")
        remaining = [item for item in remaining if item["batch_id"] != chosen["batch_id"]]
    return selected


def expand_selected_functions(
    graph: RepositoryGraph, selected: Iterable[dict[str, Any]]
) -> list[dict[str, Any]]:
    expanded: list[dict[str, Any]] = []
    for item in selected:
        copy = dict(item)
        copy["functions"] = [
            graph.functions[function_id].to_dict() for function_id in item["function_ids"]
        ]
        expanded.append(copy)
    return expanded


def _size_fit(function_count: int, estimated_tokens: int) -> float:
    if 5 <= function_count <= 25 and estimated_tokens <= 24_000:
        return 12.0
    if 2 <= function_count <= 40 and estimated_tokens <= 48_000:
        return 8.0
    if function_count == 1:
        return 3.0
    return 2.0


def _jaccard(left: Iterable[str], right: Iterable[str]) -> float:
    left_set, right_set = set(left), set(right)
    union = left_set | right_set
    return len(left_set & right_set) / len(union) if union else 0.0
