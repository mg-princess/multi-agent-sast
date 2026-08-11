"""Bounded on-demand traversal of deterministic intra-repository callee edges."""

from __future__ import annotations

import json
import re
from copy import deepcopy
from typing import Any

from .cache import FunctionSummaryCache
from .repository import RepositoryMap


def expand_callee_summaries(
    repository_map: RepositoryMap,
    cache: FunctionSummaryCache,
    primary_summary: dict[str, Any],
    *,
    tracked_value: str | None,
    property_name: str,
    remaining_disclosures: int,
    allowed_functions: frozenset[tuple[str, str, int, int]] | None = None,
) -> dict[str, Any]:
    """Resolve uniquely named callees, stopping at ambiguity, absence, or budget."""

    combined = deepcopy(primary_summary)
    related: list[dict[str, Any]] = []
    disclosures: list[dict[str, Any]] = []
    discovered_functions: set[str] = set()
    discovered_facts: set[str] = set()
    unresolved: list[dict[str, Any]] = []
    pruned: list[dict[str, Any]] = []
    pending = list(primary_summary.get("unresolved_edges", []))
    seen_symbols: set[str] = set()
    primary_function = primary_summary.get("function") or {}
    primary_identity = (
        f"{primary_function.get('path')}:{primary_function.get('symbol')}:"
        f"{primary_function.get('body_hash')}"
        if primary_function
        else None
    )

    while pending:
        edge = pending.pop(0)
        callee = edge.get("callee") if isinstance(edge, dict) else None
        if not isinstance(callee, str) or not callee:
            if isinstance(edge, dict):
                unresolved.append(edge)
            continue
        if callee in seen_symbols:
            pruned.append({**edge, "resolution": "duplicate-edge"})
            continue
        argument_index = edge.get("tracked_argument_index")
        if isinstance(argument_index, bool) or not isinstance(argument_index, int):
            pruned.append({**edge, "resolution": "not-scheduled-no-tracked-flow"})
            seen_symbols.add(callee)
            continue
        seen_symbols.add(callee)
        records = repository_map.functions_named(callee)
        if len(records) != 1:
            unresolved.append(
                {
                    **edge,
                    "resolution": "not-found" if not records else "ambiguous",
                    "candidate_functions": len(records),
                }
            )
            continue
        record = records[0]
        if allowed_functions is not None and (
            record.path,
            record.name,
            record.start_line,
            record.end_line,
        ) not in allowed_functions:
            pruned.append({**edge, "resolution": "selected-batch-boundary"})
            continue
        if record.identity == primary_identity or record.identity in discovered_functions:
            continue
        callee_tracked_value = _parameter_symbol(record, argument_index)
        if callee_tracked_value is None:
            unresolved.append({**edge, "resolution": "parameter-remap-failed"})
            continue
        key, key_data = cache.make_key(
            repository_id=repository_map.repository_id,
            path=record.path,
            function=record.name,
            body_hash=record.body_hash,
            tracked_value=callee_tracked_value,
            property_name=property_name,
        )
        summary = cache.get(key)
        if summary is None:
            if len(disclosures) >= remaining_disclosures:
                unresolved.append({**edge, "resolution": "function-budget-exhausted"})
                unresolved.extend(pending)
                break
            summary = repository_map.summarize(
                record,
                tracked_value=callee_tracked_value,
                property_name=property_name,
            )
            cache.put(key, key_data, summary)
            disclosures.append({"body": record.body, "summary": summary})
        related.append(summary)
        discovered_functions.add(record.identity)
        discovered_facts.add(
            json.dumps(
                {
                    "function": record.identity,
                    "property": property_name,
                    "tracked_value": callee_tracked_value,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        pending.extend(summary.get("unresolved_edges", []))

    combined["related_function_summaries"] = related
    combined["unresolved_edges"] = unresolved
    combined["pruned_edges"] = pruned
    return {
        "summary": combined,
        "disclosures": disclosures,
        "discovered_functions": discovered_functions,
        "discovered_facts": discovered_facts,
        "unresolved_edges": unresolved,
        "pruned_edges": pruned,
        "budget_exhausted": any(
            edge.get("resolution") == "function-budget-exhausted"
            for edge in unresolved
            if isinstance(edge, dict)
        ),
    }


def _parameter_symbol(record: Any, index: int) -> str | None:
    if index < 0 or index >= len(record.parameters):
        return None
    identifiers = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", record.parameters[index])
    return identifiers[-1] if identifiers else None
