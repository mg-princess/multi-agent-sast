"""Deterministic rg candidate collection driven by an AI repository specification."""

from __future__ import annotations

import json
import re
import subprocess
from copy import deepcopy
from pathlib import Path
from typing import Any

from .repository import RepositoryMap
from .schema import canonical_kind, finalize_finding, normalize_path, title_for
from .sink_models import scoped_static_sink_coverage, standard_sink_argument_index


_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_AI_SPECIFICATION_ORIGIN = "ai-specification"
_AI_VARIANT_ORIGIN = "ai-variant-mining"
_REQUIRED_CONDITIONS = {
    "double-free": ["the same allocation is released twice without reassignment"],
    "unbounded-copy": ["the source exceeds the destination capacity"],
    "uncontrolled-format-string": ["the format value is controlled by an external caller"],
    "shell-command-injection": ["external input reaches the shell without quoting or validation"],
}


def collect_specification_evidence(
    root: Path,
    findings: list[dict[str, Any]],
    specification: dict[str, Any],
    repository_map: RepositoryMap | None = None,
    *,
    allowed_paths: set[str] | frozenset[str] | None = None,
    static_tool_covered_paths: dict[str, set[str] | frozenset[str]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Compile safe literal spec items into rg observations and bounded candidates.

    Sink presence remains only a candidate. Property-specific deterministic guards
    avoid obvious safe lookalikes before routing candidates to semantic validation.
    """

    candidates = [deepcopy(finding) for finding in findings]
    focus_kinds = {
        canonical_kind(str(value)) or str(value) for value in specification.get("focus_kinds", [])
    }
    static_coverage = scoped_static_sink_coverage(
        findings, static_tool_covered_paths, allowed_paths
    )
    fully_covered_keys = {
        (
            item["sink_symbol"],
            item["property"],
            item["argument_index"],
        )
        for item in static_coverage
        if item["scope_coverage"] == "complete"
    }
    sink_patterns, rejected_sinks, skipped_covered_sinks = _sink_patterns(
        specification, fully_covered_keys
    )
    wrapper_patterns, rejected_wrappers = _verified_wrapper_patterns(
        specification, repository_map
    )
    variant_patterns, rejected_variants, variant_policy = _verified_variant_patterns(
        specification, findings, static_coverage, allowed_paths
    )
    variant_sink_keys = {
        (pattern["sink_symbol"], pattern["property"])
        for pattern in variant_patterns
    }
    retained_sink_patterns: list[tuple[str, str]] = []
    for symbol, property_name in sink_patterns:
        if (symbol, property_name) in variant_sink_keys:
            skipped_covered_sinks.append(
                {
                    "symbol": symbol,
                    "property": property_name,
                    "argument_index": standard_sink_argument_index(
                        symbol, property_name
                    ),
                    "reason": "superseded-by-grounded-variant-query",
                }
            )
        else:
            retained_sink_patterns.append((symbol, property_name))
    sink_patterns = retained_sink_patterns
    source_patterns, rejected_sources = _observation_patterns(
        specification.get("sources", []), "kind"
    )
    barrier_patterns, rejected_barriers = _observation_patterns(
        specification.get("barriers", []), "property"
    )
    sink_matches = _rg_matches(root, sink_patterns, "sink", allowed_paths=allowed_paths)
    wrapper_matches = _wrapper_matches(
        root, wrapper_patterns, repository_map, allowed_paths=allowed_paths
    )
    variant_matches = _variant_matches(
        root,
        variant_patterns,
        repository_map,
        allowed_paths=allowed_paths,
    )
    source_matches = _rg_matches(root, source_patterns, "source", allowed_paths=allowed_paths)
    barrier_matches = _rg_matches(
        root, barrier_patterns, "barrier", allowed_paths=allowed_paths
    )

    candidate_match_indices = _candidate_match_indices(sink_matches, repository_map)
    for index in sorted(candidate_match_indices):
        match = sink_matches[index]
        location = dict(match["location"])
        record = (
            repository_map.function_at(location["path"], location["line"])
            if repository_map is not None
            else None
        )
        if record is not None:
            location["function"] = record.name
        candidates.append(
            finalize_finding(
                {
                    "kind": match["property"],
                    "title": title_for(match["property"]),
                    "severity": "high",
                    "confidence": 0.35,
                    "uncertainty": 0.65,
                    "location": location,
                    "sink": {
                        "symbol": match["symbol"],
                        "reached": True,
                        "location": dict(location),
                    },
                    "required_conditions": _REQUIRED_CONDITIONS.get(
                        match["property"], []
                    ),
                    "origins": [_AI_SPECIFICATION_ORIGIN],
                    "evidence": [_sink_evidence(match, generated=True)],
                    "metadata": {
                        "tracked_value": _sink_tracked_value(match),
                        "repository_specification": {
                            "focus_kind": not focus_kinds
                            or match["property"] in focus_kinds,
                            "matched_sink_evidence": True,
                            "candidate_generated": True,
                        }
                    },
                }
            )
        )

    wrapper_candidate_indices = _candidate_match_indices(wrapper_matches, repository_map)
    for index in sorted(wrapper_candidate_indices):
        match = wrapper_matches[index]
        location = dict(match["location"])
        record = (
            repository_map.function_at(location["path"], location["line"])
            if repository_map is not None
            else None
        )
        if record is not None:
            location["function"] = record.name
        candidates.append(
            finalize_finding(
                {
                    "kind": match["property"],
                    "title": title_for(match["property"]),
                    "severity": "high",
                    "confidence": 0.3,
                    "uncertainty": 0.7,
                    "location": location,
                    "sink": {
                        "symbol": match["symbol"],
                        "wrapped_symbol": match["wrapped_sink_symbol"],
                        "reached": True,
                        "location": dict(location),
                    },
                    "required_conditions": _REQUIRED_CONDITIONS.get(
                        match["property"], []
                    ),
                    "origins": [_AI_SPECIFICATION_ORIGIN],
                    "evidence": [_wrapper_sink_evidence(match)],
                    "metadata": {
                        "tracked_value": _sink_tracked_value(match),
                        "repository_specification": {
                            "focus_kind": not focus_kinds
                            or match["property"] in focus_kinds,
                            "matched_sink_evidence": True,
                            "candidate_generated": True,
                            "candidate_type": "verified-project-wrapper",
                            "wrapped_sink_symbol": match["wrapped_sink_symbol"],
                        },
                    },
                }
            )
        )

    variant_candidate_indices = _candidate_match_indices(variant_matches, repository_map)
    for index in sorted(variant_candidate_indices):
        match = variant_matches[index]
        location = dict(match["location"])
        record = (
            repository_map.function_at(location["path"], location["line"])
            if repository_map is not None
            else None
        )
        if record is not None:
            location["function"] = record.name
        candidates.append(
            finalize_finding(
                {
                    "kind": match["property"],
                    "title": title_for(match["property"]),
                    "severity": "high",
                    "confidence": 0.3,
                    "uncertainty": 0.7,
                    "location": location,
                    "sink": {
                        "symbol": match["symbol"],
                        "reached": True,
                        "location": dict(location),
                    },
                    "required_conditions": _REQUIRED_CONDITIONS.get(
                        match["property"], []
                    ),
                    "origins": [_AI_VARIANT_ORIGIN],
                    "evidence": [_variant_evidence(match)],
                    "metadata": {
                        "tracked_value": _sink_tracked_value(match),
                        "repository_specification": {
                            "focus_kind": not focus_kinds
                            or match["property"] in focus_kinds,
                            "matched_sink_evidence": True,
                            "candidate_generated": True,
                            "candidate_type": "seed-grounded-variant",
                            "seed_finding_id": match["seed_finding_id"],
                        },
                    },
                }
            )
        )

    attached = 0
    matched_observations: set[int] = set(candidate_match_indices)
    for finding in candidates:
        specification_metadata = finding["metadata"].setdefault(
            "repository_specification",
            {
                "focus_kind": not focus_kinds or finding["kind"] in focus_kinds,
                "matched_sink_evidence": False,
                "candidate_generated": False,
            },
        )
        sink = finding.get("sink") or {}
        sink_location = sink.get("location") or finding["location"]
        for index, match in enumerate(sink_matches):
            if not _same_sink(finding, sink, sink_location, match):
                continue
            finding["origins"].append(_AI_SPECIFICATION_ORIGIN)
            finding["evidence"].append(_sink_evidence(match, generated=False))
            specification_metadata["matched_sink_evidence"] = True
            matched_observations.add(index)
            attached += 1
        _attach_context_observations(
            finding, source_matches, barrier_matches, repository_map
        )
        finding["origins"] = list(dict.fromkeys(finding["origins"]))
        finding["evidence"] = _unique(finding["evidence"])
        finding["barriers"] = _unique(finding["barriers"])
        finalized = finalize_finding(finding)
        finding.clear()
        finding.update(finalized)

    return candidates, {
        "backend": "rg",
        "patterns_run": len(sink_patterns)
        + len(wrapper_patterns)
        + len(variant_patterns)
        + len(source_patterns)
        + len(barrier_patterns),
        "sink_patterns": [
            {"symbol": symbol, "property": property_name}
            for symbol, property_name in sink_patterns
        ],
        "verified_wrapper_patterns": wrapper_patterns,
        "verified_variant_patterns": variant_patterns,
        "source_patterns": [
            {"symbol": symbol, "kind": kind} for symbol, kind in source_patterns
        ],
        "barrier_patterns": [
            {"symbol": symbol, "property": property_name}
            for symbol, property_name in barrier_patterns
        ],
        "rejected_nonliteral_patterns": {
            "sinks": rejected_sinks,
            "sources": rejected_sources,
            "barriers": rejected_barriers,
            "wrappers": rejected_wrappers,
            "variants": rejected_variants,
        },
        "static_sink_coverage": static_coverage,
        "skipped_covered_sink_patterns": skipped_covered_sinks,
        "variant_policy": variant_policy,
        "sink_matches": len(sink_matches),
        "wrapper_sink_matches": len(wrapper_matches),
        "variant_sink_matches": len(variant_matches),
        "source_matches": len(source_matches),
        "barrier_matches": len(barrier_matches),
        "generated_candidates": len(candidate_match_indices),
        "generated_wrapper_candidates": len(wrapper_candidate_indices),
        "generated_variant_candidates": len(variant_candidate_indices),
        "generated_candidates_by_origin": {
            _AI_SPECIFICATION_ORIGIN: len(candidate_match_indices)
            + len(wrapper_candidate_indices),
            _AI_VARIANT_ORIGIN: len(variant_candidate_indices),
        },
        "attached_evidence": attached,
        "unmatched_sink_observations": len(sink_matches) - len(matched_observations),
        "candidate_creation_policy": "property-specific-sink-shape-then-semantic-validation",
        "search_scope": (
            {"mode": "selected-paths", "paths": sorted(allowed_paths)}
            if allowed_paths is not None
            else {"mode": "repository"}
        ),
    }


def _sink_patterns(
    specification: dict[str, Any],
    coverage_keys: set[tuple[str, str, int]] | None = None,
) -> tuple[list[tuple[str, str]], list[str], list[dict[str, Any]]]:
    patterns: list[tuple[str, str]] = []
    rejected: list[str] = []
    skipped: list[dict[str, Any]] = []
    covered = coverage_keys or set()
    for sink in specification.get("sinks", []):
        symbol = str(sink.get("symbol_pattern", "")).strip()
        property_name = canonical_kind(str(sink.get("property", "")))
        if not _IDENTIFIER.fullmatch(symbol) or property_name is None:
            rejected.append(symbol)
        elif (
            (argument_index := standard_sink_argument_index(symbol, property_name))
            is not None
            and (symbol, property_name, argument_index) in covered
        ):
            skipped.append(
                {
                    "symbol": symbol,
                    "property": property_name,
                    "argument_index": argument_index,
                    "reason": "covered-by-registered-static-tool-rule",
                }
            )
        elif (symbol, property_name) not in patterns:
            patterns.append((symbol, property_name))
    return patterns, rejected, skipped


def _verified_wrapper_patterns(
    specification: dict[str, Any], repository_map: RepositoryMap | None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Accept only literal wrapper claims corroborated by repository metadata."""

    accepted: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for entry in specification.get("wrapper_sinks", []):
        wrapper = str(entry.get("wrapper_symbol", "")).strip()
        wrapped = str(entry.get("wrapped_sink_symbol", "")).strip()
        property_name = canonical_kind(str(entry.get("property", "")))
        argument_index = entry.get("argument_index")
        reason: str | None = None
        if not _IDENTIFIER.fullmatch(wrapper) or not _IDENTIFIER.fullmatch(wrapped):
            reason = "nonliteral-symbol"
        elif property_name is None:
            reason = "noncanonical-property"
        elif not isinstance(argument_index, int) or isinstance(argument_index, bool):
            reason = "invalid-argument-index"
        elif not 0 <= argument_index <= 7:
            reason = "argument-index-out-of-range"
        elif repository_map is None:
            reason = "repository-map-unavailable"
        else:
            definitions = repository_map.functions_named(wrapper)
            if not definitions:
                reason = "wrapper-definition-not-found"
            elif not any(wrapped in record.calls for record in definitions):
                reason = "wrapped-sink-not-observed-in-wrapper"
        normalized = {
            "wrapper_symbol": wrapper,
            "wrapped_sink_symbol": wrapped,
            "property": property_name or str(entry.get("property", "")),
            "argument_index": argument_index,
            "rationale": str(entry.get("rationale", "")),
        }
        if reason is not None:
            rejected.append({**normalized, "reason": reason})
        elif normalized not in accepted:
            accepted.append(normalized)
    return accepted, rejected


def _verified_variant_patterns(
    specification: dict[str, Any],
    findings: list[dict[str, Any]],
    static_coverage: list[dict[str, Any]] | None = None,
    allowed_paths: set[str] | frozenset[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    """Normalize, merge, and gate seed-grounded variant queries."""

    seeds = {str(finding.get("id")): finding for finding in findings}
    grouped: dict[tuple[str, str, int], dict[str, Any]] = {}
    rejected: list[dict[str, Any]] = []
    proposed = specification.get("variant_queries", [])
    corrected_standard_arguments = 0
    merged_duplicates = 0
    skipped_covered = 0
    partial_coverage = 0
    invalid_queries = 0
    for entry in proposed:
        seed_id = str(entry.get("seed_finding_id", "")).strip()
        symbol = str(entry.get("sink_symbol", "")).strip()
        property_name = canonical_kind(str(entry.get("property", "")))
        requested_argument_index = entry.get("argument_index")
        seed = seeds.get(seed_id)
        seed_sink = (seed or {}).get("sink") or {}
        seed_property = canonical_kind(str((seed or {}).get("kind", "")))
        reason: str | None = None
        if seed is None:
            reason = "seed-finding-not-found"
        elif not _IDENTIFIER.fullmatch(symbol):
            reason = "nonliteral-symbol"
        elif property_name is None or property_name != seed_property:
            reason = "property-does-not-match-seed"
        elif seed_sink.get("symbol") != symbol:
            reason = "sink-does-not-match-seed"
        elif not isinstance(requested_argument_index, int) or isinstance(
            requested_argument_index, bool
        ):
            reason = "invalid-argument-index"
        elif not 0 <= requested_argument_index <= 7:
            reason = "argument-index-out-of-range"
        standard_argument_index = (
            standard_sink_argument_index(symbol, property_name)
            if property_name is not None
            else None
        )
        argument_index = (
            standard_argument_index
            if standard_argument_index is not None
            else requested_argument_index
        )
        normalized = {
            "seed_finding_id": seed_id,
            "seed_finding_ids": [seed_id],
            "sink_symbol": symbol,
            "property": property_name or str(entry.get("property", "")),
            "argument_index": argument_index,
            "requested_argument_index": requested_argument_index,
            "argument_index_source": (
                "deterministic-standard-sink-model"
                if standard_argument_index is not None
                else "ai-project-sink-proposal"
            ),
            "rationale": str(entry.get("rationale", "")),
            "seed_location": deepcopy((seed or {}).get("location", {})),
            "seed_locations": [deepcopy((seed or {}).get("location", {}))],
        }
        if reason is not None:
            invalid_queries += 1
            rejected.append({**normalized, "reason": reason})
            continue
        if standard_argument_index is not None and (
            requested_argument_index != standard_argument_index
        ):
            corrected_standard_arguments += 1
        key = (symbol, str(property_name), int(argument_index))
        if key in grouped:
            merged_duplicates += 1
            grouped[key]["seed_finding_ids"].append(seed_id)
            grouped[key]["seed_locations"].append(
                deepcopy((seed or {}).get("location", {}))
            )
            rejected.append(
                {
                    **normalized,
                    "reason": "duplicate-variant-query-merged",
                    "merged_into_seed_finding_id": grouped[key]["seed_finding_id"],
                }
            )
            continue
        grouped[key] = normalized

    accepted: list[dict[str, Any]] = []
    coverage_by_key = {
        (
            item["sink_symbol"],
            item["property"],
            int(item["argument_index"]),
        ): item
        for item in (static_coverage or [])
    }
    for key, pattern in grouped.items():
        coverage = coverage_by_key.get(key)
        if coverage is not None and coverage.get("scope_coverage") == "complete":
            skipped_covered += 1
            rejected.append(
                {
                    **pattern,
                    "reason": "covered-by-registered-static-tool-rule",
                }
            )
        else:
            if (
                coverage is not None
                and coverage.get("scope_coverage") == "partial"
                and allowed_paths is not None
            ):
                partial_coverage += 1
                pattern["search_paths"] = list(coverage["uncovered_paths"])
                pattern["coverage_restriction"] = "uncovered-static-tool-paths-only"
            accepted.append(pattern)
    return accepted, rejected, {
        "proposed_queries": len(proposed),
        "unique_queries_after_merge": len(grouped),
        "executed_queries": len(accepted),
        "invalid_queries": invalid_queries,
        "merged_duplicate_queries": merged_duplicates,
        "skipped_static_coverage_queries": skipped_covered,
        "partial_static_coverage_queries": partial_coverage,
        "corrected_standard_argument_queries": corrected_standard_arguments,
    }


def _variant_matches(
    root: Path,
    patterns: list[dict[str, Any]],
    repository_map: RepositoryMap | None,
    *,
    allowed_paths: set[str] | frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    matches: list[dict[str, Any]] = []
    for pattern in patterns:
        pattern_allowed_paths = (
            set(pattern["search_paths"])
            if "search_paths" in pattern
            else allowed_paths
        )
        collected = _rg_matches(
            root,
            [(pattern["sink_symbol"], pattern["property"])],
            "sink",
            allowed_paths=pattern_allowed_paths,
        )
        for match in collected:
            seed_locations = pattern.get("seed_locations", [pattern["seed_location"]])
            if any(
                match["location"]["path"] == seed_location.get("path")
                and match["location"]["line"] == int(seed_location.get("line", 0))
                for seed_location in seed_locations
            ):
                continue
            record = (
                repository_map.function_at(
                    match["location"]["path"], match["location"]["line"]
                )
                if repository_map is not None
                else None
            )
            if (
                record is not None
                and record.name == pattern["sink_symbol"]
                and match["location"]["line"] == record.start_line
            ):
                continue
            matches.append(
                {
                    **match,
                    "argument_index": pattern["argument_index"],
                    "seed_finding_id": pattern["seed_finding_id"],
                    "seed_finding_ids": pattern.get(
                        "seed_finding_ids", [pattern["seed_finding_id"]]
                    ),
                    "rationale": pattern["rationale"],
                }
            )
    return matches


def _wrapper_matches(
    root: Path,
    patterns: list[dict[str, Any]],
    repository_map: RepositoryMap | None,
    *,
    allowed_paths: set[str] | frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    matches: list[dict[str, Any]] = []
    for pattern in patterns:
        collected = _rg_matches(
            root,
            [(pattern["wrapper_symbol"], pattern["property"])],
            "sink",
            allowed_paths=allowed_paths,
        )
        for match in collected:
            record = (
                repository_map.function_at(
                    match["location"]["path"], match["location"]["line"]
                )
                if repository_map is not None
                else None
            )
            if (
                record is not None
                and record.name == pattern["wrapper_symbol"]
                and match["location"]["line"] == record.start_line
            ):
                continue
            matches.append(
                {
                    **match,
                    "argument_index": pattern["argument_index"],
                    "wrapped_sink_symbol": pattern["wrapped_sink_symbol"],
                    "rationale": pattern["rationale"],
                }
            )
    return matches


def _observation_patterns(
    entries: list[dict[str, Any]], label_field: str
) -> tuple[list[tuple[str, str]], list[str]]:
    patterns: list[tuple[str, str]] = []
    rejected: list[str] = []
    for entry in entries:
        symbol = str(entry.get("symbol_pattern", "")).strip()
        label = str(entry.get(label_field, "")).strip()
        if not _IDENTIFIER.fullmatch(symbol) or not label:
            rejected.append(symbol)
        elif (symbol, label) not in patterns:
            patterns.append((symbol, label))
    return patterns, rejected


def _rg_matches(
    root: Path,
    patterns: list[tuple[str, str]],
    category: str,
    *,
    allowed_paths: set[str] | frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    matches: list[dict[str, Any]] = []
    targets = sorted(allowed_paths) if allowed_paths is not None else ["."]
    if not targets:
        return matches
    for symbol, label in patterns:
        process = subprocess.run(
            [
                "rg",
                "--json",
                "--word-regexp",
                "-g",
                "*.c",
                "-g",
                "*.cc",
                "-g",
                "*.cpp",
                "-g",
                "*.h",
                symbol,
                *targets,
            ],
            cwd=root,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if process.returncode not in {0, 1}:
            raise RuntimeError(f"rg specification collection failed: {process.stderr.strip()}")
        for line in process.stdout.splitlines():
            event = json.loads(line)
            if event.get("type") != "match":
                continue
            data = event["data"]
            matches.append(
                {
                    "category": category,
                    "symbol": symbol,
                    "property" if category != "source" else "kind": label,
                    "location": {
                        "path": normalize_path(str(data["path"]["text"]), root),
                        "line": int(data["line_number"]),
                    },
                    "line": str(data["lines"]["text"]).strip(),
                }
            )
    return matches


def _candidate_match_indices(
    matches: list[dict[str, Any]], repository_map: RepositoryMap | None
) -> set[int]:
    selected: set[int] = set()
    double_free_groups: dict[tuple[str, str, str], list[tuple[int, int]]] = {}
    for index, match in enumerate(matches):
        record = (
            repository_map.function_at(
                match["location"]["path"], match["location"]["line"]
            )
            if repository_map is not None
            else None
        )
        if repository_map is not None and record is None:
            continue
        arguments = _call_arguments(match["line"], match["symbol"])
        if arguments is None:
            continue
        property_name = match["property"]
        if property_name == "uncontrolled-format-string":
            argument_index = match.get("argument_index", 0)
            if (
                isinstance(argument_index, int)
                and argument_index < len(arguments)
                and not arguments[argument_index].lstrip().startswith('"')
            ):
                selected.add(index)
        elif property_name == "null-dereference":
            # A call to an AI-suggested API does not itself prove a pointer
            # dereference or a nullable value. Preserve such matches as
            # observations and require independent analyzer evidence.
            continue
        elif property_name == "double-free":
            if len(arguments) != 1:
                continue
            function_identity = record.identity if record is not None else "?"
            key = (
                match["location"]["path"],
                function_identity,
                re.sub(r"\s+", "", arguments[0]),
            )
            double_free_groups.setdefault(key, []).append(
                (match["location"]["line"], index)
            )
        else:
            selected.add(index)
    for occurrences in double_free_groups.values():
        ordered = sorted(occurrences)
        if len(ordered) >= 2:
            selected.update(index for _, index in ordered[1:])
    return selected


def _call_arguments(line: str, symbol: str) -> list[str] | None:
    match = re.search(rf"\b{re.escape(symbol)}\s*\((?P<arguments>[^()]*)\)", line)
    if match is None:
        return None
    raw = match.group("arguments").strip()
    return [] if not raw else [item.strip() for item in raw.split(",")]


def _same_sink(
    finding: dict[str, Any],
    sink: dict[str, Any],
    sink_location: dict[str, Any],
    match: dict[str, Any],
) -> bool:
    return (
        finding["kind"] == match["property"]
        and sink.get("symbol") == match["symbol"]
        and sink_location.get("path") == match["location"]["path"]
        and int(sink_location.get("line", 0)) == match["location"]["line"]
    )


def _sink_evidence(match: dict[str, Any], *, generated: bool) -> dict[str, Any]:
    return {
        "producer": "ai-specification-collector",
        "rule_id": f"spec-sink:{match['symbol']}",
        "message": (
            "AI repository specification selected this sink; a deterministic "
            f"property-specific collector {'created a candidate' if generated else 'matched it to an independent candidate'}."
        ),
        "locations": [match["location"]],
        "line": match["line"],
    }


def _wrapper_sink_evidence(match: dict[str, Any]) -> dict[str, Any]:
    return {
        "producer": "ai-specification-collector",
        "rule_id": (
            f"spec-wrapper:{match['symbol']}->{match['wrapped_sink_symbol']}"
        ),
        "message": (
            "AI repository specification proposed a project wrapper; deterministic "
            "repository metadata confirmed that the wrapper calls the lower-level "
            "sink before this call-site candidate was created."
        ),
        "locations": [match["location"]],
        "line": match["line"],
        "wrapper": {
            "symbol": match["symbol"],
            "wrapped_sink_symbol": match["wrapped_sink_symbol"],
            "argument_index": match["argument_index"],
        },
    }


def _variant_evidence(match: dict[str, Any]) -> dict[str, Any]:
    return {
        "producer": "ai-variant-collector",
        "rule_id": f"spec-variant:{match['seed_finding_id']}:{match['symbol']}",
        "message": (
            "AI requested a bounded same-sink variant search grounded in an "
            "existing static candidate; deterministic collection found this "
            "additional call site. It remains a candidate, not a vulnerability verdict."
        ),
        "locations": [match["location"]],
        "line": match["line"],
        "seed_finding_id": match["seed_finding_id"],
    }


def _attach_context_observations(
    finding: dict[str, Any],
    source_matches: list[dict[str, Any]],
    barrier_matches: list[dict[str, Any]],
    repository_map: RepositoryMap | None,
) -> None:
    if repository_map is None:
        return
    primary = repository_map.function_at(
        finding["location"]["path"], int(finding["location"]["line"])
    )
    if primary is None:
        return
    for match in source_matches:
        record = repository_map.function_at(
            match["location"]["path"], match["location"]["line"]
        )
        tracked_value = _source_tracked_value(match)
        if (
            record is not None
            and record.identity == primary.identity
            and finding["source"] is None
            and tracked_value is not None
        ):
            finding["source"] = {
                "symbol": tracked_value,
                "producer_symbol": match["symbol"],
                "kind": "specification-source-observation",
                "location": match["location"],
                "attacker_controlled": False,
            }
    for match in barrier_matches:
        record = repository_map.function_at(
            match["location"]["path"], match["location"]["line"]
        )
        barrier_property = canonical_kind(str(match["property"])) or str(match["property"])
        if (
            record is not None
            and record.identity == primary.identity
            and barrier_property == finding["kind"]
        ):
            finding["barriers"].append(
                {
                    "symbol": match["symbol"],
                    "kind": "specification-barrier-observation",
                    "property": match["property"],
                    "validated": False,
                    "location": match["location"],
                }
            )


def _unique(items: list[Any]) -> list[Any]:
    return list(
        {
            json.dumps(item, sort_keys=True, separators=(",", ":")): item
            for item in items
        }.values()
    )


def _source_tracked_value(match: dict[str, Any]) -> str | None:
    assignment = re.search(
        rf"(?P<left>[A-Za-z_][A-Za-z0-9_\s*]*)=\s*{re.escape(match['symbol'])}\s*\(",
        match["line"],
    )
    if assignment is None:
        return None
    identifiers = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", assignment.group("left"))
    return identifiers[-1] if identifiers else None


def _sink_tracked_value(match: dict[str, Any]) -> str | None:
    arguments = _call_arguments(match["line"], match["symbol"])
    if arguments is None:
        return None
    argument_index = match.get("argument_index")
    if not isinstance(argument_index, int) or isinstance(argument_index, bool):
        argument_index = standard_sink_argument_index(
            match["symbol"], match["property"]
        )
    if argument_index is None:
        return None
    if argument_index >= len(arguments):
        return None
    value = arguments[argument_index].strip()
    return value if _IDENTIFIER.fullmatch(value) else None
