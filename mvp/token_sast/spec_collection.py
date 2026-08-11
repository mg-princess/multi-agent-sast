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


_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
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
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Compile safe literal spec items into rg observations and bounded candidates.

    Sink presence remains only a candidate. Property-specific deterministic guards
    avoid obvious safe lookalikes before routing candidates to semantic validation.
    """

    candidates = [deepcopy(finding) for finding in findings]
    focus_kinds = {
        canonical_kind(str(value)) or str(value) for value in specification.get("focus_kinds", [])
    }
    sink_patterns, rejected_sinks = _sink_patterns(specification)
    source_patterns, rejected_sources = _observation_patterns(
        specification.get("sources", []), "kind"
    )
    barrier_patterns, rejected_barriers = _observation_patterns(
        specification.get("barriers", []), "property"
    )
    sink_matches = _rg_matches(root, sink_patterns, "sink", allowed_paths=allowed_paths)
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
                    "origins": ["rg-specification"],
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
            finding["origins"].append("rg-specification")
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
        "patterns_run": len(sink_patterns) + len(source_patterns) + len(barrier_patterns),
        "sink_patterns": [
            {"symbol": symbol, "property": property_name}
            for symbol, property_name in sink_patterns
        ],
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
        },
        "sink_matches": len(sink_matches),
        "source_matches": len(source_matches),
        "barrier_matches": len(barrier_matches),
        "generated_candidates": len(candidate_match_indices),
        "attached_evidence": attached,
        "unmatched_sink_observations": len(sink_matches) - len(matched_observations),
        "candidate_creation_policy": "property-specific-sink-shape-then-semantic-validation",
        "search_scope": (
            {"mode": "selected-paths", "paths": sorted(allowed_paths)}
            if allowed_paths is not None
            else {"mode": "repository"}
        ),
    }


def _sink_patterns(specification: dict[str, Any]) -> tuple[list[tuple[str, str]], list[str]]:
    patterns: list[tuple[str, str]] = []
    rejected: list[str] = []
    for sink in specification.get("sinks", []):
        symbol = str(sink.get("symbol_pattern", "")).strip()
        property_name = canonical_kind(str(sink.get("property", "")))
        if not _IDENTIFIER.fullmatch(symbol) or property_name is None:
            rejected.append(symbol)
        elif (symbol, property_name) not in patterns:
            patterns.append((symbol, property_name))
    return patterns, rejected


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
            if arguments and not arguments[0].lstrip().startswith('"'):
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
        "producer": "rg-specification",
        "rule_id": f"spec-sink:{match['symbol']}",
        "message": (
            "AI repository specification selected this sink; a deterministic "
            f"property-specific collector {'created a candidate' if generated else 'matched it to an independent candidate'}."
        ),
        "locations": [match["location"]],
        "line": match["line"],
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
    argument_index = 1 if match["property"] == "unbounded-copy" else 0
    if argument_index >= len(arguments):
        return None
    value = arguments[argument_index].strip()
    return value if _IDENTIFIER.fullmatch(value) else None
