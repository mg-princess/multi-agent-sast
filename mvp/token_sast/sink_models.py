"""Deterministic standard-sink semantics and explicit static coverage contracts."""

from __future__ import annotations

from typing import Any

from .schema import canonical_kind


# The index identifies the security-relevant value, not necessarily the first
# argument. Project wrappers are intentionally absent: their forwarding
# semantics must be corroborated from repository metadata instead.
_STANDARD_SINK_ARGUMENTS: dict[tuple[str, str], int] = {
    ("free", "double-free"): 0,
    ("gets", "unbounded-copy"): 0,
    ("printf", "uncontrolled-format-string"): 0,
    ("strcat", "unbounded-copy"): 1,
    ("strcpy", "unbounded-copy"): 1,
    ("system", "shell-command-injection"): 0,
}


# Coverage is asserted only for scanner rules whose checked call shape is
# known. A single arbitrary static finding never proves repository-wide sink
# coverage. Add new entries only alongside the corresponding checked-in rule.
_STATIC_COVERAGE_RULES: tuple[dict[str, Any], ...] = (
    {
        "producer": "semgrep-ce",
        "rule_id_suffix": "sast-lab.unbounded-strcpy",
        "sink_symbol": "strcpy",
        "property": "unbounded-copy",
        "argument_index": 1,
    },
    {
        "producer": "semgrep-ce",
        "rule_id_suffix": "sast-lab.shell-command",
        "sink_symbol": "system",
        "property": "shell-command-injection",
        "argument_index": 0,
    },
)


def standard_sink_argument_index(symbol: str, property_name: str) -> int | None:
    canonical_property = canonical_kind(property_name) or property_name
    return _STANDARD_SINK_ARGUMENTS.get((symbol, canonical_property))


def standard_sink_contracts() -> list[dict[str, Any]]:
    return [
        {
            "sink_symbol": symbol,
            "property": property_name,
            "argument_index": argument_index,
            "authority": "deterministic-standard-sink-model",
        }
        for (symbol, property_name), argument_index in sorted(
            _STANDARD_SINK_ARGUMENTS.items()
        )
    ]


def static_sink_coverage(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return only explicitly registered exhaustive sink-rule coverage."""

    coverage: dict[tuple[str, str, int, str, str], dict[str, Any]] = {}
    for finding in findings:
        sink = finding.get("sink") or {}
        symbol = str(sink.get("symbol", ""))
        property_name = canonical_kind(str(finding.get("kind", "")))
        if property_name is None:
            continue
        for evidence in finding.get("evidence", []):
            producer = str(evidence.get("producer", ""))
            rule_id = str(evidence.get("rule_id", ""))
            for rule in _STATIC_COVERAGE_RULES:
                if (
                    producer != rule["producer"]
                    or not rule_id.endswith(str(rule["rule_id_suffix"]))
                    or symbol != rule["sink_symbol"]
                    or property_name != rule["property"]
                ):
                    continue
                key = (
                    symbol,
                    property_name,
                    int(rule["argument_index"]),
                    producer,
                    rule_id,
                )
                coverage[key] = {
                    "sink_symbol": symbol,
                    "property": property_name,
                    "argument_index": int(rule["argument_index"]),
                    "producer": producer,
                    "rule_id": rule_id,
                    "coverage": "registered-exhaustive-call-shape",
                }
    return [coverage[key] for key in sorted(coverage)]


def scoped_static_sink_coverage(
    findings: list[dict[str, Any]],
    tool_covered_paths: dict[str, set[str] | frozenset[str]] | None,
    allowed_paths: set[str] | frozenset[str] | None,
) -> list[dict[str, Any]]:
    """Qualify rule-shape coverage with successful scanner path coverage."""

    scoped: list[dict[str, Any]] = []
    for item in static_sink_coverage(findings):
        successful = set((tool_covered_paths or {}).get(item["producer"], set()))
        if allowed_paths is None:
            covered_paths: set[str] = set()
            uncovered_paths: set[str] = set()
            scope_coverage = "unknown"
        else:
            requested = set(allowed_paths)
            covered_paths = requested & successful
            uncovered_paths = requested - successful
            scope_coverage = "complete" if not uncovered_paths else (
                "partial" if covered_paths else "none"
            )
        scoped.append(
            {
                **item,
                "scope_coverage": scope_coverage,
                "covered_paths": sorted(covered_paths),
                "uncovered_paths": sorted(uncovered_paths),
            }
        )
    return scoped
