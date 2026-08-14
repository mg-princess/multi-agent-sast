"""Deterministic routing between Security Model analysis and legacy AI roles.

The router only closes candidates when a small, source-backed proof is available.
Everything unsupported, high-risk, or unresolved is escalated to the existing
Explorer/Validator/Judge pipeline.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .repository import RepositoryMap
from .sink_models import standard_sink_argument_index


SUPPORTED_SECURITY_MODEL_PROPERTIES = {
    "shell-command-injection",
    "unbounded-copy",
    "uncontrolled-format-string",
}


def security_model_to_repository_specification(
    model: dict[str, Any], candidates: list[dict[str, Any]]
) -> dict[str, Any]:
    """Adapt verified Security Model IR to the legacy role input contract."""

    sinks: dict[tuple[str, str], dict[str, Any]] = {}
    for finding in candidates:
        sink = finding.get("sink") or {}
        symbol = str(sink.get("symbol", ""))
        property_name = str(finding.get("kind", ""))
        if not symbol or not property_name:
            continue
        sinks[(symbol, property_name)] = {
            "symbol_pattern": re.escape(symbol),
            "property": property_name,
            "rationale": "Deterministic standard-sink contract from the current routed candidate set.",
        }

    wrappers = []
    for item in model.get("wrappers", []):
        tracked = [int(value) for value in item.get("tracked_argument_indices", [])]
        variadic = item.get("variadic_start_index")
        argument_index = tracked[0] if tracked else int(variadic or 0)
        wrappers.append(
            {
                "wrapper_symbol": str(item["wrapper_symbol"]),
                "wrapped_sink_symbol": str(item["wrapped_sink_symbol"]),
                "property": str(item["property"]),
                "argument_index": argument_index,
                "rationale": "Adapted from deterministically verified Security Model IR.",
            }
        )

    sources = [
        {
            "symbol_pattern": re.escape(str(item["parameter_name"])),
            "kind": "external-input",
            "rationale": "Verified entrypoint parameter from Security Model IR.",
        }
        for item in model.get("sources", [])
    ]
    barriers = [
        {
            "symbol_pattern": re.escape(str(item["function_symbol"])),
            "property": str(item["property"]),
            "rationale": "Verified sanitizer contract from Security Model IR.",
        }
        for item in model.get("sanitizers", [])
    ]
    focus = {
        str(finding.get("kind", "")) for finding in candidates if finding.get("kind")
    }
    focus.update(str(item.get("property", "")) for item in model.get("wrappers", []))
    return {
        "model_version": f"security-model-adapter:{model.get('model_version', 'unknown')}",
        "focus_kinds": sorted(focus),
        "sources": sources,
        "sinks": [sinks[key] for key in sorted(sinks)],
        "barriers": barriers,
        "wrapper_sinks": wrappers,
        "variant_queries": [],
        "notes": [
            "Hybrid reuses verified Security Model IR as the repository specification contract; Full Multi retains the legacy specification role.",
            "Unsupported or unresolved candidates remain eligible for Multi-Agent escalation.",
        ],
    }


def route_candidates(
    candidates: list[dict[str, Any]],
    analysis_root: Path,
    *,
    supported_properties: set[str] | None = None,
    delta_validation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return source-backed deterministic decisions and Multi-Agent escalations."""

    supported = supported_properties or SUPPORTED_SECURITY_MODEL_PROPERTIES
    delta_receipts = {
        str(item.get("candidate_id")): item
        for item in (delta_validation or {}).get("receipts", [])
        if isinstance(item, dict) and item.get("candidate_id")
    }
    repository_map = RepositoryMap.build(analysis_root)
    decisions: list[dict[str, Any]] = []
    escalated_ids: list[str] = []
    for finding in sorted(candidates, key=lambda item: item["id"]):
        property_name = str(finding["kind"])
        delta_receipt = delta_receipts.get(finding["id"])
        if delta_receipt is not None and delta_receipt.get("disposition") == "suppressed":
            decision = _closed_drop(
                finding,
                "delta-validation-suppressed",
                str(
                    delta_receipt.get("counterevidence_or_proof_gap")
                    or "Deterministic delta validation found no source-to-sink path."
                ),
            )
            decision["delta_validation"] = {
                "disposition": "suppressed",
                "confidence": delta_receipt.get("confidence"),
            }
        elif property_name not in supported:
            decision = _escalate(
                finding,
                "unsupported-security-model-property",
                f"Security Model IR does not support {property_name}.",
            )
        else:
            decision = _deterministic_decision(finding, analysis_root, repository_map)
        decisions.append(decision)
        if decision["route"] == "multi-agent":
            escalated_ids.append(finding["id"])
    return {
        "schema_version": "1.0.0",
        "policy": "security-model-first-source-proof-else-multi-v1",
        "candidate_count": len(decisions),
        "deterministically_closed": sum(
            item["route"] == "deterministic" for item in decisions
        ),
        "multi_agent_escalations": len(escalated_ids),
        "escalated_candidate_ids": escalated_ids,
        "decisions": decisions,
    }


def _deterministic_decision(
    finding: dict[str, Any], analysis_root: Path, repository_map: RepositoryMap
) -> dict[str, Any]:
    if finding["kind"] == "uncontrolled-format-string":
        evidence = _static_format_evidence(finding, analysis_root)
        if evidence is not None:
            return _closed_drop(finding, "static-format-value", evidence)
    if finding["kind"] == "unbounded-copy":
        evidence = _dominant_size_barrier(finding, repository_map)
        if evidence is not None:
            return _closed_drop(finding, "dominant-destination-size-barrier", evidence)
    sink = finding.get("sink") or {}
    symbol = str(sink.get("symbol", ""))
    argument_index = standard_sink_argument_index(symbol, str(finding["kind"]))
    return _escalate(
        finding,
        "unresolved-high-risk-candidate",
        (
            f"No complete deterministic proof closed {symbol or 'the sink'}"
            + (f" argument {argument_index}" if argument_index is not None else "")
            + "; source control, path feasibility, or a required condition remains unresolved."
        ),
    )


def _static_format_evidence(
    finding: dict[str, Any], analysis_root: Path
) -> str | None:
    metadata = finding.get("metadata", {})
    value = str(metadata.get("tracked_value") or "")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
        return None
    path = analysis_root / str(finding["location"]["path"])
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8", errors="replace")
    declaration = re.search(
        rf"\b(?:static\s+)?(?:const\s+)?char\s+{re.escape(value)}\s*\[[^]]*\]\s*=\s*(?P<init>.*?);",
        text,
        re.S,
    )
    if declaration is None:
        return None
    initializer = declaration.group("init")
    remainder = re.sub(r'(?:u8|u|U|L)?"(?:\\.|[^"\\])*"', "", initializer)
    if remainder.strip():
        return None
    return (
        f"{value} is a char array initialized only from string literals in "
        f"{finding['location']['path']}; arrays cannot be reassigned to external format data."
    )


def _dominant_size_barrier(
    finding: dict[str, Any], repository_map: RepositoryMap
) -> str | None:
    location = finding["location"]
    record = repository_map.function_at(str(location["path"]), int(location["line"]))
    if record is None:
        return None
    relative_line = max(0, int(location["line"]) - record.start_line)
    prefix_lines = record.body.splitlines()[: relative_line + 1]
    window = prefix_lines[-28:]
    destination = str(
        (finding.get("metadata", {}).get("call_arguments") or {}).get("first") or ""
    )
    buffer_match = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)", destination)
    if buffer_match is None:
        return None
    buffer_name = buffer_match.group(1)
    for index, line in enumerate(window):
        if (
            "if" not in line
            or ">=" not in line
            or f"sizeof({buffer_name})" not in line.replace(" ", "")
        ):
            continue
        guarded_block = "\n".join(window[index : index + 8])
        if not re.search(r"\b(?:break|return|goto)\b", guarded_block):
            continue
        condition = line.strip()
        return (
            f"A pre-sink guard `{condition}` compares the computed length with "
            f"sizeof({buffer_name}) and exits the path before the copy."
        )
    return None


def _closed_drop(
    finding: dict[str, Any], reason: str, evidence: str
) -> dict[str, Any]:
    return {
        "candidate_id": finding["id"],
        "property": finding["kind"],
        "location": dict(finding["location"]),
        "route": "deterministic",
        "reason": reason,
        "status": "rejected",
        "disposition": "drop",
        "evidence": evidence,
    }


def _escalate(
    finding: dict[str, Any], reason: str, evidence: str
) -> dict[str, Any]:
    return {
        "candidate_id": finding["id"],
        "property": finding["kind"],
        "location": dict(finding["location"]),
        "route": "multi-agent",
        "reason": reason,
        "status": "deferred",
        "disposition": "defer",
        "evidence": evidence,
    }
