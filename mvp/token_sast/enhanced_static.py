"""AI-proposed, deterministically verified project models for static rescanning."""

from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from pathlib import Path
from typing import Any

from .repository import FunctionRecord, RepositoryMap
from .schema import canonical_kind
from .sink_models import standard_sink_argument_index, standard_sink_contracts


_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SUPPORTED_PROPERTIES = {
    "shell-command-injection",
    "unbounded-copy",
    "uncontrolled-format-string",
}
_RULE_KIND = {
    "shell-command-injection": "shell-command",
    "unbounded-copy": "unbounded-copy",
    "uncontrolled-format-string": "uncontrolled-format-string",
}
_C_SUFFIXES = {".c", ".h"}


def wrapper_opportunities(
    repository_map: RepositoryMap,
    *,
    limit: int = 120,
) -> list[dict[str, Any]]:
    """Return compact direct-wrapper opportunities without exposing bodies."""

    sink_contracts = {
        item["sink_symbol"]: item
        for item in standard_sink_contracts()
        if item["property"] in _SUPPORTED_PROPERTIES
    }
    callers_by_symbol: dict[str, set[str]] = {}
    for caller in repository_map.records:
        for called in caller.calls:
            callers_by_symbol.setdefault(called, set()).add(caller.name)

    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for record in repository_map.records:
        if Path(record.path).suffix.lower() not in _C_SUFFIXES:
            continue
        # A function with no repository call site cannot expand call-site
        # coverage, so do not spend model context on it.
        callers = callers_by_symbol.get(record.name, set())
        if not callers:
            continue
        for called in record.calls:
            contract = sink_contracts.get(called)
            if contract is None or record.name == called:
                continue
            key = (record.name, called, str(contract["property"]))
            item = grouped.setdefault(
                key,
                {
                    "wrapper_symbol": record.name,
                    "wrapped_sink_symbol": called,
                    "property": contract["property"],
                    "caller_count": len(callers),
                    "caller_symbols": sorted(callers)[:8],
                    "definitions": [],
                },
            )
            item["definitions"].append(
                {
                    "path": record.path,
                    "line": record.start_line,
                    "signature": record.signature,
                    "calls": list(record.calls),
                }
            )
    ordered = sorted(
        grouped.values(),
        key=lambda item: (
            len(item["definitions"]),
            item["property"],
            item["wrapper_symbol"],
            item["wrapped_sink_symbol"],
        ),
    )
    return ordered[: max(0, limit)]


def security_model_payload(repository_map: RepositoryMap) -> dict[str, Any]:
    opportunities = wrapper_opportunities(repository_map)
    taint = taint_opportunities(repository_map, opportunities)
    return {
        "repository": {
            "repository_id": repository_map.repository_id,
            "file_count": len(repository_map.files),
            "function_count": len(repository_map.records),
        },
        "model_contract": (
            "entrypoint source -> project propagator -> sanitizer -> "
            "project wrapper -> standard security sink"
        ),
        "limits": {
            "max_wrappers": 24,
            "max_sources": 24,
            "max_propagators": 24,
            "max_sanitizers": 12,
            "supported_properties": sorted(_SUPPORTED_PROPERTIES),
        },
        "wrapper_opportunities": opportunities,
        "source_opportunities": taint["sources"],
        "propagator_opportunities": taint["propagators"],
        "sanitizer_opportunities": taint["sanitizers"],
    }


def taint_opportunities(
    repository_map: RepositoryMap,
    wrappers: list[dict[str, Any]] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Return bounded, code-grounded taint-model choices for the AI role."""

    wrapper_items = wrappers if wrappers is not None else wrapper_opportunities(repository_map)
    wrapper_symbols = {str(item["wrapper_symbol"]) for item in wrapper_items}
    relevant_callers = [
        record
        for record in repository_map.records
        if wrapper_symbols & set(record.calls)
    ]
    sources: list[dict[str, Any]] = []
    for record in relevant_callers:
        if record.name != "main":
            continue
        parameter_names, _ = _parameter_names(record.parameters)
        for index, name in enumerate(parameter_names):
            if name not in {"argv", "envp"}:
                continue
            for property_name in sorted(
                {
                    str(item["property"])
                    for item in wrapper_items
                    if str(item["wrapper_symbol"]) in record.calls
                }
            ):
                sources.append(
                    {
                        "kind": "entrypoint-parameter",
                        "function_symbol": record.name,
                        "path": record.path,
                        "line": record.start_line,
                        "parameter_index": index,
                        "parameter_name": name,
                        "property": property_name,
                    }
                )

    properties_by_wrapper = {
        str(item["wrapper_symbol"]): str(item["property"])
        for item in wrapper_items
    }
    callee_properties: dict[str, set[str]] = {}
    for record in relevant_callers:
        assignments: dict[str, str] = {}
        for match in re.finditer(
            r"(?m)(?P<left>[A-Za-z_][A-Za-z0-9_\s*]*)\s*=\s*(?P<right>[^;]+);",
            record.body,
        ):
            left = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", match.group("left"))
            if left:
                assignments[left[-1]] = match.group("right")
        for wrapper_symbol in sorted(wrapper_symbols & set(record.calls)):
            influencing: set[str] = set()
            for arguments, _ in _extract_calls(record.body, wrapper_symbol):
                for argument in arguments:
                    influencing.update(_identifiers(argument))
            visited: set[str] = set()
            while influencing - visited:
                value = sorted(influencing - visited)[0]
                visited.add(value)
                right = assignments.get(value)
                if right is None:
                    continue
                influencing.update(_identifiers(right))
                for called in _call_names(right):
                    callee_properties.setdefault(called, set()).add(
                        properties_by_wrapper[wrapper_symbol]
                    )
    propagators: list[dict[str, Any]] = []
    for symbol in sorted(callee_properties):
        definitions = repository_map.functions_named(symbol)
        if len(definitions) != 1 or symbol in wrapper_symbols:
            continue
        transfer = infer_return_transfer(definitions[0])
        if transfer is None:
            continue
        for property_name in sorted(callee_properties[symbol]):
            propagators.append(
                {
                    "function_symbol": symbol,
                    "path": definitions[0].path,
                    "line": definitions[0].start_line,
                    "property": property_name,
                    "from_argument_indices": transfer["from_argument_indices"],
                    "variadic_start_index": transfer["variadic_start_index"],
                    "to_return": True,
                }
            )

    # A sanitizer must have property-specific semantic proof. Name heuristics
    # are not sufficient authority, so v2 deliberately offers none unless a
    # deterministic sanitizer contract is added alongside tests.
    return {
        "sources": sorted(
            sources,
            key=lambda item: (item["path"], item["line"], item["property"]),
        )[:120],
        "propagators": sorted(
            propagators,
            key=lambda item: (
                item["function_symbol"],
                item["property"],
                item["path"],
            ),
        )[:120],
        "sanitizers": [],
    }


def validate_security_model(
    proposed: dict[str, Any], repository_map: RepositoryMap
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Verify symbols and parameter-to-sink transfer independently of the model."""

    opportunities = {
        (item["wrapper_symbol"], item["wrapped_sink_symbol"], item["property"])
        for item in wrapper_opportunities(repository_map)
    }
    accepted: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for raw in proposed.get("wrappers", []):
        wrapper = str(raw.get("wrapper_symbol", "")).strip()
        wrapped = str(raw.get("wrapped_sink_symbol", "")).strip()
        property_name = canonical_kind(str(raw.get("property", "")))
        key = (wrapper, wrapped, property_name or str(raw.get("property", "")))
        reason: str | None = None
        if not _IDENTIFIER.fullmatch(wrapper) or not _IDENTIFIER.fullmatch(wrapped):
            reason = "nonliteral-symbol"
        elif property_name not in _SUPPORTED_PROPERTIES:
            reason = "unsupported-property"
        elif key not in opportunities:
            reason = "not-a-deterministic-wrapper-opportunity"
        elif key in seen:
            reason = "duplicate-wrapper-model"

        definitions = repository_map.functions_named(wrapper)
        if reason is None and len(definitions) != 1:
            reason = "ambiguous-wrapper-symbol"
        transfer = (
            infer_wrapper_transfer(definitions[0], wrapped, property_name)
            if reason is None
            else None
        )
        if reason is None and transfer is None:
            reason = "parameter-to-sink-flow-not-verified"

        normalized = {
            "wrapper_symbol": wrapper,
            "wrapped_sink_symbol": wrapped,
            "property": property_name or str(raw.get("property", "")),
            "proposed_tracked_argument_indices": list(
                raw.get("tracked_argument_indices", [])
            ),
            "proposed_variadic_start_index": raw.get("variadic_start_index"),
            "rationale": str(raw.get("rationale", "")),
        }
        if reason is not None:
            rejected.append({**normalized, "reason": reason})
            continue
        assert transfer is not None
        seen.add(key)
        accepted.append(
            {
                **normalized,
                "tracked_argument_indices": transfer["tracked_argument_indices"],
                "variadic_start_index": transfer["variadic_start_index"],
                "argument_authority": "deterministic-wrapper-flow",
                "definition": {
                    "path": definitions[0].path,
                    "line": definitions[0].start_line,
                    "signature": definitions[0].signature,
                },
                "flow_evidence": transfer["flow_evidence"],
            }
        )
    accepted_sources, rejected_sources = _validate_taint_items(
        "source",
        proposed.get("sources", []),
        security_model_payload(repository_map)["source_opportunities"],
    )
    accepted_propagators, rejected_propagators = _validate_taint_items(
        "propagator",
        proposed.get("propagators", []),
        security_model_payload(repository_map)["propagator_opportunities"],
    )
    accepted_sanitizers, rejected_sanitizers = _validate_taint_items(
        "sanitizer",
        proposed.get("sanitizers", []),
        security_model_payload(repository_map)["sanitizer_opportunities"],
    )
    rejected.extend([*rejected_sources, *rejected_propagators, *rejected_sanitizers])
    return (
        {
            "model_version": "security-model-ir-v2",
            "repository_id": repository_map.repository_id,
            "wrappers": accepted,
            "sources": accepted_sources,
            "propagators": accepted_propagators,
            "sanitizers": accepted_sanitizers,
            "notes": list(proposed.get("notes", [])),
            "validation": {
                "authority": "repository-map-and-local-def-use",
                "accepted": (
                    len(accepted)
                    + len(accepted_sources)
                    + len(accepted_propagators)
                    + len(accepted_sanitizers)
                ),
                "rejected": len(rejected),
            },
        },
        rejected,
    )


def _validate_taint_items(
    category: str,
    proposed: list[dict[str, Any]],
    opportunities: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Accept only an exact deterministic opportunity, ignoring rationale."""

    comparable = [
        {key: deepcopy(value) for key, value in item.items() if key != "rationale"}
        for item in opportunities
    ]
    accepted: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in proposed:
        normalized = {
            key: deepcopy(value)
            for key, value in raw.items()
            if key != "rationale"
        }
        identity = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
        if normalized not in comparable:
            rejected.append(
                {"category": category, **deepcopy(raw), "reason": "not-a-deterministic-taint-opportunity"}
            )
        elif identity in seen:
            rejected.append(
                {"category": category, **deepcopy(raw), "reason": "duplicate-taint-model-item"}
            )
        else:
            seen.add(identity)
            accepted.append(
                {
                    **normalized,
                    "rationale": str(raw.get("rationale", "")),
                    "authority": "deterministic-taint-opportunity",
                }
            )
    return accepted, rejected


def infer_wrapper_transfer(
    record: FunctionRecord,
    wrapped_sink: str,
    property_name: str,
) -> dict[str, Any] | None:
    """Infer a bounded local def-use chain from wrapper parameters to a sink."""

    sink_argument_index = standard_sink_argument_index(wrapped_sink, property_name)
    if sink_argument_index is None:
        return None
    parameter_names, variadic_start = _parameter_names(record.parameters)
    calls = _extract_calls(record.body, wrapped_sink)
    if not calls:
        return None

    assignments: dict[str, set[str]] = {}
    for match in re.finditer(
        r"(?m)(?P<left>[A-Za-z_][A-Za-z0-9_\s*]*)\s*=\s*(?P<right>[^;]+);",
        record.body,
    ):
        left_identifiers = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", match.group("left"))
        if not left_identifiers:
            continue
        assignments.setdefault(left_identifiers[-1], set()).update(
            re.findall(r"[A-Za-z_][A-Za-z0-9_]*", match.group("right"))
        )

    variadic_carriers: set[str] = set()
    for arguments, _ in _extract_calls(record.body, "va_start"):
        if arguments:
            variadic_carriers.update(_identifiers(arguments[0]))

    influencing: set[str] = set()
    sink_evidence: list[str] = []
    for arguments, source in calls:
        if sink_argument_index >= len(arguments):
            continue
        influencing.update(_identifiers(arguments[sink_argument_index]))
        sink_evidence.append(source.strip())
    if not influencing:
        return None

    changed = True
    while changed:
        changed = False
        for value in list(influencing):
            dependencies = assignments.get(value, set()) - influencing
            if dependencies:
                influencing.update(dependencies)
                changed = True

    tracked = sorted(
        index for index, name in enumerate(parameter_names) if name in influencing
    )
    inferred_variadic = (
        variadic_start
        if variadic_start is not None and influencing & variadic_carriers
        else None
    )
    if not tracked and inferred_variadic is None:
        return None
    return {
        "tracked_argument_indices": tracked,
        "variadic_start_index": inferred_variadic,
        "flow_evidence": {
            "sink_calls": sink_evidence,
            "influencing_identifiers": sorted(influencing),
        },
    }


def infer_return_transfer(record: FunctionRecord) -> dict[str, Any] | None:
    """Infer a bounded local parameter-to-return flow for a propagator."""

    parameter_names, variadic_start = _parameter_names(record.parameters)
    returns = re.findall(r"\breturn\s+([^;]+);", record.body)
    if not returns:
        return None
    assignments: dict[str, set[str]] = {}
    for match in re.finditer(
        r"(?m)(?P<left>[A-Za-z_][A-Za-z0-9_\s*]*)\s*=\s*(?P<right>[^;]+);",
        record.body,
    ):
        left = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", match.group("left"))
        if left:
            assignments.setdefault(left[-1], set()).update(_identifiers(match.group("right")))
    influencing: set[str] = set()
    for expression in returns:
        influencing.update(_identifiers(expression))
    changed = True
    while changed:
        changed = False
        for value in list(influencing):
            dependencies = assignments.get(value, set()) - influencing
            if dependencies:
                influencing.update(dependencies)
                changed = True
    tracked = sorted(
        index for index, name in enumerate(parameter_names) if name in influencing
    )
    variadic_carriers: set[str] = set()
    for arguments, _ in _extract_calls(record.body, "va_start"):
        if arguments:
            variadic_carriers.update(_identifiers(arguments[0]))
    inferred_variadic = (
        variadic_start
        if variadic_start is not None and influencing & variadic_carriers
        else None
    )
    if not tracked and inferred_variadic is None:
        return None
    return {
        "from_argument_indices": tracked,
        "variadic_start_index": inferred_variadic,
        "to_return": True,
    }


def compile_semgrep_rules(validated_model: dict[str, Any]) -> dict[str, Any]:
    """Compile verified wrapper and taint models into local Semgrep rules."""

    rules: list[dict[str, Any]] = []
    for wrapper in validated_model.get("wrappers", []):
        property_name = str(wrapper["property"])
        kind = _RULE_KIND[property_name]
        symbol = str(wrapper["wrapper_symbol"])
        identity = hashlib.sha256(
            json.dumps(wrapper, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()[:8]
        slug = re.sub(r"[^a-z0-9]+", "-", symbol.lower()).strip("-") or "wrapper"
        rule_id = f"ai-model-{slug}-{identity}.sast-lab.{kind}"
        rules.append(
            {
                "id": rule_id,
                "languages": ["c"],
                "severity": "WARNING",
                "message": (
                    f"AI-generated project model: {symbol} forwards security-relevant "
                    f"arguments to {wrapper['wrapped_sink_symbol']}."
                ),
                "metadata": {
                    "ai_generated_static_rule": True,
                    "canonical_rule_id": rule_id,
                    "rule_mode": "wrapper-call-shape",
                    "security_model_version": validated_model["model_version"],
                    "wrapper_symbol": symbol,
                    "wrapped_sink_symbol": wrapper["wrapped_sink_symbol"],
                    "property": property_name,
                    "tracked_argument_indices": wrapper["tracked_argument_indices"],
                    "variadic_start_index": wrapper["variadic_start_index"],
                    "argument_authority": wrapper["argument_authority"],
                },
                "patterns": [{"pattern": f"{symbol}(...)"}],
            }
        )
        sources = [
            item
            for item in validated_model.get("sources", [])
            if item.get("property") == property_name
        ]
        if not sources:
            continue
        propagators = [
            item
            for item in validated_model.get("propagators", [])
            if item.get("property") == property_name
        ]
        sanitizers = [
            item
            for item in validated_model.get("sanitizers", [])
            if item.get("property") == property_name
        ]
        taint_identity = hashlib.sha256(
            json.dumps(
                {
                    "wrapper": wrapper,
                    "sources": sources,
                    "propagators": propagators,
                    "sanitizers": sanitizers,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()[:8]
        taint_rule_id = f"ai-taint-{slug}-{taint_identity}.sast-lab.{kind}"
        taint_rule: dict[str, Any] = {
            "id": taint_rule_id,
            "mode": "taint",
            "languages": ["c"],
            "severity": "WARNING",
            "message": (
                f"Verified project taint model: an entrypoint value reaches {symbol}, "
                f"which forwards to {wrapper['wrapped_sink_symbol']}."
            ),
            "metadata": {
                "ai_generated_static_rule": True,
                "canonical_rule_id": taint_rule_id,
                "rule_mode": "taint",
                "security_model_version": validated_model["model_version"],
                "wrapper_symbol": symbol,
                "wrapped_sink_symbol": wrapper["wrapped_sink_symbol"],
                "property": property_name,
                "tracked_argument_indices": wrapper["tracked_argument_indices"],
                "variadic_start_index": wrapper["variadic_start_index"],
                "argument_authority": wrapper["argument_authority"],
                "source_count": len(sources),
                "propagator_count": len(propagators),
                "sanitizer_count": len(sanitizers),
            },
            "pattern-sources": [
                {"pattern": f"{item['parameter_name']}[$INDEX]"}
                for item in sources
            ],
            "pattern-sinks": [{"pattern": f"{symbol}(...)"}],
        }
        propagator_patterns: list[dict[str, Any]] = []
        for item in propagators:
            if not item.get("to_return"):
                continue
            prop_symbol = str(item["function_symbol"])
            for index in item.get("from_argument_indices", []):
                arguments = ["..." for _ in range(int(index))]
                arguments.extend(["$FROM", "..."])
                propagator_patterns.append(
                    {
                        "pattern": f"$TO = {prop_symbol}({', '.join(arguments)})",
                        "from": "$FROM",
                        "to": "$TO",
                    }
                )
            if item.get("variadic_start_index") is not None:
                propagator_patterns.append(
                    {
                        "pattern": f"$TO = {prop_symbol}(..., $FROM, ...)",
                        "from": "$FROM",
                        "to": "$TO",
                    }
                )
        if propagator_patterns:
            taint_rule["pattern-propagators"] = propagator_patterns
        if sanitizers:
            taint_rule["pattern-sanitizers"] = [
                {"pattern": f"{item['function_symbol']}(...)"}
                for item in sanitizers
            ]
        rules.append(taint_rule)
    return {"rules": rules}


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _parameter_names(parameters: tuple[str, ...]) -> tuple[list[str], int | None]:
    names: list[str] = []
    variadic_start: int | None = None
    for parameter in parameters:
        if parameter.strip() == "...":
            variadic_start = len(names)
            continue
        identifiers = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", parameter)
        if identifiers:
            names.append(identifiers[-1])
    return names, variadic_start


def _identifiers(expression: str) -> set[str]:
    return set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", expression))


def _call_names(expression: str) -> set[str]:
    return set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", expression))


def _extract_calls(body: str, symbol: str) -> list[tuple[list[str], str]]:
    calls: list[tuple[list[str], str]] = []
    for match in re.finditer(rf"\b{re.escape(symbol)}\s*\(", body):
        opening = body.find("(", match.start())
        closing = _matching_parenthesis(body, opening)
        if closing is None:
            continue
        raw = body[opening + 1 : closing]
        calls.append((_split_arguments(raw), body[match.start() : closing + 1]))
    return calls


def _matching_parenthesis(text: str, opening: int) -> int | None:
    depth = 0
    quote: str | None = None
    escaped = False
    for index in range(opening, len(text)):
        character = text[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if character in {'"', "'"}:
            quote = character
        elif character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth == 0:
                return index
    return None


def _split_arguments(raw: str) -> list[str]:
    if not raw.strip():
        return []
    arguments: list[str] = []
    start = 0
    depth = 0
    quote: str | None = None
    escaped = False
    for index, character in enumerate(raw):
        if quote is not None:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if character in {'"', "'"}:
            quote = character
        elif character in "([{":
            depth += 1
        elif character in ")]}" and depth:
            depth -= 1
        elif character == "," and depth == 0:
            arguments.append(raw[start:index].strip())
            start = index + 1
    arguments.append(raw[start:].strip())
    return arguments
