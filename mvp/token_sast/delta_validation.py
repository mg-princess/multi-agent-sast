"""Bounded static validation for candidates added by generated taint models."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any

from .repository import FunctionRecord, RepositoryMap


_LITERAL = re.compile(
    r"^\s*(?:(?:u8|u|U|L)?\"(?:\\.|[^\"\\])*\"|(?:u|U|L)?'(?:\\.|[^'\\])*'|[-+]?\d+[uUlL]*)\s*$"
)
_IDENTIFIER = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_IGNORED = {
    "const", "char", "int", "long", "short", "signed", "unsigned", "void",
    "sizeof", "return", "true", "false", "NULL",
}


def validate_delta_candidates(
    candidates: list[dict[str, Any]],
    validated_model: dict[str, Any],
    repository_map: RepositoryMap,
    semgrep_payload: dict[str, Any],
) -> dict[str, Any]:
    """Close every delta candidate using taint output plus bounded code tracing."""

    taint_locations = {
        (str(item.get("path", "")), int(item.get("start", {}).get("line", 0)))
        for item in semgrep_payload.get("results", [])
        if item.get("extra", {}).get("metadata", {}).get("rule_mode") == "taint"
    }
    wrappers = {
        (str(item["wrapper_symbol"]), str(item["property"])): item
        for item in validated_model.get("wrappers", [])
    }
    receipts: list[dict[str, Any]] = []
    for finding in candidates:
        location = finding["location"]
        path = str(location["path"])
        line = int(location["line"])
        wrapper_symbol = str((finding.get("sink") or {}).get("symbol", ""))
        wrapper = wrappers.get((wrapper_symbol, str(finding["kind"])))
        record = repository_map.function_at(path, line)
        arguments = _call_arguments_at(record, wrapper_symbol, line) if record else None
        states: list[dict[str, Any]] = []
        if record is not None and wrapper is not None and arguments is not None:
            tracked_indices = set(int(item) for item in wrapper["tracked_argument_indices"])
            variadic_start = wrapper.get("variadic_start_index")
            if variadic_start is not None:
                tracked_indices.update(range(int(variadic_start), len(arguments)))
            resolver = _ExpressionResolver(repository_map, validated_model, record, line)
            for index in sorted(index for index in tracked_indices if index < len(arguments)):
                states.append(
                    {
                        "argument_index": index,
                        "expression": arguments[index].strip(),
                        **resolver.classify(arguments[index].strip()),
                    }
                )
        taint_match = (path, line) in taint_locations
        state_values = {item["state"] for item in states}
        if taint_match or "external-source" in state_values:
            disposition = "reportable"
            survives = "yes"
            confidence = 0.78
            rationale = "A verified entrypoint source reaches a security-relevant wrapper argument without a modeled sanitizer."
        elif states and state_values == {"static-safe"}:
            disposition = "suppressed"
            survives = "no"
            confidence = 0.9 if len(states) == 1 and _LITERAL.fullmatch(states[0]["expression"]) else 0.84
            rationale = "Every security-relevant wrapper argument resolves to a literal or statically initialized value; no modeled external source reaches this call."
        else:
            disposition = "deferred"
            survives = "uncertain"
            confidence = 0.45
            rationale = "The bounded static trace could not prove or refute an external source-to-wrapper path."

        source_evidence = [
            evidence
            for item in states
            for evidence in item.get("evidence", [])
            if evidence not in {"literal-expression"}
        ]
        receipt = {
            "candidate_id": finding["id"],
            "instance_key": f"{path}:{line}:{finding['kind']}",
            "ledger_row_id": finding["id"],
            "title": finding["title"],
            "root_control": {"path": path, "line": line},
            "affected_location": dict(location),
            "method": "generated-taint-rule-and-bounded-static-code-trace",
            "disposition": disposition,
            "survives": survives,
            "confidence": confidence,
            "confidence_level": "high" if confidence >= 0.8 else "medium" if confidence >= 0.5 else "low",
            "source": {
                "modeled": [
                    item
                    for item in validated_model.get("sources", [])
                    if item.get("property") == finding["kind"]
                ],
                "reaches_candidate": taint_match or "external-source" in state_values,
            },
            "control": {
                "modeled_sanitizers": [
                    item
                    for item in validated_model.get("sanitizers", [])
                    if item.get("property") == finding["kind"]
                ],
                "note": "Absence of an external source is counterevidence, not a sanitizer claim.",
            },
            "sink": {
                "wrapper_symbol": wrapper_symbol,
                "wrapped_sink_symbol": (finding.get("sink") or {}).get("wrapped_symbol"),
                "reachable": wrapper is not None,
            },
            "tracked_arguments": states,
            "rubric": [
                {"criterion": "realistic CLI or external source identified", "checked": bool(validated_model.get("sources"))},
                {"criterion": "source reaches this exact wrapper call", "checked": taint_match or "external-source" in state_values},
                {"criterion": "propagation path has no unresolved value", "checked": bool(states) and "unknown" not in state_values},
                {"criterion": "property-specific sanitizer defeats taint", "checked": False},
                {"criterion": "wrapper reaches the lower system sink", "checked": wrapper is not None},
            ],
            "evidence": [
                f"generated taint-rule match at candidate: {'yes' if taint_match else 'no'}",
                *source_evidence,
            ],
            "counterevidence_or_proof_gap": (
                "No external source reaches any tracked argument in the bounded trace."
                if disposition == "suppressed"
                else "No complete source-to-sink trace was established."
                if disposition == "deferred"
                else "No property-specific sanitizer is modeled on the matched path."
            ),
            "remaining_uncertainty": (
                "Environment-controlled executable lookup is a separate hardening concern, not evidence of argument injection."
                if disposition == "suppressed"
                else "Runtime and cross-file behavior outside the bounded model may change reachability."
            ),
            "minimal_next_step": (
                "No command-injection follow-up for this instance; assess PATH hardening separately if privileged execution is in scope."
                if disposition == "suppressed"
                else "Trace the unresolved expression with compile-aware interprocedural taint analysis."
            ),
            "artifact_paths": [],
            "rationale": rationale,
        }
        receipts.append(receipt)

    counts = Counter(item["disposition"] for item in receipts)
    return {
        "schema_version": "1.0.0",
        "mode": "delta-only-static-validation",
        "candidate_count": len(candidates),
        "coverage_complete": len(receipts) == len(candidates),
        "counts": {
            "reportable": counts["reportable"],
            "suppressed": counts["suppressed"],
            "deferred": counts["deferred"],
            "not_applicable": counts["not_applicable"],
        },
        "receipts": receipts,
    }


class _ExpressionResolver:
    def __init__(
        self,
        repository_map: RepositoryMap,
        model: dict[str, Any],
        record: FunctionRecord,
        call_line: int,
    ) -> None:
        self.repository_map = repository_map
        self.model = model
        self.record = record
        self.call_line = call_line
        self.file_text = (repository_map.root / record.path).read_text(
            encoding="utf-8", errors="replace"
        )
        relative_lines = max(0, call_line - record.start_line)
        self.prefix = "\n".join(record.body.splitlines()[: relative_lines + 1])
        self.source_names = {
            str(item["parameter_name"])
            for item in model.get("sources", [])
            if item.get("path") == record.path
            and item.get("function_symbol") == record.name
        }
        self.propagators = {
            str(item["function_symbol"]): item
            for item in model.get("propagators", [])
        }
        self.sanitizers = {
            str(item["function_symbol"])
            for item in model.get("sanitizers", [])
        }

    def classify(self, expression: str, seen: set[str] | None = None) -> dict[str, Any]:
        seen = set(seen or ())
        value = expression.strip()
        if _LITERAL.fullmatch(value):
            return {"state": "static-safe", "evidence": ["literal-expression"]}
        call = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)\)", value, re.S)
        if call:
            symbol = call.group(1)
            arguments = _split_arguments(call.group(2))
            if symbol in self.sanitizers:
                return {"state": "static-safe", "evidence": [f"modeled-sanitizer:{symbol}"]}
            propagator = self.propagators.get(symbol)
            if propagator is not None:
                indices = set(int(item) for item in propagator.get("from_argument_indices", []))
                start = propagator.get("variadic_start_index")
                if start is not None:
                    indices.update(range(int(start), len(arguments)))
                return _combine(
                    [self.classify(arguments[index], seen) for index in sorted(indices) if index < len(arguments)],
                    f"modeled-propagator:{symbol}",
                )
            return {"state": "unknown", "evidence": [f"unmodeled-call:{symbol}"]}

        stripped = re.sub(r'(?:u8|u|U|L)?"(?:\\.|[^"\\])*"', " ", value)
        names = [
            item for item in _IDENTIFIER.findall(stripped)
            if item not in _IGNORED
        ]
        if not names:
            return {"state": "static-safe", "evidence": ["constant-expression"]}
        return _combine([self._classify_name(name, seen) for name in names], "expression")

    def _classify_name(self, name: str, seen: set[str]) -> dict[str, Any]:
        if name in seen:
            return {"state": "unknown", "evidence": [f"cyclic-definition:{name}"]}
        if name in self.source_names:
            return {"state": "external-source", "evidence": [f"modeled-entrypoint-source:{name}"]}
        next_seen = seen | {name}
        assignments = list(
            re.finditer(rf"(?m)\b{re.escape(name)}\b\s*=\s*(?P<right>[^;]+);", self.prefix)
        )
        if assignments:
            return _with_evidence(
                self.classify(assignments[-1].group("right"), next_seen),
                f"local-definition:{name}",
            )
        file_writes = list(
            re.finditer(
                rf"(?m)^[^\n;]*\b{re.escape(name)}\b\s*=\s*(?P<right>[^;]+);",
                self.file_text,
            )
        )
        if file_writes:
            resolved: list[dict[str, Any]] = []
            for write in file_writes:
                write_line = self.file_text.count("\n", 0, write.start()) + 1
                if self.record.start_line <= write_line <= self.call_line:
                    continue
                resolved.append(
                    _with_evidence(
                        self.classify(write.group("right"), next_seen),
                        f"file-write:{name}:{write_line}",
                    )
                )
            if resolved:
                return _combine(resolved, f"all-file-writes:{name}")
        macro = re.search(rf"(?m)^\s*#define\s+{re.escape(name)}\s+(?P<right>.+)$", self.file_text)
        if macro:
            return _with_evidence(
                self.classify(macro.group("right"), next_seen),
                f"macro-definition:{name}",
            )
        return {"state": "unknown", "evidence": [f"unresolved-identifier:{name}"]}


def _call_arguments_at(
    record: FunctionRecord | None, symbol: str, line: int
) -> list[str] | None:
    if record is None:
        return None
    for match in re.finditer(rf"\b{re.escape(symbol)}\s*\(", record.body):
        call_line = record.start_line + record.body[: match.start()].count("\n")
        if call_line != line:
            continue
        opening = record.body.find("(", match.start())
        closing = _matching_parenthesis(record.body, opening)
        if closing is not None:
            return _split_arguments(record.body[opening + 1 : closing])
    return None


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
    items: list[str] = []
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
            items.append(raw[start:index].strip())
            start = index + 1
    items.append(raw[start:].strip())
    return items


def _combine(items: list[dict[str, Any]], context: str) -> dict[str, Any]:
    if not items:
        return {"state": "unknown", "evidence": [f"empty-{context}"]}
    states = {item["state"] for item in items}
    state = (
        "external-source" if "external-source" in states
        else "unknown" if "unknown" in states
        else "static-safe"
    )
    evidence = [context]
    for item in items:
        evidence.extend(item.get("evidence", []))
    return {"state": state, "evidence": list(dict.fromkeys(evidence))}


def _with_evidence(item: dict[str, Any], evidence: str) -> dict[str, Any]:
    return {
        "state": item["state"],
        "evidence": [evidence, *item.get("evidence", [])],
    }
