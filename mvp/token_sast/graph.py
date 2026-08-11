"""Deterministic repository graph, semantic batches, and bounded graph queries.

The graph is an orchestration primitive.  AI roles may query it, but they do not
own node/edge creation, entry-point classification, or batch boundaries.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Iterable

from .repository import FunctionRecord, RepositoryMap


GRAPH_POLICY_VERSION = "ep-co-trace-v1"


def _stable_id(prefix: str, payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return f"{prefix}-{hashlib.sha256(encoded).hexdigest()[:16]}"


def _is_static(record: FunctionRecord) -> bool:
    return bool(re.match(r"\s*static\b", record.signature))


@dataclass(frozen=True)
class FunctionNode:
    id: str
    path: str
    symbol: str
    start_line: int
    end_line: int
    signature: str
    body_hash: str
    estimated_tokens: int
    parameters: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass(frozen=True)
class CallEdge:
    id: str
    caller_id: str
    callee_id: str | None
    callee_symbol: str
    kind: str
    confidence: float
    provenance: str
    unresolved_reason: str | None = None
    callsite: dict[str, Any] | None = None
    arguments: tuple[dict[str, Any], ...] = ()
    parameter_bindings: tuple[dict[str, Any], ...] = ()
    possible_callee_ids: tuple[str, ...] = ()
    macro: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass(frozen=True)
class EntryPoint:
    id: str
    function_id: str
    kind: str
    confidence: float
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass(frozen=True)
class CriticalOperation:
    id: str
    function_id: str
    symbol: str
    property: str
    confidence: float
    provenance: str
    edge_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass(frozen=True)
class SemanticBatch:
    id: str
    entry_point: EntryPoint
    property: str
    critical_operations: tuple[CriticalOperation, ...]
    function_ids: tuple[str, ...]
    edge_ids: tuple[str, ...]
    unresolved_edge_ids: tuple[str, ...]
    policy_version: str = GRAPH_POLICY_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "entry_point": self.entry_point.to_dict(),
            "property": self.property,
            "critical_operations": [item.to_dict() for item in self.critical_operations],
            "function_ids": list(self.function_ids),
            "edge_ids": list(self.edge_ids),
            "unresolved_edge_ids": list(self.unresolved_edge_ids),
            "policy_version": self.policy_version,
        }


@dataclass(frozen=True)
class ExecutionShard:
    id: str
    batch_id: str
    ordinal: int
    function_ids: tuple[str, ...]
    estimated_tokens: int
    lines: int
    inbound_edge_ids: tuple[str, ...]
    outbound_edge_ids: tuple[str, ...]
    oversized_single_component: bool = False

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__ | {
            "function_ids": list(self.function_ids),
            "inbound_edge_ids": list(self.inbound_edge_ids),
            "outbound_edge_ids": list(self.outbound_edge_ids),
        }


@dataclass
class RepositoryGraph:
    repository_id: str
    functions: dict[str, FunctionNode]
    edges: dict[str, CallEdge]
    entry_points: list[EntryPoint]
    critical_operations: list[CriticalOperation]
    mapper: str
    diagnostics: list[dict[str, Any]] = field(default_factory=list)
    analysis_context_id: str | None = None
    value_facts: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.analysis_context_id is None:
            self.analysis_context_id = self.repository_id

    @classmethod
    def from_repository_map(
        cls,
        repository_map: RepositoryMap,
        *,
        specification: dict[str, Any] | None = None,
    ) -> "RepositoryGraph":
        functions: dict[str, FunctionNode] = {}
        record_ids: dict[str, str] = {}
        by_symbol: dict[str, list[str]] = {}
        for record in repository_map.records:
            node_id = _stable_id(
                "fn",
                {
                    "repository": repository_map.repository_id,
                    "path": record.path,
                    "symbol": record.name,
                    "start": record.start_line,
                    "body_hash": record.body_hash,
                },
            )
            record_ids[record.identity] = node_id
            functions[node_id] = FunctionNode(
                id=node_id,
                path=record.path,
                symbol=record.name,
                start_line=record.start_line,
                end_line=record.end_line,
                signature=record.signature,
                body_hash=record.body_hash,
                estimated_tokens=max(1, (len(record.body) + 3) // 4),
                parameters=_parameter_facts(record.parameters),
            )
            by_symbol.setdefault(record.name, []).append(node_id)

        edges: dict[str, CallEdge] = {}
        for record in repository_map.records:
            caller_id = record_ids[record.identity]
            for ordinal, call in enumerate(_source_call_sites(record)):
                symbol = call["symbol"]
                targets = by_symbol.get(symbol, [])
                callee_id = targets[0] if len(targets) == 1 else None
                reason = None if callee_id else ("not-found" if not targets else "ambiguous")
                kind = "direct" if callee_id else "unresolved"
                edge_id = _stable_id(
                    "edge",
                    {
                        "caller": caller_id,
                        "callee": callee_id,
                        "symbol": symbol,
                        "kind": kind,
                        "ordinal": ordinal,
                    },
                )
                edges[edge_id] = CallEdge(
                    id=edge_id,
                    caller_id=caller_id,
                    callee_id=callee_id,
                    callee_symbol=symbol,
                    kind=kind,
                    confidence=0.95 if callee_id else 0.4,
                    provenance="regex-repository-map",
                    unresolved_reason=reason,
                    callsite=call["callsite"],
                    arguments=tuple(call["arguments"]),
                    parameter_bindings=_bind_parameters(
                        functions.get(callee_id).parameters if callee_id else (),
                        tuple(call["arguments"]),
                    ),
                )

        entry_points = _detect_entry_points(repository_map, record_ids)
        critical_operations = _detect_critical_operations(
            repository_map, record_ids, specification or {}
        )
        graph = cls(
            repository_id=repository_map.repository_id,
            functions=functions,
            edges=edges,
            entry_points=entry_points,
            critical_operations=critical_operations,
            mapper="regex-repository-map",
        )
        graph.value_facts = _source_value_facts(repository_map, record_ids)
        graph._resolve_indirect_parameter_calls()
        return graph

    def outgoing(self, function_id: str) -> list[CallEdge]:
        return sorted(
            (edge for edge in self.edges.values() if edge.caller_id == function_id),
            key=lambda edge: edge.id,
        )

    def incoming(self, function_id: str) -> list[CallEdge]:
        return sorted(
            (edge for edge in self.edges.values() if edge.callee_id == function_id),
            key=lambda edge: edge.id,
        )

    def function_by_location(self, path: str, line: int) -> FunctionNode | None:
        candidates = [
            node
            for node in self.functions.values()
            if node.path == path and node.start_line <= line <= node.end_line
        ]
        return min(candidates, key=lambda node: node.end_line - node.start_line) if candidates else None

    def metadata(self, *, include_functions: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": "1.0.0",
            "repository_id": self.repository_id,
            "analysis_context_id": self.analysis_context_id,
            "mapper": self.mapper,
            "function_count": len(self.functions),
            "edge_count": len(self.edges),
            "resolved_edge_count": sum(edge.callee_id is not None for edge in self.edges.values()),
            "external_edge_count": sum(edge.kind == "external" for edge in self.edges.values()),
            "unresolved_edge_count": sum(edge.unresolved_reason is not None for edge in self.edges.values()),
            "entry_points": [item.to_dict() for item in self.entry_points],
            "critical_operations": [item.to_dict() for item in self.critical_operations],
            "diagnostics": list(self.diagnostics),
            "value_fact_count": sum(len(items) for items in self.value_facts.values()),
        }
        if include_functions:
            payload["functions"] = [
                self.functions[key].to_dict() for key in sorted(self.functions)
            ]
            payload["edges"] = [self.edges[key].to_dict() for key in sorted(self.edges)]
        return payload

    def value_evidence(self, function_id: str, tracked_value: str | None) -> list[dict[str, Any]]:
        facts = self.value_facts.get(function_id, [])
        if not tracked_value or tracked_value == "*":
            return list(facts)
        name = _identifier_name(tracked_value)
        return [
            fact for fact in facts
            if fact.get("symbol") == name
            or bool(
                name
                and re.search(
                    rf"\b{re.escape(name)}\b",
                    str(fact.get("expression", "")),
                )
            )
            or fact.get("capacity_elements") is not None
            or fact.get("kind") == "allocation"
        ]

    def trace_callers(
        self,
        function_id: str,
        tracked_value: str | None,
        *,
        max_depth: int = 4,
        allowed_function_ids: set[str] | None = None,
    ) -> dict[str, Any]:
        """Trace a callee value back through call arguments without disclosing bodies."""

        allowed = allowed_function_ids or set(self.functions)
        start_value = _identifier_name(tracked_value or "")
        pending = deque([(function_id, start_value, 0, [])])
        seen: set[tuple[str, str]] = set()
        traces: list[dict[str, Any]] = []
        unresolved: list[dict[str, Any]] = []
        while pending:
            current_id, current_value, depth, steps = pending.popleft()
            state = (current_id, current_value)
            if state in seen:
                continue
            seen.add(state)
            if depth >= max_depth:
                unresolved.append({"function_id": current_id, "tracked_value": current_value, "reason": "caller_depth_limit"})
                continue
            incoming = [edge for edge in self.incoming(current_id) if edge.caller_id in allowed]
            if not incoming:
                traces.append({
                    "terminal_function": self.functions[current_id].to_dict(),
                    "tracked_value": current_value,
                    "entry_point": any(item.function_id == current_id for item in self.entry_points),
                    "steps": steps,
                })
                continue
            matched = False
            for edge in incoming:
                binding = next(
                    (item for item in edge.parameter_bindings if item.get("parameter") == current_value),
                    None,
                )
                if binding is None:
                    unresolved.append({
                        "edge_id": edge.id,
                        "function_id": current_id,
                        "tracked_value": current_value,
                        "reason": "no_parameter_binding",
                    })
                    continue
                upstream = _identifier_name(str(binding.get("argument_expression", "")))
                local_origin = self._local_parameter_origin(edge.caller_id, upstream)
                if local_origin is not None:
                    upstream = local_origin
                step = {
                    "edge_id": edge.id,
                    "caller_id": edge.caller_id,
                    "callee_id": current_id,
                    "parameter": current_value,
                    "argument_expression": binding.get("argument_expression"),
                    "upstream_tracked_value": upstream or None,
                    "local_origin_remap": local_origin,
                    "callsite": edge.callsite,
                    "provenance": edge.provenance,
                }
                if not upstream:
                    traces.append({
                        "terminal_function": self.functions[edge.caller_id].to_dict(),
                        "tracked_value": None,
                        "entry_point": any(item.function_id == edge.caller_id for item in self.entry_points),
                        "steps": [*steps, step],
                        "terminal_reason": "non_identifier_argument",
                    })
                else:
                    pending.append((edge.caller_id, upstream, depth + 1, [*steps, step]))
                matched = True
            if not matched and not incoming:
                unresolved.append({"function_id": current_id, "tracked_value": current_value, "reason": "no_callers"})
        return {
            "seed_function_id": function_id,
            "seed_tracked_value": start_value or None,
            "max_depth": max_depth,
            "traces": traces,
            "unresolved": unresolved,
            "visited_states": len(seen),
        }

    def _local_parameter_origin(self, function_id: str, symbol: str) -> str | None:
        if not symbol:
            return None
        parameter_names = {
            str(item.get("name")) for item in self.functions[function_id].parameters
        }
        if symbol in parameter_names:
            return None
        origins: set[str] = set()
        for fact in self.value_facts.get(function_id, []):
            if fact.get("symbol") != symbol:
                continue
            expression = str(fact.get("initializer") or fact.get("expression") or "")
            origins.update(
                parameter for parameter in parameter_names
                if re.search(rf"\b{re.escape(parameter)}\b", expression)
            )
        return next(iter(origins)) if len(origins) == 1 else None

    def _resolve_indirect_parameter_calls(self) -> None:
        """Resolve function-pointer parameters from deterministic caller bindings."""

        by_symbol = {node.symbol: node.id for node in self.functions.values()}
        replacements: dict[str, CallEdge] = {}
        for edge in self.edges.values():
            if edge.kind != "indirect" or edge.callee_symbol in {"", "<indirect>"}:
                continue
            targets: set[str] = set()
            for incoming in self.incoming(edge.caller_id):
                for binding in incoming.parameter_bindings:
                    if binding.get("parameter") != edge.callee_symbol:
                        continue
                    symbol = _identifier_name(str(binding.get("argument_expression", "")))
                    if symbol in by_symbol:
                        targets.add(by_symbol[symbol])
            ordered = tuple(sorted(targets))
            replacements[edge.id] = CallEdge(
                **{
                    **edge.__dict__,
                    "callee_id": ordered[0] if len(ordered) == 1 else None,
                    "kind": "resolved-indirect" if len(ordered) == 1 else edge.kind,
                    "confidence": 0.9 if len(ordered) == 1 else edge.confidence,
                    "provenance": "argument-propagated-function-pointer" if ordered else edge.provenance,
                    "unresolved_reason": None if len(ordered) == 1 else edge.unresolved_reason,
                    "possible_callee_ids": ordered,
                }
            )
        self.edges.update(replacements)

    def add_critical_operations_from_findings(
        self, findings: Iterable[dict[str, Any]]
    ) -> None:
        """Attach deduplicated candidate-backed CO evidence without treating it as truth."""

        existing = {(item.function_id, item.symbol, item.property) for item in self.critical_operations}
        for finding in findings:
            sink = finding.get("sink") or {}
            location = sink.get("location") or finding.get("location") or {}
            if not isinstance(location, dict):
                continue
            node = self.function_by_location(str(location.get("path", "")), int(location.get("line", 0)))
            if node is None:
                continue
            symbol = str(sink.get("symbol") or finding.get("kind") or "critical-operation")
            property_name = str(finding.get("kind") or "unknown")
            key = (node.id, symbol, property_name)
            if key in existing:
                continue
            existing.add(key)
            self.critical_operations.append(
                CriticalOperation(
                    id=_stable_id("co", {"function": node.id, "symbol": symbol, "property": property_name}),
                    function_id=node.id,
                    symbol=symbol,
                    property=property_name,
                    confidence=float(finding.get("confidence", 0.5)),
                    provenance="normalized-candidate-evidence",
                    edge_id=None,
                )
            )
        self.critical_operations.sort(key=lambda item: (item.property, item.function_id, item.symbol))

    def add_critical_operations_from_edges(self, specification: dict[str, Any]) -> None:
        registry = {key: set(value) for key, value in _DEFAULT_CRITICAL_OPERATIONS.items()}
        for sink in specification.get("sinks", []):
            if not isinstance(sink, dict):
                continue
            symbol = sink.get("symbol")
            property_name = sink.get("property") or sink.get("kind")
            if isinstance(symbol, str) and isinstance(property_name, str):
                registry.setdefault(property_name, set()).add(symbol)
        existing = {
            (item.edge_id, item.function_id, item.symbol, item.property)
            for item in self.critical_operations
        }
        for edge in self.edges.values():
            for property_name, symbols in registry.items():
                key = (edge.id, edge.caller_id, edge.callee_symbol, property_name)
                if edge.callee_symbol not in symbols or key in existing:
                    continue
                existing.add(key)
                self.critical_operations.append(
                    CriticalOperation(
                        id=_stable_id(
                            "co",
                            {"edge": edge.id, "function": edge.caller_id, "symbol": edge.callee_symbol, "property": property_name},
                        ),
                        function_id=edge.caller_id,
                        symbol=edge.callee_symbol,
                        property=property_name,
                        confidence=edge.confidence,
                        provenance=edge.provenance,
                        edge_id=edge.id,
                    )
                )
        self.critical_operations.sort(key=lambda item: (item.property, item.function_id, item.symbol))


_DEFAULT_CRITICAL_OPERATIONS: dict[str, tuple[str, ...]] = {
    "shell-command-injection": ("system", "popen", "execl", "execle", "execlp", "execv", "execve", "execvp"),
    "uncontrolled-format-string": ("printf", "fprintf", "sprintf", "snprintf", "syslog"),
    "unbounded-copy": ("strcpy", "strcat", "sprintf", "gets"),
    "double-free": ("free",),
    "out-of-bounds-write": ("memcpy", "memmove", "strcpy", "strcat"),
    "null-dereference": tuple(),
}


def _detect_entry_points(
    repository_map: RepositoryMap, record_ids: dict[str, str]
) -> list[EntryPoint]:
    points: list[EntryPoint] = []
    callback_symbols: set[str] = set()
    registration = re.compile(
        r"\b(?:register|set|add)_\w*(?:callback|handler)\s*\((?P<arguments>[^;{}]*)\)"
    )
    known_names = {record.name for record in repository_map.records}
    for owner in repository_map.records:
        searchable_body = _strip_comments_and_literals(owner.body)
        for match in registration.finditer(searchable_body):
            candidates = [
                symbol
                for symbol in re.findall(r"\b[A-Za-z_]\w*\b", match.group("arguments"))
                if symbol in known_names
            ]
            # The callback position is API-specific. Keep all function-looking
            # arguments as low-confidence candidates for later AST validation.
            callback_symbols.update(candidates)
    for record in repository_map.records:
        kind: str | None = None
        confidence = 0.0
        evidence = ""
        if record.name == "main":
            kind, confidence, evidence = "main", 1.0, "language entry point"
        elif record.name in callback_symbols:
            kind, confidence, evidence = (
                "callback-handler",
                0.55,
                "heuristic function argument in callback/handler registration",
            )
        elif not _is_static(record):
            kind, confidence, evidence = "externally-visible-function", 0.6, "non-static definition"
        if kind is None:
            continue
        function_id = record_ids[record.identity]
        points.append(
            EntryPoint(
                id=_stable_id("ep", {"function": function_id, "kind": kind}),
                function_id=function_id,
                kind=kind,
                confidence=confidence,
                evidence=evidence,
            )
        )
    return sorted(points, key=lambda item: (item.function_id, item.kind))


def _strip_comments_and_literals(text: str) -> str:
    pattern = re.compile(
        r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
        re.DOTALL,
    )
    return pattern.sub(
        lambda match: "".join("\n" if character == "\n" else " " for character in match.group(0)),
        text,
    )


def _identifier_name(expression: str) -> str:
    """Return the single value/function identifier represented by an expression."""

    cleaned = re.sub(r"\([^()]*\)", "", expression).strip()
    cleaned = cleaned.lstrip("&*").strip()
    match = re.fullmatch(
        r"([A-Za-z_]\w*)(?:\s*(?:\[[^]]+\]|->\w+|\.\w+))*"
        r"(?:\s*[+-]\s*(?:[A-Za-z_]\w*|\d+))?",
        cleaned,
    )
    return match.group(1) if match else ""


def _parameter_facts(parameters: Iterable[str]) -> tuple[dict[str, Any], ...]:
    result: list[dict[str, Any]] = []
    for index, declaration in enumerate(parameters):
        text = declaration.strip()
        names = re.findall(r"[A-Za-z_]\w*", re.sub(r"\[[^]]*\]", "", text))
        name = names[-1] if names else f"arg{index}"
        capacity = None
        array = re.search(r"\[\s*(\d+)\s*\]", text)
        if array:
            capacity = int(array.group(1))
        result.append(
            {
                "index": index,
                "name": name,
                "type": text,
                "capacity_elements": capacity,
                "provenance": "source-signature",
            }
        )
    return tuple(result)


def _split_arguments(text: str) -> list[str]:
    arguments: list[str] = []
    start = 0
    depth = 0
    quote: str | None = None
    escaped = False
    for index, character in enumerate(text):
        if quote:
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
        elif character in ")]}":
            depth = max(0, depth - 1)
        elif character == "," and depth == 0:
            arguments.append(text[start:index].strip())
            start = index + 1
    tail = text[start:].strip()
    if tail:
        arguments.append(tail)
    return arguments


def _source_call_sites(record: FunctionRecord) -> list[dict[str, Any]]:
    stripped = _strip_comments_and_literals(record.body)
    sites: list[dict[str, Any]] = []
    call_pattern = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
    for match in call_pattern.finditer(stripped):
        symbol = match.group(1)
        if symbol in {"if", "for", "while", "switch", "return", "sizeof", record.name}:
            continue
        open_paren = stripped.find("(", match.start())
        depth = 0
        close_paren = None
        for offset in range(open_paren, len(stripped)):
            character = stripped[offset]
            if character == "(":
                depth += 1
            elif character == ")":
                depth -= 1
                if depth == 0:
                    close_paren = offset
                    break
        if close_paren is None:
            continue
        argument_text = record.body[open_paren + 1 : close_paren]
        line = record.start_line + record.body.count("\n", 0, match.start())
        arguments = tuple(
            {
                "index": index,
                "expression": argument,
                "referenced_symbol": _identifier_name(argument) or None,
                "provenance": "source-callsite",
            }
            for index, argument in enumerate(_split_arguments(argument_text))
        )
        sites.append(
            {
                "symbol": symbol,
                "callsite": {"path": record.path, "line": line},
                "arguments": arguments,
            }
        )
    return sites


def _bind_parameters(
    parameters: tuple[dict[str, Any], ...], arguments: tuple[dict[str, Any], ...]
) -> tuple[dict[str, Any], ...]:
    bindings: list[dict[str, Any]] = []
    for argument in arguments:
        index = int(argument.get("index", -1))
        if index < 0 or index >= len(parameters):
            continue
        parameter = parameters[index]
        bindings.append(
            {
                "index": index,
                "parameter": parameter.get("name"),
                "parameter_type": parameter.get("type"),
                "argument_expression": argument.get("expression"),
                "argument_symbol": argument.get("referenced_symbol"),
            }
        )
    return tuple(bindings)


def _source_value_facts(
    repository_map: RepositoryMap, record_ids: dict[str, str]
) -> dict[str, list[dict[str, Any]]]:
    facts: dict[str, list[dict[str, Any]]] = {}
    declaration = re.compile(
        r"(?m)(?P<type>\b(?:char|short|int|long|size_t|uint\w*|int\w*|struct\s+\w+)\b(?:\s+|\s*\*\s*)+)"
        r"(?P<name>[A-Za-z_]\w*)\s*(?:\[\s*(?P<capacity>\d+)\s*\])?\s*(?:=\s*(?P<initializer>[^;]+))?;"
    )
    allocation = re.compile(
        r"\b(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<allocator>malloc|calloc|realloc)\s*\((?P<size>[^;]+)\)"
    )
    for record in repository_map.records:
        function_id = record_ids[record.identity]
        items: list[dict[str, Any]] = []
        for parameter in _parameter_facts(record.parameters):
            items.append({
                "kind": "parameter-type",
                "symbol": parameter["name"],
                "type": parameter["type"],
                "capacity_elements": parameter["capacity_elements"],
                "path": record.path,
                "line": record.start_line,
                "provenance": "source-signature",
            })
        for match in declaration.finditer(record.body):
            items.append({
                "kind": "declaration",
                "symbol": match.group("name"),
                "type": match.group("type").strip(),
                "capacity_elements": int(match.group("capacity")) if match.group("capacity") else None,
                "initializer": (match.group("initializer") or "").strip() or None,
                "path": record.path,
                "line": record.start_line + record.body.count("\n", 0, match.start()),
                "provenance": "source-declaration",
            })
        for match in allocation.finditer(record.body):
            items.append({
                "kind": "allocation",
                "symbol": match.group("name"),
                "allocator": match.group("allocator"),
                "expression": match.group("size").strip(),
                "path": record.path,
                "line": record.start_line + record.body.count("\n", 0, match.start()),
                "provenance": "source-allocation",
            })
        facts[function_id] = items
    return facts


def _detect_critical_operations(
    repository_map: RepositoryMap,
    record_ids: dict[str, str],
    specification: dict[str, Any],
) -> list[CriticalOperation]:
    registry = {key: set(value) for key, value in _DEFAULT_CRITICAL_OPERATIONS.items()}
    for sink in specification.get("sinks", []):
        if not isinstance(sink, dict):
            continue
        symbol = sink.get("symbol")
        property_name = sink.get("property") or sink.get("kind")
        if isinstance(symbol, str) and re.fullmatch(r"[A-Za-z_]\w*", symbol) and isinstance(property_name, str):
            registry.setdefault(property_name, set()).add(symbol)

    operations: list[CriticalOperation] = []
    for record in repository_map.records:
        function_id = record_ids[record.identity]
        calls = set(record.calls)
        for property_name, symbols in registry.items():
            for symbol in sorted(calls & symbols):
                operations.append(
                    CriticalOperation(
                        id=_stable_id(
                            "co",
                            {"function": function_id, "symbol": symbol, "property": property_name},
                        ),
                        function_id=function_id,
                        symbol=symbol,
                        property=property_name,
                        confidence=0.8,
                        provenance="deterministic-call-match",
                        edge_id=None,
                    )
                )
    return sorted(operations, key=lambda item: (item.property, item.function_id, item.symbol))


class SemanticBatchBuilder:
    def __init__(self, graph: RepositoryGraph) -> None:
        self.graph = graph

    def build_catalog(self) -> list[SemanticBatch]:
        batches: list[SemanticBatch] = []
        operations_by_property: dict[str, tuple[CriticalOperation, ...]] = {}
        for property_name in sorted({item.property for item in self.graph.critical_operations}):
            operations_by_property[property_name] = tuple(
                item
                for item in self.graph.critical_operations
                if item.property == property_name
            )
        # Reverse reachability depends only on the property-specific sinks, not
        # on the entry point. Computing it once avoids repeating thousands of
        # full reverse walks in large repositories.
        reverse_by_property: dict[str, set[str]] = {}
        for property_name, operations in operations_by_property.items():
            reverse_by_property[property_name] = self._walk(
                (operation.function_id for operation in operations), reverse=True
            )
        for entry_point in self.graph.entry_points:
            forward = self._reachable_forward(entry_point.function_id)
            for property_name, property_operations in operations_by_property.items():
                operations = tuple(
                    item
                    for item in property_operations
                    if item.function_id in forward
                )
                if not operations:
                    continue
                function_ids = forward & reverse_by_property[property_name]
                if entry_point.function_id not in function_ids:
                    continue
                edge_ids = {
                    edge.id
                    for edge in self.graph.edges.values()
                    if edge.caller_id in function_ids and edge.callee_id in function_ids
                }
                unresolved = {
                    edge.id
                    for edge in self.graph.edges.values()
                    if edge.caller_id in function_ids and edge.unresolved_reason is not None
                }
                batch_id = _stable_id(
                    "batch",
                    {
                        "analysis_context": self.graph.analysis_context_id,
                        "entry_point": entry_point.id,
                        "property": property_name,
                        "policy": GRAPH_POLICY_VERSION,
                    },
                )
                batches.append(
                    SemanticBatch(
                        id=batch_id,
                        entry_point=entry_point,
                        property=property_name,
                        critical_operations=operations,
                        function_ids=tuple(self._bfs_order(entry_point.function_id, function_ids)),
                        edge_ids=tuple(sorted(edge_ids)),
                        unresolved_edge_ids=tuple(sorted(unresolved)),
                    )
                )
        return sorted(batches, key=lambda item: (item.property, item.entry_point.function_id))

    def _reachable_forward(self, start: str) -> set[str]:
        return self._walk([start], reverse=False)

    def _reachable_reverse(self, start: str) -> set[str]:
        return self._walk([start], reverse=True)

    def _walk(self, starts: Iterable[str], *, reverse: bool) -> set[str]:
        seen = set(starts)
        pending = deque(sorted(seen))
        while pending:
            current = pending.popleft()
            edges = self.graph.incoming(current) if reverse else self.graph.outgoing(current)
            for edge in edges:
                neighbor = edge.caller_id if reverse else edge.callee_id
                if neighbor is not None and neighbor not in seen:
                    seen.add(neighbor)
                    pending.append(neighbor)
        return seen

    def _bfs_order(self, start: str, allowed: set[str]) -> list[str]:
        order: list[str] = []
        seen = {start}
        pending = deque([start])
        while pending:
            current = pending.popleft()
            if current in allowed:
                order.append(current)
            for edge in self.graph.outgoing(current):
                if edge.callee_id in allowed and edge.callee_id not in seen:
                    seen.add(edge.callee_id)
                    pending.append(edge.callee_id)
        return order


def shard_batch(
    graph: RepositoryGraph,
    batch: SemanticBatch,
    *,
    max_functions: int = 25,
    max_lines: int = 2_000,
    max_estimated_tokens: int = 24_000,
) -> list[ExecutionShard]:
    if min(max_functions, max_lines, max_estimated_tokens) <= 0:
        raise ValueError("shard limits must be positive")
    chunks: list[tuple[list[str], bool]] = []
    current: list[str] = []
    current_lines = 0
    current_tokens = 0
    for component in _ordered_sccs(graph, batch.function_ids):
        component_lines = sum(
            graph.functions[item].end_line - graph.functions[item].start_line + 1
            for item in component
        )
        component_tokens = sum(graph.functions[item].estimated_tokens for item in component)
        exceeds = current and (
            len(current) + len(component) > max_functions
            or current_lines + component_lines > max_lines
            or current_tokens + component_tokens > max_estimated_tokens
        )
        if exceeds:
            chunks.append((current, False))
            current, current_lines, current_tokens = [], 0, 0
        current.extend(component)
        current_lines += component_lines
        current_tokens += component_tokens
        if (
            len(current) > max_functions
            or current_lines > max_lines
            or current_tokens > max_estimated_tokens
        ) and len(current) == len(component):
            chunks.append((current, True))
            current, current_lines, current_tokens = [], 0, 0
    if current:
        chunks.append((current, False))

    shards: list[ExecutionShard] = []
    for ordinal, (chunk, oversized) in enumerate(chunks):
        owned = set(chunk)
        inbound = sorted(
            edge.id
            for edge in graph.edges.values()
            if edge.callee_id in owned and edge.caller_id not in owned
        )
        outbound = sorted(
            edge.id
            for edge in graph.edges.values()
            if edge.caller_id in owned and edge.callee_id is not None and edge.callee_id not in owned
        )
        lines = sum(graph.functions[item].end_line - graph.functions[item].start_line + 1 for item in chunk)
        tokens = sum(graph.functions[item].estimated_tokens for item in chunk)
        shards.append(
            ExecutionShard(
                id=_stable_id("shard", {"batch": batch.id, "ordinal": ordinal, "functions": chunk}),
                batch_id=batch.id,
                ordinal=ordinal,
                function_ids=tuple(chunk),
                estimated_tokens=tokens,
                lines=lines,
                inbound_edge_ids=tuple(inbound),
                outbound_edge_ids=tuple(outbound),
                oversized_single_component=oversized,
            )
        )
    return shards


def _ordered_sccs(graph: RepositoryGraph, function_ids: Iterable[str]) -> list[list[str]]:
    """Return deterministic SCC groups ordered by their first batch position."""

    allowed = list(function_ids)
    allowed_set = set(allowed)
    order_index = {item: index for index, item in enumerate(allowed)}
    index = 0
    indices: dict[str, int] = {}
    lowlinks: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    components: list[list[str]] = []

    def visit(node_id: str) -> None:
        nonlocal index
        indices[node_id] = index
        lowlinks[node_id] = index
        index += 1
        stack.append(node_id)
        on_stack.add(node_id)
        neighbors = sorted(
            (
                edge.callee_id
                for edge in graph.outgoing(node_id)
                if edge.callee_id in allowed_set
            ),
            key=lambda item: order_index[item],
        )
        for neighbor in neighbors:
            if neighbor not in indices:
                visit(neighbor)
                lowlinks[node_id] = min(lowlinks[node_id], lowlinks[neighbor])
            elif neighbor in on_stack:
                lowlinks[node_id] = min(lowlinks[node_id], indices[neighbor])
        if lowlinks[node_id] == indices[node_id]:
            component: list[str] = []
            while stack:
                item = stack.pop()
                on_stack.remove(item)
                component.append(item)
                if item == node_id:
                    break
            component.sort(key=lambda item: order_index[item])
            components.append(component)

    for node_id in allowed:
        if node_id not in indices:
            visit(node_id)
    components.sort(key=lambda component: min(order_index[item] for item in component))
    return components


class GraphQueryBudgetExceeded(RuntimeError):
    pass


class GraphQuerySession:
    """Bounded, auditable graph tool surface for iterative Explorer roles."""

    def __init__(
        self,
        graph: RepositoryGraph,
        *,
        max_queries: int = 3,
        max_functions_disclosed: int = 5,
        tracked_value: str | None = None,
        allowed_function_ids: set[str] | None = None,
        max_caller_depth: int = 4,
    ) -> None:
        self.graph = graph
        self.max_queries = max_queries
        self.max_functions_disclosed = max_functions_disclosed
        self.tracked_value = tracked_value
        self.allowed_function_ids = allowed_function_ids
        self.max_caller_depth = max_caller_depth
        self.query_count = 0
        self.disclosed: set[str] = set()
        self.seen_queries: set[str] = set()
        self.actions: list[dict[str, Any]] = []

    def query(self, tool: str, function_id: str) -> dict[str, Any]:
        key = f"{tool}:{function_id}"
        if key in self.seen_queries:
            raise GraphQueryBudgetExceeded("duplicate_graph_query")
        if self.query_count >= self.max_queries:
            raise GraphQueryBudgetExceeded("graph_query_budget_exhausted")
        if function_id not in self.graph.functions:
            raise ValueError("unknown function_id")
        if self.allowed_function_ids is not None and function_id not in self.allowed_function_ids:
            raise ValueError("function_id outside selected batch")
        if tool not in {
            "get_function", "get_callers", "get_callees", "get_value_facts", "trace_callers"
        }:
            raise ValueError("unsupported graph query tool")
        self.query_count += 1
        self.seen_queries.add(key)
        node_ids: set[str] = {function_id} if tool == "get_function" else set()
        edges: list[CallEdge] = []
        if tool == "get_callers":
            edges = self.graph.incoming(function_id)
            node_ids.update(edge.caller_id for edge in edges)
        elif tool == "get_callees":
            edges = self.graph.outgoing(function_id)
            node_ids.update(edge.callee_id for edge in edges if edge.callee_id is not None)
        if self.allowed_function_ids is not None:
            node_ids.intersection_update(self.allowed_function_ids)
            edges = [
                edge for edge in edges
                if edge.caller_id in self.allowed_function_ids
                and (edge.callee_id is None or edge.callee_id in self.allowed_function_ids)
            ]
        caller_trace = None
        value_facts: list[dict[str, Any]] = []
        if tool == "trace_callers":
            caller_trace = self.graph.trace_callers(
                function_id,
                self.tracked_value,
                max_depth=self.max_caller_depth,
                allowed_function_ids=self.allowed_function_ids,
            )
            for trace in caller_trace["traces"]:
                node_ids.add(trace["terminal_function"]["id"])
                for step in trace["steps"]:
                    node_ids.add(step["caller_id"])
                    node_ids.add(step["callee_id"])
            if self.allowed_function_ids is not None:
                node_ids.intersection_update(self.allowed_function_ids)
        elif tool == "get_value_facts":
            node_ids.add(function_id)
            value_facts = self.graph.value_evidence(function_id, self.tracked_value)
        new_nodes = node_ids - self.disclosed
        if len(self.disclosed | node_ids) > self.max_functions_disclosed:
            raise GraphQueryBudgetExceeded("function_disclosure_budget_exhausted")
        self.disclosed.update(node_ids)
        result = {
            "tool": tool,
            "function": self.graph.functions[function_id].to_dict(),
            "related_functions": [self.graph.functions[item].to_dict() for item in sorted(node_ids - {function_id})],
            "edges": [edge.to_dict() for edge in edges],
            "value_facts": value_facts,
            "caller_trace": caller_trace,
            "new_functions_disclosed": len(new_nodes),
        }
        self.actions.append({"query": key, "result_counts": {"functions": len(node_ids), "edges": len(edges)}})
        return result

    def stats(self) -> dict[str, Any]:
        return {
            "queries": self.query_count,
            "functions_disclosed": len(self.disclosed),
            "max_queries": self.max_queries,
            "max_functions_disclosed": self.max_functions_disclosed,
            "actions": list(self.actions),
        }
