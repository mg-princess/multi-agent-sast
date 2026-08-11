"""Clang AST backed call-graph mapper with an explicit regex fallback.

This mapper intentionally records uncertainty instead of pretending indirect
calls, macro expansions, or failed translation units were resolved.
"""

from __future__ import annotations

import json
import hashlib
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any, Iterator

from .compile_security import UnsafeCompileArgument, validate_compile_arguments
from .graph import CallEdge, EntryPoint, FunctionNode, RepositoryGraph, _stable_id
from .repository import RepositoryMap


class ClangMapperError(RuntimeError):
    pass


class ClangASTMapper:
    def __init__(
        self,
        root: Path,
        *,
        clang: str = "clang",
        compile_commands: Path | None = None,
        timeout_seconds: float = 60.0,
        max_ast_bytes: int = 64 * 1024 * 1024,
        extra_compile_args: tuple[str, ...] = (),
    ) -> None:
        self.root = root.resolve()
        self.clang = clang
        self.compile_commands = compile_commands or self.root / "compile_commands.json"
        self.timeout_seconds = timeout_seconds
        self.max_ast_bytes = max_ast_bytes
        self.extra_compile_args = extra_compile_args

    def build(
        self,
        *,
        specification: dict[str, Any] | None = None,
        allow_regex_fallback: bool = True,
        allowed_paths: set[str] | frozenset[str] | None = None,
    ) -> RepositoryGraph:
        repository_map = RepositoryMap.build(self.root)
        graph = RepositoryGraph.from_repository_map(repository_map, specification=specification)
        executable = shutil.which(self.clang)
        if executable is None:
            if not allow_regex_fallback:
                raise ClangMapperError("clang executable was not found")
            graph.diagnostics.append({"kind": "clang-unavailable", "fallback": graph.mapper})
            return graph

        compile_db = self._load_compile_commands()
        compiler_version = self._compiler_version(executable)
        compile_context_sha256 = _compile_context_sha256(
            self.root, compile_db, compiler_version, self.extra_compile_args
        )
        graph.analysis_context_id = _stable_id(
            "context",
            {
                "repository": graph.repository_id,
                "compile_context_sha256": compile_context_sha256,
                "mapper": "clang-ast-json-v1",
            },
        )
        ast_calls: dict[str, list[dict[str, Any]]] = {}
        ast_value_facts: dict[str, list[dict[str, Any]]] = {}
        successful_files = 0
        failed_files = 0
        for relative_path in repository_map.files:
            if Path(relative_path).suffix.lower() not in {".c", ".cc", ".cpp", ".cxx", ".c++"}:
                continue
            if allowed_paths is not None and relative_path not in allowed_paths:
                continue
            source_path = (self.root / relative_path).resolve()
            compile_record = compile_db.get(str(source_path))
            command = self._ast_command(executable, source_path, compile_record)
            command_cwd = Path(compile_record.get("directory", self.root)).resolve() if compile_record else self.root
            try:
                process = subprocess.run(
                    command,
                    cwd=command_cwd,
                    check=False,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=self.timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                failed_files += 1
                graph.diagnostics.append({"kind": "clang-timeout", "path": relative_path})
                continue
            if process.returncode != 0:
                failed_files += 1
                graph.diagnostics.append(
                    {
                        "kind": "clang-parse-failed",
                        "path": relative_path,
                        "returncode": process.returncode,
                        "stderr": process.stderr.decode("utf-8", errors="replace")[:1_000],
                    }
                )
                continue
            if len(process.stdout) > self.max_ast_bytes:
                failed_files += 1
                graph.diagnostics.append({"kind": "clang-ast-too-large", "path": relative_path})
                continue
            try:
                ast = json.loads(process.stdout.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                failed_files += 1
                graph.diagnostics.append({"kind": "clang-invalid-json", "path": relative_path})
                continue
            successful_files += 1
            definitions: list[tuple[dict[str, Any], str, int, int]] = []
            source_text = source_path.read_text(encoding="utf-8", errors="replace")
            source_lines = source_text.splitlines(keepends=True)
            for function in _function_declarations(ast):
                name = function.get("name")
                if not isinstance(name, str) or not _has_body(function):
                    continue
                location_file = _location_file(function)
                if location_file is None and _has_included_from(function):
                    continue
                location_file = location_file or str(source_path)
                try:
                    normalized = Path(location_file).resolve().relative_to(self.root).as_posix()
                except ValueError:
                    continue
                if normalized != Path(relative_path).as_posix():
                    continue
                start_line, end_line = _line_range(function)
                definitions.append((function, normalized, start_line, end_line))

            local_decl_ids: dict[str, str] = {}
            function_nodes: dict[str, str] = {}
            for function, normalized, start_line, end_line in definitions:
                name = str(function["name"])
                existing = [
                    node
                    for node in graph.functions.values()
                    if node.path == normalized and node.symbol == name and node.start_line == start_line
                ]
                if not existing:
                    same_name = [
                        node for node in graph.functions.values() if node.path == normalized and node.symbol == name
                    ]
                    existing = same_name if len(same_name) == 1 else []
                if existing:
                    node = existing[0]
                    ast_signature = str((function.get("type") or {}).get("qualType") or node.signature)
                    if node.signature != ast_signature:
                        node = FunctionNode(
                            id=node.id,
                            path=node.path,
                            symbol=node.symbol,
                            start_line=node.start_line,
                            end_line=node.end_line,
                            signature=ast_signature,
                            body_hash=node.body_hash,
                            estimated_tokens=node.estimated_tokens,
                            parameters=_ast_parameters(function),
                        )
                        graph.functions[node.id] = node
                else:
                    body = "".join(source_lines[max(0, start_line - 1) : max(start_line, end_line)])
                    body_hash = hashlib.sha256(body.encode()).hexdigest()
                    signature = str((function.get("type") or {}).get("qualType") or name)
                    node_id = _stable_id(
                        "fn",
                        {
                            "repository": graph.repository_id,
                            "path": normalized,
                            "symbol": name,
                            "start": start_line,
                            "end": end_line,
                            "signature": signature,
                        },
                    )
                    node = FunctionNode(
                        id=node_id,
                        path=normalized,
                        symbol=name,
                        start_line=start_line,
                        end_line=end_line,
                        signature=signature,
                        body_hash=body_hash,
                        estimated_tokens=max(1, (len(body) + 3) // 4),
                        parameters=_ast_parameters(function),
                    )
                    graph.functions[node.id] = node
                    if function.get("kind") == "FunctionDecl" and function.get("storageClass") != "static":
                        ep_kind = "main" if name == "main" else "externally-visible-function"
                        graph.entry_points.append(
                            EntryPoint(
                                id=_stable_id("ep", {"function": node.id, "kind": ep_kind}),
                                function_id=node.id,
                                kind=ep_kind,
                                confidence=1.0 if name == "main" else 0.7,
                                evidence="clang AST external definition",
                            )
                        )
                ast_id = function.get("id")
                if isinstance(ast_id, str):
                    local_decl_ids[ast_id] = node.id
                function_nodes[str(function.get("id"))] = node.id

            for function, _, _, _ in definitions:
                caller_id = function_nodes[str(function.get("id"))]
                calls = list(
                    _calls_in_function(
                        function,
                        source_text=source_text,
                        path=relative_path,
                    )
                )
                for call in calls:
                    call["callee_id"] = local_decl_ids.get(call.get("decl_id"))
                ast_calls[caller_id] = calls
                ast_value_facts[caller_id] = _ast_value_facts(
                    function,
                    source_text=source_text,
                    path=relative_path,
                )

        if successful_files == 0:
            if not allow_regex_fallback:
                raise ClangMapperError("clang could not parse any translation unit")
            graph.diagnostics.append({"kind": "clang-no-successful-translation-units", "fallback": graph.mapper})
            return graph
        if failed_files and not allow_regex_fallback:
            raise ClangMapperError(
                f"clang failed to map {failed_files} translation unit(s) while strict AST mode was required"
            )

        graph.edges = self._replace_edges(graph, ast_calls)
        graph.value_facts.update(ast_value_facts)
        graph._resolve_indirect_parameter_calls()
        self._add_ast_callback_entry_points(graph)
        graph.critical_operations = []
        graph.entry_points = sorted(
            {item.id: item for item in graph.entry_points}.values(),
            key=lambda item: (item.function_id, item.kind),
        )
        graph.add_critical_operations_from_edges(specification or {})
        graph.mapper = "clang-ast-json-hybrid" if failed_files else "clang-ast-json"
        graph.diagnostics.append(
            {
                "kind": "clang-summary",
                "successful_translation_units": successful_files,
                "failed_translation_units": failed_files,
                "compile_commands": self.compile_commands.exists(),
                "compile_context_sha256": compile_context_sha256,
                "compiler_version": compiler_version,
            }
        )
        return graph

    def _add_ast_callback_entry_points(self, graph: RepositoryGraph) -> None:
        existing = {(item.function_id, item.kind) for item in graph.entry_points}
        by_symbol = {node.symbol: node.id for node in graph.functions.values()}
        for edge in graph.edges.values():
            if not _looks_like_registration(edge.callee_symbol):
                continue
            for argument in edge.arguments:
                symbol = argument.get("referenced_function")
                function_id = by_symbol.get(str(symbol)) if symbol else None
                if function_id is None or (function_id, "callback-handler") in existing:
                    continue
                existing.add((function_id, "callback-handler"))
                graph.entry_points.append(
                    EntryPoint(
                        id=_stable_id("ep", {"function": function_id, "kind": "callback-handler"}),
                        function_id=function_id,
                        kind="callback-handler",
                        confidence=0.9,
                        evidence=f"clang AST function argument to {edge.callee_symbol} at {edge.callsite}",
                    )
                )

    def _compiler_version(self, executable: str) -> str:
        process = subprocess.run(
            [executable, "--version"],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=min(self.timeout_seconds, 10.0),
        )
        return process.stdout.splitlines()[0][:300] if process.stdout else "unknown"

    def _load_compile_commands(self) -> dict[str, dict[str, Any]]:
        if not self.compile_commands.exists():
            return {}
        try:
            records = json.loads(self.compile_commands.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise ClangMapperError(f"invalid compile_commands.json: {error}") from error
        result: dict[str, dict[str, Any]] = {}
        for item in records:
            if not isinstance(item, dict) or not isinstance(item.get("file"), str):
                continue
            directory = Path(item.get("directory") or self.root)
            file_path = Path(item["file"])
            if not file_path.is_absolute():
                file_path = directory / file_path
            result[str(file_path.resolve())] = item
        return result

    def _ast_command(
        self, executable: str, source: Path, compile_record: dict[str, Any] | None
    ) -> list[str]:
        flags: list[str] = []
        if compile_record:
            raw = compile_record.get("arguments")
            arguments = list(raw) if isinstance(raw, list) else shlex.split(str(compile_record.get("command", "")))
            try:
                validate_compile_arguments(arguments[1:])
            except UnsafeCompileArgument as error:
                raise ClangMapperError(str(error)) from error
            skip_next = False
            for index, argument in enumerate(arguments):
                if skip_next:
                    skip_next = False
                    continue
                if index == 0 or argument == str(source) or argument.endswith(source.name):
                    continue
                if argument in {"-c", "-o", "--output"}:
                    skip_next = argument in {"-o", "--output"}
                    continue
                if argument.startswith("-o"):
                    continue
                flags.append(argument)
        try:
            validate_compile_arguments(self.extra_compile_args)
        except UnsafeCompileArgument as error:
            raise ClangMapperError(str(error)) from error
        return [
            executable,
            *flags,
            *self.extra_compile_args,
            "-Wno-everything",
            "-Xclang",
            "-ast-dump=json",
            "-fsyntax-only",
            str(source),
        ]

    def _replace_edges(
        self,
        graph: RepositoryGraph,
        ast_calls: dict[str, list[dict[str, Any]]],
    ) -> dict[str, CallEdge]:
        by_symbol: dict[str, list[str]] = {}
        by_signature: dict[tuple[str, str], list[str]] = {}
        for node in graph.functions.values():
            by_symbol.setdefault(node.symbol, []).append(node.id)
            by_signature.setdefault((node.symbol, node.signature), []).append(node.id)
        edges: dict[str, CallEdge] = {}
        for caller in graph.functions.values():
            calls = ast_calls.get(caller.id)
            if calls is None:
                for edge in graph.outgoing(caller.id):
                    edges[edge.id] = edge
                continue
            for ordinal, call in enumerate(calls):
                symbol = call["symbol"]
                targets = by_symbol.get(symbol, []) if symbol else []
                signature_targets = by_signature.get(
                    (symbol, call.get("decl_signature")), []
                ) if symbol and call.get("decl_signature") else []
                callee_id = (
                    call.get("callee_id")
                    or (signature_targets[0] if len(signature_targets) == 1 else None)
                    or (targets[0] if len(targets) == 1 else None)
                )
                indirect = call["kind"] == "indirect"
                kind = "macro-direct" if call["macro"] and callee_id else (
                    "direct" if callee_id and not indirect else (
                        "indirect" if indirect else "external"
                    )
                )
                reason = None
                if callee_id is None and indirect:
                    reason = "indirect-call"
                elif callee_id is None and targets:
                    reason = "ambiguous"
                edge_id = _stable_id(
                    "edge",
                    {"caller": caller.id, "callee": callee_id, "symbol": symbol or "<indirect>", "ordinal": ordinal},
                )
                edges[edge_id] = CallEdge(
                    id=edge_id,
                    caller_id=caller.id,
                    callee_id=callee_id,
                    callee_symbol=symbol or "<indirect>",
                    kind=kind,
                    confidence=0.99 if callee_id and not call["macro"] else (0.85 if callee_id else 0.3),
                    provenance="clang-ast-json",
                    unresolved_reason=reason,
                    callsite=call.get("callsite"),
                    arguments=tuple(call.get("arguments", ())),
                    parameter_bindings=_bind_ast_parameters(
                        graph.functions[callee_id].parameters if callee_id else (),
                        tuple(call.get("arguments", ())),
                    ),
                    macro=call.get("macro_context"),
                )
        return edges


def _walk(node: Any) -> Iterator[dict[str, Any]]:
    if not isinstance(node, dict):
        return
    yield node
    for child in node.get("inner", []):
        yield from _walk(child)


def _function_declarations(ast: dict[str, Any]) -> Iterator[dict[str, Any]]:
    for node in _walk(ast):
        if node.get("kind") in {"FunctionDecl", "CXXMethodDecl", "CXXConstructorDecl", "CXXDestructorDecl"}:
            yield node


def _has_body(function: dict[str, Any]) -> bool:
    return any(child.get("kind") == "CompoundStmt" for child in function.get("inner", []) if isinstance(child, dict))


def _location_file(node: dict[str, Any]) -> str | None:
    location = node.get("loc") or {}
    begin = (node.get("range") or {}).get("begin") or {}
    for candidate in (
        location,
        location.get("spellingLoc") or {},
        location.get("expansionLoc") or {},
        begin,
        begin.get("spellingLoc") or {},
        begin.get("expansionLoc") or {},
    ):
        value = candidate.get("file") if isinstance(candidate, dict) else None
        if isinstance(value, str):
            return value
    return None


def _has_included_from(node: dict[str, Any]) -> bool:
    location = node.get("loc") or {}
    begin = (node.get("range") or {}).get("begin") or {}
    candidates = [location, begin, location.get("spellingLoc") or {}, begin.get("spellingLoc") or {}]
    return any(isinstance(item, dict) and "includedFrom" in item for item in candidates)


def _line_range(node: dict[str, Any]) -> tuple[int, int]:
    location = node.get("loc") or {}
    range_value = node.get("range") or {}
    begin = range_value.get("begin") or {}
    end = range_value.get("end") or {}
    start_line = int(begin.get("line") or location.get("line") or 1)
    end_line = int(end.get("line") or start_line)
    return start_line, max(start_line, end_line)


def _calls_in_function(
    function: dict[str, Any], *, source_text: str = "", path: str = ""
) -> Iterator[dict[str, Any]]:
    for node in _walk(function):
        if node.get("kind") not in {"CallExpr", "CXXMemberCallExpr", "CXXOperatorCallExpr"}:
            continue
        children = [item for item in node.get("inner", []) if isinstance(item, dict)]
        referenced = None
        referenced_id = None
        referenced_signature = None
        indirect_symbol = None
        target_expression = children[0] if children else node
        for nested in _walk(target_expression):
            declaration = nested.get("referencedDecl")
            if isinstance(declaration, dict):
                if declaration.get("kind") in {"FunctionDecl", "CXXMethodDecl"}:
                    referenced = declaration.get("name")
                    referenced_id = declaration.get("id")
                    referenced_signature = (declaration.get("type") or {}).get("qualType")
                    break
                if referenced is None and declaration.get("kind") in {"VarDecl", "ParmVarDecl", "FieldDecl"}:
                    indirect_symbol = declaration.get("name") or indirect_symbol
        location = node.get("range", {}).get("begin", {})
        macro = "spellingLoc" in location and "expansionLoc" in location
        arguments: list[dict[str, Any]] = []
        for index, argument in enumerate(children[1:]):
            expression = _source_slice(argument, source_text)
            function_reference = None
            for nested in _walk(argument):
                declaration = nested.get("referencedDecl")
                if isinstance(declaration, dict) and declaration.get("kind") in {
                    "FunctionDecl", "CXXMethodDecl"
                }:
                    function_reference = declaration.get("name")
                    break
            arguments.append(
                {
                    "index": index,
                    "expression": expression,
                    "referenced_symbol": _single_identifier(expression) or None,
                    "referenced_function": function_reference,
                    "type": (argument.get("type") or {}).get("qualType"),
                    "provenance": "clang-ast-json",
                }
            )
        yield {
            "symbol": referenced or indirect_symbol,
            "decl_id": referenced_id,
            "decl_signature": referenced_signature,
            "kind": "direct" if referenced else "indirect",
            "macro": macro,
            "macro_context": _macro_context(location) if macro else None,
            "callsite": _ast_location(node, path, source_text),
            "arguments": arguments,
        }


def _ast_parameters(function: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    parameters: list[dict[str, Any]] = []
    for child in function.get("inner", []):
        if not isinstance(child, dict) or child.get("kind") != "ParmVarDecl":
            continue
        type_name = str((child.get("type") or {}).get("qualType") or "unknown")
        parameters.append(
            {
                "index": len(parameters),
                "name": child.get("name") or f"arg{len(parameters)}",
                "type": type_name,
                "capacity_elements": _array_capacity(type_name),
                "provenance": "clang-ast-json",
            }
        )
    return tuple(parameters)


def _bind_ast_parameters(
    parameters: tuple[dict[str, Any], ...], arguments: tuple[dict[str, Any], ...]
) -> tuple[dict[str, Any], ...]:
    result: list[dict[str, Any]] = []
    for argument in arguments:
        index = int(argument.get("index", -1))
        if not 0 <= index < len(parameters):
            continue
        parameter = parameters[index]
        result.append(
            {
                "index": index,
                "parameter": parameter.get("name"),
                "parameter_type": parameter.get("type"),
                "argument_expression": argument.get("expression"),
                "argument_symbol": argument.get("referenced_symbol"),
                "argument_type": argument.get("type"),
            }
        )
    return tuple(result)


def _ast_value_facts(
    function: dict[str, Any], *, source_text: str, path: str
) -> list[dict[str, Any]]:
    facts: list[dict[str, Any]] = []
    body_ids = {id(item) for child in function.get("inner", []) if isinstance(child, dict) for item in _walk(child)}
    for node in _walk(function):
        if id(node) not in body_ids or node.get("kind") not in {"ParmVarDecl", "VarDecl", "FieldDecl"}:
            continue
        symbol = node.get("name")
        if not isinstance(symbol, str):
            continue
        type_name = str((node.get("type") or {}).get("qualType") or "unknown")
        expression = _source_slice(node, source_text)
        fact = {
            "kind": "parameter-type" if node.get("kind") == "ParmVarDecl" else "declaration",
            "symbol": symbol,
            "type": type_name,
            "capacity_elements": _array_capacity(type_name),
            "expression": expression,
            **_ast_location(node, path, source_text),
            "provenance": "clang-ast-json",
        }
        allocation = next(
            (
                nested for nested in _walk(node)
                if nested.get("kind") == "CallExpr"
                and any(
                    isinstance(item.get("referencedDecl"), dict)
                    and item["referencedDecl"].get("name") in {"malloc", "calloc", "realloc"}
                    for item in _walk(nested)
                )
            ),
            None,
        )
        if allocation is not None:
            fact["allocation_expression"] = _source_slice(allocation, source_text)
        facts.append(fact)
    return facts


def _source_slice(node: dict[str, Any], source_text: str) -> str:
    range_value = node.get("range") or {}
    begin = range_value.get("begin") or {}
    end = range_value.get("end") or {}
    begin = begin.get("spellingLoc") or begin.get("expansionLoc") or begin
    end = end.get("spellingLoc") or end.get("expansionLoc") or end
    start = begin.get("offset")
    finish = end.get("offset")
    if not isinstance(start, int) or not isinstance(finish, int):
        return ""
    token_length = int(end.get("tokLen") or 1)
    return source_text[start : finish + token_length].strip()[:500]


def _ast_location(node: dict[str, Any], path: str, source_text: str = "") -> dict[str, Any]:
    range_value = node.get("range") or {}
    begin = range_value.get("begin") or node.get("loc") or {}
    effective = begin.get("expansionLoc") or begin.get("spellingLoc") or begin
    line = effective.get("line")
    column = effective.get("col")
    offset = effective.get("offset")
    if not isinstance(line, int) and isinstance(offset, int):
        line = source_text.count("\n", 0, offset) + 1
        previous_newline = source_text.rfind("\n", 0, offset)
        column = offset - previous_newline
    return {
        "path": path,
        "line": int(line or 1),
        "column": int(column or 1),
    }


def _macro_context(location: dict[str, Any]) -> dict[str, Any]:
    return {
        "spelling": {
            key: value for key, value in (location.get("spellingLoc") or {}).items()
            if key in {"file", "line", "col"}
        },
        "expansion": {
            key: value for key, value in (location.get("expansionLoc") or {}).items()
            if key in {"file", "line", "col"}
        },
    }


def _array_capacity(type_name: str) -> int | None:
    match = re.search(r"\[\s*(\d+)\s*\]", type_name)
    return int(match.group(1)) if match else None


def _single_identifier(expression: str) -> str:
    cleaned = expression.strip().lstrip("&*").strip()
    match = re.fullmatch(r"[A-Za-z_]\w*", cleaned)
    return match.group(0) if match else ""


def _looks_like_registration(symbol: str) -> bool:
    lowered = symbol.lower()
    return any(word in lowered for word in ("register", "callback", "handler", "set_", "add_"))


def _compile_context_sha256(
    root: Path,
    compile_db: dict[str, dict[str, Any]],
    compiler_version: str,
    extra_compile_args: tuple[str, ...] = (),
) -> str:
    root_text = str(root)

    def sanitize(value: Any) -> Any:
        if isinstance(value, str):
            return value.replace(root_text, "$REPOSITORY_ROOT")
        if isinstance(value, list):
            return [sanitize(item) for item in value]
        if isinstance(value, dict):
            return {key: sanitize(item) for key, item in sorted(value.items())}
        return value

    records = [sanitize(record) for _, record in sorted(compile_db.items())]
    payload = {
        "compiler_version": compiler_version,
        "compile_commands": records,
        "extra_compile_args": sanitize(list(extra_compile_args)),
        "mode": "compile-commands" if records else "standalone-translation-units",
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
