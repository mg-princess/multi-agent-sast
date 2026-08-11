"""Small rg-backed repository map and on-demand function summaries."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .schema import finalize_finding


_FUNCTION = re.compile(
    r"(?m)^[A-Za-z_][\w\s*]*?\b(?P<name>[A-Za-z_]\w*)\s*"
    r"\((?P<parameters>[^;{}]*)\)\s*\{"
)
_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof"}
_SOURCE_CALLS = {"fgets", "fread", "getenv", "read", "recv", "scanf"}
_SINK_CALLS = {"free", "memcpy", "printf", "sprintf", "strcpy", "system"}
_BARRIER_CALLS = {"snprintf", "strlcpy", "strncpy"}
_MODELED_LIBRARY_CALLS = {"calloc", "malloc", "realloc"}
_PROPERTY_NEEDLES = {
    "out-of-bounds-write": ("buffer[", "array["),
    "null-dereference": ("*value", "*pointer", "malloc(", "calloc(", "realloc("),
    "double-free": ("free(",),
    "unbounded-copy": ("strcpy(",),
    "uncontrolled-format-string": ("printf(",),
    "shell-command-injection": ("system(", "snprintf("),
}


@dataclass(frozen=True)
class FunctionRecord:
    path: str
    name: str
    start_line: int
    end_line: int
    signature: str
    parameters: tuple[str, ...]
    calls: tuple[str, ...]
    body: str
    body_hash: str

    @property
    def identity(self) -> str:
        return f"{self.path}:{self.name}:{self.body_hash}"


class RepositoryMap:
    """Map symbols without disclosing file bodies to downstream roles."""

    def __init__(
        self,
        root: Path,
        records: list[FunctionRecord],
        files: list[str],
        rg_command: list[str],
        repository_id: str,
    ) -> None:
        self.root = root.resolve()
        self.repository_id = repository_id
        self.records = records
        self.files = files
        self.rg_command = rg_command
        self._by_path: dict[str, list[FunctionRecord]] = {}
        self._by_name: dict[str, list[FunctionRecord]] = {}
        for record in records:
            self._by_path.setdefault(record.path, []).append(record)
            self._by_name.setdefault(record.name, []).append(record)

    @classmethod
    def build(cls, root: Path) -> "RepositoryMap":
        executable = shutil.which("rg")
        if executable is None:
            raise RuntimeError("rg is required for repository mapping")
        command = [
            "rg", "--files",
            "-g", "*.c", "-g", "*.cc", "-g", "*.cpp", "-g", "*.cxx", "-g", "*.c++",
            "-g", "*.h", "-g", "*.hh", "-g", "*.hpp", "-g", "*.hxx",
        ]
        process = subprocess.run(
            command,
            cwd=root,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if process.returncode not in {0, 1}:
            raise RuntimeError(f"rg repository mapping failed: {process.stderr.strip()}")
        files = sorted(line for line in process.stdout.splitlines() if line)
        records: list[FunctionRecord] = []
        manifest: list[dict[str, str]] = []
        for relative_path in files:
            file_path = root / relative_path
            content = file_path.read_bytes()
            manifest.append(
                {"path": Path(relative_path).as_posix(), "sha256": hashlib.sha256(content).hexdigest()}
            )
            records.extend(_parse_functions(file_path, relative_path))
        records.sort(key=lambda item: (item.path, item.start_line, item.name))
        repository_id = hashlib.sha256(
            json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()[:16]
        return cls(root, records, files, command, repository_id)

    def metadata(self) -> dict[str, Any]:
        return {
            "repository_id": self.repository_id,
            "root": str(self.root),
            "file_count": len(self.files),
            "function_count": len(self.records),
            "rg_command": self.rg_command,
            "functions": [
                {
                    "path": record.path,
                    "name": record.name,
                    "start_line": record.start_line,
                    "end_line": record.end_line,
                    "signature": record.signature,
                    "calls": list(record.calls),
                }
                for record in self.records
            ],
        }

    def function_at(self, path: str, line: int) -> FunctionRecord | None:
        for record in self._by_path.get(path, []):
            if record.start_line <= line <= record.end_line:
                return record
        return None

    def functions_named(self, symbol: str) -> list[FunctionRecord]:
        return list(self._by_name.get(symbol, []))

    def attach_functions(self, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        attached: list[dict[str, Any]] = []
        for finding in findings:
            location = finding["location"]
            record = self.function_at(location["path"], int(location["line"]))
            if record is not None:
                finding["location"]["function"] = record.name
                sink_location = (finding.get("sink") or {}).get("location")
                if isinstance(sink_location, dict):
                    sink_record = self.function_at(
                        sink_location.get("path", location["path"]),
                        int(sink_location.get("line", location["line"])),
                    )
                    if sink_record is not None:
                        sink_location["function"] = sink_record.name
            attached.append(finalize_finding(finding))
        return attached

    def summarize(
        self,
        record: FunctionRecord,
        *,
        tracked_value: str | None,
        property_name: str,
    ) -> dict[str, Any]:
        """Return structured facts and bounded evidence, never the complete file."""

        body_lines = record.body.splitlines()
        scored_offsets: list[tuple[int, int]] = []
        for offset, line in enumerate(body_lines):
            stripped = line.strip()
            score = _evidence_score(
                stripped,
                offset=offset,
                tracked_value=tracked_value,
                property_name=property_name,
            )
            if score:
                scored_offsets.append((score, offset))
        evidence_offsets = sorted(
            offset
            for _, offset in sorted(
                scored_offsets, key=lambda item: (-item[0], item[1])
            )[:12]
        )
        evidence_lines = [
            {"line": record.start_line + offset, "text": body_lines[offset].strip()}
            for offset in evidence_offsets
        ]
        context_offsets: set[int] = set()
        for offset in evidence_offsets:
            context_offsets.update(
                value
                for value in (offset - 1, offset, offset + 1)
                if 0 <= value < len(body_lines)
            )
        for left, right in zip(evidence_offsets, evidence_offsets[1:]):
            if right - left <= 8:
                context_offsets.update(range(left, right + 1))
        path_context_lines = [
            {"line": record.start_line + offset, "text": body_lines[offset].strip()}
            for offset in sorted(context_offsets)[:24]
            if body_lines[offset].strip()
        ]
        external_value_definitions = self._tracked_global_definition(record, tracked_value)

        calls = list(record.calls)
        sources = [{"symbol": call, "kind": "source-call"} for call in calls if call in _SOURCE_CALLS]
        sinks = [
            {"symbol": call, "kind": "sink-call", "reached": True}
            for call in calls
            if call in _SINK_CALLS
        ]
        barriers = [
            {"symbol": call, "kind": "bounded-api-candidate", "validated": False}
            for call in calls
            if call in _BARRIER_CALLS
        ]
        barriers.extend(
            {"line": record.start_line + offset, "kind": "condition", "text": line.strip()}
            for offset, line in enumerate(body_lines)
            if line.strip().startswith("if ") or line.strip().startswith("if(")
        )
        unresolved_edges = [
            {
                "callee": call,
                "tracked_value": tracked_value or "*",
                "tracked_argument_index": _tracked_value_argument_index(
                    record.body, call, tracked_value
                ),
            }
            for call in calls
            if call not in _SOURCE_CALLS | _SINK_CALLS | _BARRIER_CALLS | _MODELED_LIBRARY_CALLS
        ]
        summary = {
            "schema_version": "1.0.0",
            "function": {
                "path": record.path,
                "symbol": record.name,
                "start_line": record.start_line,
                "end_line": record.end_line,
                "signature": record.signature,
                "body_hash": record.body_hash,
            },
            "tracked_value": tracked_value or "*",
            "property": property_name,
            "inputs": list(record.parameters),
            "outputs": ["return-value"] if "return" in record.body else [],
            "tracked_effects": [
                line for line in evidence_lines if tracked_value and tracked_value in line["text"]
            ],
            "calls": calls,
            "sources": sources,
            "sinks": sinks,
            "barriers": barriers,
            "unresolved_edges": unresolved_edges,
            "evidence_lines": evidence_lines,
            "path_context_lines": path_context_lines,
            "external_value_definitions": external_value_definitions,
            "producer": "deterministic-repository-mapper",
            "disclosed_line_count": len(
                {
                    item["line"]
                    for item in [
                        *evidence_lines,
                        *path_context_lines,
                        *external_value_definitions,
                    ]
                }
            ),
        }
        summary["estimated_input_tokens"] = max(
            1,
            (len(json.dumps(summary, sort_keys=True, separators=(",", ":"))) + 3)
            // 4,
        )
        return summary

    def _tracked_global_definition(
        self, record: FunctionRecord, tracked_value: str | None
    ) -> list[dict[str, Any]]:
        """Disclose a bounded file-scope initializer for a tracked identifier."""

        if not tracked_value or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tracked_value):
            return []
        source = (self.root / record.path).read_text(
            encoding="utf-8", errors="replace"
        ).splitlines()
        definition = re.compile(
            rf"\b{re.escape(tracked_value)}\b\s*(?:\[[^]]*\])?\s*="
        )
        for offset, line in enumerate(source):
            line_number = offset + 1
            if record.start_line <= line_number <= record.end_line:
                continue
            if self.function_at(record.path, line_number) is not None:
                continue
            if not definition.search(line):
                continue
            disclosed: list[dict[str, Any]] = []
            for inner in range(offset, min(offset + 8, len(source))):
                text = source[inner].strip()
                if text:
                    disclosed.append({"line": inner + 1, "text": text})
                if ";" in source[inner]:
                    break
            return disclosed
        return []


def _parse_functions(path: Path, relative_path: str) -> list[FunctionRecord]:
    text = path.read_text(encoding="utf-8", errors="replace")
    records: list[FunctionRecord] = []
    for match in _FUNCTION.finditer(text):
        open_brace = match.end() - 1
        close_brace = _matching_brace(text, open_brace)
        if close_brace is None:
            continue
        body = text[match.start() : close_brace + 1]
        start_line = text.count("\n", 0, match.start()) + 1
        end_line = text.count("\n", 0, close_brace) + 1
        parameters = tuple(
            parameter.strip() for parameter in match.group("parameters").split(",") if parameter.strip() and parameter.strip() != "void"
        )
        calls = tuple(
            sorted(
                {
                    call
                    for call in _CALL.findall(body)
                    if call not in _KEYWORDS and call != match.group("name")
                }
            )
        )
        signature = body.split("{", 1)[0].strip()
        records.append(
            FunctionRecord(
                path=Path(relative_path).as_posix(),
                name=match.group("name"),
                start_line=start_line,
                end_line=end_line,
                signature=" ".join(signature.split()),
                parameters=parameters,
                calls=calls,
                body=body,
                body_hash=hashlib.sha256(body.encode()).hexdigest(),
            )
        )
    return records


def _matching_brace(text: str, opening: int) -> int | None:
    depth = 0
    for index in range(opening, len(text)):
        character = text[index]
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return index
    return None


def _tracked_value_argument_index(
    body: str, callee: str, tracked_value: str | None
) -> int | None:
    if not tracked_value:
        return None
    pattern = re.compile(rf"\b{re.escape(callee)}\s*\((?P<arguments>[^;{{}}]*)\)")
    for match in pattern.finditer(body):
        arguments = [item.strip() for item in match.group("arguments").split(",")]
        for index, argument in enumerate(arguments):
            if re.search(rf"\b{re.escape(tracked_value)}\b", argument):
                return index
    return None


def _evidence_score(
    line: str,
    *,
    offset: int,
    tracked_value: str | None,
    property_name: str,
) -> int:
    if not line:
        return 0
    score = 2 if offset == 0 else 0
    if any(needle in line for needle in _PROPERTY_NEEDLES.get(property_name, ())):
        score = max(score, 6)
    if tracked_value and re.search(rf"\b{re.escape(tracked_value)}\b", line):
        score = max(score, 5)
    if property_name == "unbounded-copy" and (
        re.search(r"\bchar\s+[A-Za-z_][A-Za-z0-9_]*\s*\[[^]]+\]", line)
        or "malloc(" in line
        or "sizeof(" in line
    ):
        score = max(score, 5)
    if line.startswith("if ") or line.startswith("if("):
        score = max(score, 4)
    if "return" in line:
        score = max(score, 1)
    return score
