"""Conditional Clang Static Analyzer evidence adapter."""

from __future__ import annotations

import os
import json
import shlex
import hashlib
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .compile_security import validate_compile_arguments
from .normalizers import normalize_clang


@dataclass(frozen=True)
class ClangAnalyzerConfig:
    enabled: bool = False
    executable: str = "clang"
    timeout_seconds: float = 60.0
    compile_args: tuple[str, ...] = ()
    require_compile_commands: bool = False
    max_output_chars: int = 16_000


def deep_validation_reasons(finding: dict[str, Any]) -> list[str]:
    if finding.get("status") not in {"confirmed", "needs-review"}:
        return []
    reasons: list[str] = []
    severity = finding.get("severity")
    validation = finding.get("validation") or {}
    sink = finding.get("sink") or {}
    if severity in {"high", "critical"} and sink.get("reached"):
        reasons.append("high_risk_reached_sink")
    if validation.get("path_complete") is False and severity in {"high", "critical"}:
        reasons.append("path_incomplete")
    if finding.get("metadata", {}).get("conflicts"):
        reasons.append("conflicting_independent_evidence")
    if float(finding.get("uncertainty", 0.0)) >= 0.65 and severity in {"high", "critical"}:
        reasons.append("high_risk_high_uncertainty")
    return reasons


class ClangAnalyzerAdapter:
    name = "clang-static-analyzer"

    def __init__(self, config: ClangAnalyzerConfig) -> None:
        self.config = config

    def analysis_context_id(self, analysis_root: Path) -> str:
        root = analysis_root.resolve()
        database = root / "compile_commands.json"
        raw: Any = []
        if database.exists():
            try:
                database_bytes = database.read_bytes()
                raw = json.loads(database_bytes.decode("utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
                raw = {
                    "invalid_compile_context": type(error).__name__,
                    "sha256": hashlib.sha256(database_bytes).hexdigest()
                    if "database_bytes" in locals()
                    else None,
                }

        def sanitize(value: Any) -> Any:
            if isinstance(value, str):
                return value.replace(str(root), "$REPOSITORY_ROOT")
            if isinstance(value, list):
                return [sanitize(item) for item in value]
            if isinstance(value, dict):
                return {key: sanitize(item) for key, item in sorted(value.items())}
            return value

        executable = shutil.which(self.config.executable)
        compiler_version = "unavailable"
        if executable is not None:
            try:
                process = subprocess.run(
                    [executable, "--version"],
                    check=False,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    timeout=min(self.config.timeout_seconds, 10.0),
                )
                compiler_version = process.stdout.splitlines()[0][:300] if process.stdout else "unknown"
            except subprocess.TimeoutExpired:
                compiler_version = "version-timeout"
        payload = {
            "adapter_policy": "clang-deep-v2-location-overlap",
            "compile_commands": sanitize(raw),
            "compile_args": list(self.config.compile_args),
            "executable": self.config.executable,
            "compiler_version": compiler_version,
            "require_compile_commands": self.config.require_compile_commands,
        }
        return "clang-context-" + hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()[:16]

    def analyze(self, analysis_root: Path, finding: dict[str, Any]) -> dict[str, Any]:
        reasons = deep_validation_reasons(finding)
        base = {
            "backend": self.name,
            "status": "skipped",
            "trigger_reasons": reasons,
            "matched_diagnostics": 0,
            "diagnostic_ids": [],
            "elapsed_seconds": 0.0,
            "command_profile": "single-translation-unit-clang-analyze-v1",
        }
        if not self.config.enabled:
            return base | {"reason": "disabled"}
        if not reasons:
            return base | {"reason": "routing_policy_not_met"}
        executable = shutil.which(self.config.executable)
        if executable is None:
            return base | {"status": "unavailable", "reason": "clang_not_found"}
        root = analysis_root.resolve()
        relative_path = Path(str(finding["location"]["path"]))
        target = (root / relative_path).resolve()
        try:
            target.relative_to(root)
        except ValueError:
            return base | {"reason": "path_outside_analysis_root"}
        if target.suffix.lower() not in {".c", ".cc", ".cpp", ".cxx", ".c++"} or not target.is_file():
            return base | {"reason": "not_a_translation_unit"}
        try:
            compile_flags, compile_context, compile_cwd = _compile_flags(root, target)
        except (OSError, json.JSONDecodeError, ValueError) as error:
            return base | {"reason": "invalid_compile_context", "detail": str(error)[:500]}
        try:
            validate_compile_arguments([*compile_flags, *self.config.compile_args])
        except ValueError as error:
            return base | {"reason": "unsafe_compile_context", "detail": str(error)[:500]}
        if self.config.require_compile_commands and compile_context != "compile_commands":
            return base | {"reason": "no_compile_context"}
        command = [
            executable,
            "--analyze",
            "-Xanalyzer",
            "-analyzer-output=text",
            "-fno-color-diagnostics",
            *compile_flags,
            *self.config.compile_args,
            str(target),
        ]
        started = time.perf_counter()
        environment = os.environ.copy()
        environment["LC_ALL"] = "C"
        try:
            process = subprocess.run(
                command,
                cwd=compile_cwd,
                check=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self.config.timeout_seconds,
                env=environment,
            )
        except subprocess.TimeoutExpired:
            return base | {
                "status": "timeout",
                "reason": "clang_analyzer_timeout",
                "elapsed_seconds": round(time.perf_counter() - started, 4),
            }
        elapsed = round(time.perf_counter() - started, 4)
        diagnostic_text = (process.stderr or process.stdout)[: self.config.max_output_chars]
        findings, filtered = normalize_clang(diagnostic_text, root)
        candidate_locations = _finding_locations(finding)
        matching = [
            item
            for item in findings
            if item.get("kind") == finding.get("kind")
            and bool(candidate_locations & _finding_locations(item))
        ]
        if process.returncode != 0:
            return base | {
                "status": "tool_error",
                "reason": "clang_analyzer_nonzero_exit",
                "returncode": process.returncode,
                "filtered_diagnostics": filtered,
                "elapsed_seconds": elapsed,
                "compile_context": compile_context,
                "diagnostic_excerpt": diagnostic_text[:1_000],
            }
        return base | {
            "status": "completed",
            "reason": "independent_evidence_collected",
            "matched_diagnostics": len(matching),
            "diagnostic_ids": [item["id"] for item in matching],
            "normalized_diagnostics": matching,
            "filtered_diagnostics": filtered,
            "returncode": process.returncode,
            "elapsed_seconds": elapsed,
            "compile_context": compile_context,
        }


def _compile_flags(root: Path, target: Path) -> tuple[list[str], str, Path]:
    database = root / "compile_commands.json"
    if not database.exists():
        return [], "standalone-translation-unit", root
    records = json.loads(database.read_text(encoding="utf-8"))
    if not isinstance(records, list):
        raise ValueError("compile_commands.json root must be an array")
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("file"), str):
            continue
        directory = Path(record.get("directory") or root)
        file_path = Path(record["file"])
        if not file_path.is_absolute():
            file_path = directory / file_path
        if file_path.resolve() != target:
            continue
        raw = record.get("arguments")
        arguments = list(raw) if isinstance(raw, list) else shlex.split(str(record.get("command", "")))
        validate_compile_arguments(arguments[1:])
        flags: list[str] = []
        skip_next = False
        for index, argument in enumerate(arguments):
            if skip_next:
                skip_next = False
                continue
            if index == 0 or argument == record["file"] or Path(argument).name == target.name:
                continue
            if argument in {"-c", "-o", "--output"}:
                skip_next = argument in {"-o", "--output"}
                continue
            if argument.startswith("-o") or argument == "--analyze":
                continue
            flags.append(argument)
        return flags, "compile_commands", directory.resolve()
    return [], "compile-database-no-matching-entry", root


def _finding_locations(finding: dict[str, Any]) -> set[tuple[str, int]]:
    locations: list[dict[str, Any]] = []
    primary = finding.get("location")
    if isinstance(primary, dict):
        locations.append(primary)
    sink_location = (finding.get("sink") or {}).get("location")
    if isinstance(sink_location, dict):
        locations.append(sink_location)
    for step in finding.get("path", []):
        if isinstance(step, dict) and isinstance(step.get("location"), dict):
            locations.append(step["location"])
    for evidence in finding.get("evidence", []):
        if isinstance(evidence, dict):
            locations.extend(
                item for item in evidence.get("locations", []) if isinstance(item, dict)
            )
    return {
        (Path(str(item.get("path", ""))).as_posix(), int(item.get("line", 0)))
        for item in locations
        if item.get("path") and int(item.get("line", 0)) > 0
    }
