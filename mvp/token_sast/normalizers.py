"""Normalize independent tool and AI outputs into the common finding contract."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .schema import canonical_kind, finalize_finding, normalize_path, sink_for, title_for


_CLANG_DIAGNOSTIC = re.compile(
    r"^(?P<path>.+?):(?P<line>\d+):(?P<column>\d+): "
    r"(?P<level>warning|note): (?P<message>.+?)(?: \[(?P<rule>[^]]+)\])?$"
)
_C_STRING_LITERAL = re.compile(r'^\s*(?:u8|u|U|L)?"')

_REQUIRED_CONDITIONS = {
    "out-of-bounds-write": ["the indexed write is executed"],
    "null-dereference": ["the pointer remains null on the dereference path"],
    "double-free": ["the same allocation is released twice without reassignment"],
    "unbounded-copy": ["the source exceeds the destination capacity"],
    "uncontrolled-format-string": ["the format value is controlled by an external caller"],
    "shell-command-injection": ["external input reaches the shell without quoting or validation"],
}


def _location(path: str, line: int, column: int | None, root: Path) -> dict[str, Any]:
    result: dict[str, Any] = {"path": normalize_path(path, root), "line": int(line)}
    if column is not None and int(column) > 0:
        result["column"] = int(column)
    return result


def _severity(kind: str, producer_severity: str) -> str:
    if kind in {"out-of-bounds-write", "double-free", "unbounded-copy", "uncontrolled-format-string"}:
        return "high"
    if kind == "shell-command-injection":
        return "high"
    if producer_severity.lower() in {"error", "critical"}:
        return "high"
    if producer_severity.lower() == "warning":
        return "medium"
    return "low"


def _base_finding(
    *,
    kind: str,
    producer: str,
    rule_id: str,
    message: str,
    location: dict[str, Any],
    evidence_locations: list[dict[str, Any]],
    producer_severity: str,
    confidence: float,
) -> dict[str, Any]:
    ordered_path = [
        {"step": index + 1, "location": item}
        for index, item in enumerate(
            sorted(
                evidence_locations,
                key=lambda value: (value["path"], int(value["line"]), int(value.get("column", 0))),
            )
        )
    ]
    return finalize_finding(
        {
            "kind": kind,
            "title": title_for(kind),
            "severity": _severity(kind, producer_severity),
            "confidence": confidence,
            "location": location,
            "sink": sink_for(kind, location),
            "path": ordered_path,
            "required_conditions": _REQUIRED_CONDITIONS.get(kind, []),
            "evidence": [
                {
                    "producer": producer,
                    "rule_id": rule_id,
                    "message": message,
                    "locations": evidence_locations,
                }
            ],
            "origins": [producer],
            "metadata": {"producer_severity": producer_severity},
        }
    )


def normalize_cppcheck(xml_text: str, analysis_root: Path) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    filtered = 0
    if not xml_text.strip():
        return findings, filtered
    root = ET.fromstring(xml_text)
    for error in root.findall("./errors/error"):
        rule_id = error.attrib.get("id", "unknown")
        kind = canonical_kind(rule_id)
        if kind is None:
            filtered += 1
            continue
        locations = []
        trace = []
        for item in error.findall("location"):
            if not item.attrib.get("file") or not item.attrib.get("line"):
                continue
            normalized_location = _location(
                item.attrib["file"],
                int(item.attrib["line"]),
                int(item.attrib["column"]) if item.attrib.get("column") else None,
                analysis_root,
            )
            locations.append(normalized_location)
            trace.append({"location": normalized_location, "message": item.attrib.get("info", "")})
        if not locations:
            filtered += 1
            continue
        finding = _base_finding(
                kind=kind,
                producer="cppcheck",
                rule_id=rule_id,
                message=error.attrib.get("verbose") or error.attrib.get("msg", rule_id),
                location=locations[0],
                evidence_locations=locations,
                producer_severity=error.attrib.get("severity", "warning"),
                confidence=0.86 if error.attrib.get("severity") == "error" else 0.72,
            )
        finding["evidence"][0]["trace"] = trace
        symbol = error.findtext("symbol")
        if kind == "null-dereference" and locations:
            finding["source"] = {
                "symbol": symbol or "pointer",
                "kind": "null-state",
                "external": False,
                "location": locations[-1],
            }
        elif kind == "double-free" and len(locations) > 1:
            finding["source"] = {
                "symbol": symbol or "allocation",
                "kind": "prior-release",
                "external": False,
                "location": locations[1],
            }
        findings.append(finalize_finding(finding))
    return findings, filtered


def normalize_clang(text: str, analysis_root: Path) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    filtered = 0
    current: dict[str, Any] | None = None
    for line in text.splitlines():
        match = _CLANG_DIAGNOSTIC.match(line)
        if match is None:
            continue
        fields = match.groupdict()
        location = _location(
            fields["path"], int(fields["line"]), int(fields["column"]), analysis_root
        )
        if fields["level"] == "warning":
            if current is not None:
                findings.append(current)
            rule_id = fields.get("rule") or fields["message"]
            kind = canonical_kind(rule_id)
            if kind is None:
                filtered += 1
                current = None
                continue
            current = _base_finding(
                kind=kind,
                producer="clang-analyzer",
                rule_id=rule_id,
                message=fields["message"],
                location=location,
                evidence_locations=[location],
                producer_severity="warning",
                confidence=0.84,
            )
        elif current is not None:
            current["evidence"][0]["locations"].append(location)
            current["evidence"][0].setdefault("trace", []).append(
                {"location": location, "message": fields["message"]}
            )
    if current is not None:
        findings.append(current)
    return findings, filtered


def normalize_semgrep(payload: dict[str, Any], analysis_root: Path) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    filtered = 0
    for result in payload.get("results", []):
        raw_rule_id = str(result.get("check_id", "unknown"))
        kind = canonical_kind(raw_rule_id)
        if kind is None:
            filtered += 1
            continue
        start = result.get("start", {})
        end = result.get("end", {})
        start_location = _location(
            str(result.get("path", "unknown")),
            int(start.get("line", 1)),
            int(start.get("col", 1)),
            analysis_root,
        )
        end_location = _location(
            str(result.get("path", "unknown")),
            int(end.get("line", start.get("line", 1))),
            int(end.get("col", start.get("col", 1))),
            analysis_root,
        )
        source_text = _bounded_source_text(
            analysis_root,
            start_location["path"],
            int(start_location["line"]),
            int(end_location["line"]),
        )
        extra = result.get("extra", {})
        rule_metadata = extra.get("metadata", {})
        rule_id = (
            str(rule_metadata.get("canonical_rule_id", raw_rule_id))
            if rule_metadata.get("ai_generated_static_rule") is True
            else raw_rule_id
        )
        generated_wrapper = (
            str(rule_metadata.get("wrapper_symbol", ""))
            if rule_metadata.get("ai_generated_static_rule") is True
            else ""
        )
        expected_symbol = generated_wrapper or (
            "strcpy" if kind == "unbounded-copy" else "printf"
        )
        call = re.search(
            rf"\b{re.escape(expected_symbol)}\s*\(\s*(?P<first>[^,)]*)"
            rf"(?:,\s*(?P<second>[^,)]*))?",
            source_text,
        )
        if (
            kind == "uncontrolled-format-string"
            and call is not None
            and _C_STRING_LITERAL.match(call.group("first") or "")
        ):
            # Defense in depth for old or externally supplied Semgrep output:
            # a literal first argument cannot be attacker-controlled format data.
            filtered += 1
            continue
        primary = end_location if kind == "double-free" else start_location
        finding = _base_finding(
                kind=kind,
                producer="semgrep-ce",
                rule_id=rule_id,
                message=str(extra.get("message", rule_id)),
                location=primary,
                evidence_locations=[start_location, end_location],
                producer_severity=str(extra.get("severity", "WARNING")),
                confidence=0.68,
            )
        if generated_wrapper:
            finding["origins"] = [
                "ai-generated-taint-rule"
                if rule_metadata.get("rule_mode") == "taint"
                else "ai-generated-static-rule"
            ]
            finding["sink"] = {
                "symbol": generated_wrapper,
                "wrapped_symbol": str(rule_metadata.get("wrapped_sink_symbol", "")),
                "reached": True,
                "location": dict(primary),
            }
            finding["metadata"]["security_model"] = {
                "generated_rule": True,
                "rule_mode": rule_metadata.get("rule_mode", "wrapper-call-shape"),
                "model_version": rule_metadata.get("security_model_version"),
                "tracked_argument_indices": list(
                    rule_metadata.get("tracked_argument_indices", [])
                ),
                "variadic_start_index": rule_metadata.get("variadic_start_index"),
                "argument_authority": rule_metadata.get("argument_authority"),
                "wrapped_sink_symbol": rule_metadata.get("wrapped_sink_symbol"),
            }
        if call is not None:
            first = (call.group("first") or "").strip()
            second = (call.group("second") or "").strip()
            tracked = second if kind == "unbounded-copy" else first
            finding["metadata"]["call_arguments"] = {
                "first": first,
                "second": second or None,
            }
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tracked):
                # This is a tracked expression, not a trust decision. Explorer
                # and Validator determine whether it is externally controlled.
                finding["metadata"]["tracked_value"] = tracked
        findings.append(finalize_finding(finding))
    return findings, filtered


def _bounded_source_text(root: Path, relative_path: str, start: int, end: int) -> str:
    """Read only the scanner-reported span and never escape the analysis root."""

    candidate = (root / relative_path).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        return ""
    if not candidate.is_file():
        return ""
    lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
    bounded_end = min(max(start, end), start + 12, len(lines))
    return "\n".join(lines[max(0, start - 1) : bounded_end])


def normalize_ai_candidates(payload: dict[str, Any], analysis_root: Path) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    filtered = 0
    for raw in payload.get("findings", []):
        kind = canonical_kind(str(raw.get("kind", "")))
        location = raw.get("location")
        if kind is None or not isinstance(location, dict):
            filtered += 1
            continue
        candidate = dict(raw)
        candidate["kind"] = kind
        candidate["location"] = dict(location)
        candidate["location"]["path"] = normalize_path(str(location["path"]), analysis_root)
        if candidate.get("sink") and candidate["sink"].get("location"):
            candidate["sink"] = dict(candidate["sink"])
            candidate["sink"]["location"] = dict(candidate["sink"]["location"])
            candidate["sink"]["location"]["path"] = normalize_path(
                str(candidate["sink"]["location"]["path"]), analysis_root
            )
        candidate.setdefault("origins", ["ai-candidate"])
        candidate.setdefault(
            "evidence",
            [
                {
                    "producer": "ai-candidate",
                    "rule_id": "semantic-hypothesis",
                    "message": candidate.get("title", title_for(kind)),
                    "locations": [candidate["location"]],
                }
            ],
        )
        findings.append(finalize_finding(candidate))
    return findings, filtered


def load_candidates(
    raw_results_path: Path,
    semgrep_results_path: Path,
    ai_candidates_path: Path | None,
    analysis_root: Path,
    *,
    include_initial_clang: bool = True,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    raw_payload = json.loads(raw_results_path.read_text(encoding="utf-8"))
    semgrep_payload = json.loads(semgrep_results_path.read_text(encoding="utf-8"))
    tool_records = {record.get("tool"): record for record in raw_payload.get("results", [])}

    cpp_record = tool_records.get("cppcheck", {})
    clang_record = tool_records.get("clang-static-analyzer", {})
    cpp_findings, cpp_filtered = normalize_cppcheck(str(cpp_record.get("stderr", "")), analysis_root)
    if include_initial_clang:
        clang_findings, clang_filtered = normalize_clang(
            str(clang_record.get("stderr", "")), analysis_root
        )
    else:
        clang_findings, clang_filtered = [], 0
    semgrep_findings, semgrep_filtered = normalize_semgrep(semgrep_payload, analysis_root)

    ai_findings: list[dict[str, Any]] = []
    ai_filtered = 0
    if ai_candidates_path is not None and ai_candidates_path.exists():
        ai_payload = json.loads(ai_candidates_path.read_text(encoding="utf-8"))
        ai_findings, ai_filtered = normalize_ai_candidates(ai_payload, analysis_root)

    findings = [*cpp_findings, *clang_findings, *semgrep_findings, *ai_findings]
    stats = {
        "raw_candidates": len(findings) + cpp_filtered + clang_filtered + semgrep_filtered + ai_filtered,
        "normalized_candidates": len(findings),
        "filtered_non_security": cpp_filtered + clang_filtered + semgrep_filtered + ai_filtered,
        "by_origin": {
            "cppcheck": len(cpp_findings),
            "clang-analyzer": len(clang_findings),
            "semgrep-ce": len(semgrep_findings),
            "ai-candidate": len(ai_findings),
        },
        "tools": {
            "cppcheck": {
                "status": cpp_record.get("status", "missing"),
                "elapsed_seconds": cpp_record.get("elapsed_seconds"),
            },
            "clang-analyzer": {
                "status": clang_record.get("status", "missing"),
                "elapsed_seconds": clang_record.get("elapsed_seconds"),
                "optional": True,
                "candidate_input_enabled": include_initial_clang,
                "mode": "stored-candidate-evidence" if include_initial_clang else "dynamic-deep-validation-only",
            },
            "semgrep-ce": {
                "status": "completed" if "results" in semgrep_payload else "missing",
                "elapsed_seconds": semgrep_payload.get("time", {}).get("profiling_times", {}).get("total_time"),
            },
        },
    }
    return findings, stats


def semgrep_successful_paths(
    semgrep_results_path: Path, analysis_root: Path
) -> frozenset[str]:
    """Return scanner-reported paths without parse or execution errors."""

    payload = json.loads(semgrep_results_path.read_text(encoding="utf-8"))
    scanned = {
        normalize_path(str(path), analysis_root)
        for path in (payload.get("paths", {}) or {}).get("scanned", [])
    }
    failed = {
        normalize_path(str(error.get("path")), analysis_root)
        for error in payload.get("errors", [])
        if isinstance(error, dict) and error.get("path")
    }
    if payload.get("skipped_rules"):
        return frozenset()
    return frozenset(scanned - failed)
