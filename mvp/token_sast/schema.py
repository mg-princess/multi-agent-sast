"""Common finding contract, canonicalization, and deterministic merging."""

from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from pathlib import Path
from typing import Any, Iterable


SCHEMA_VERSION = "1.0.0"

_KIND_ALIASES = {
    "arrayindexoutofbounds": "out-of-bounds-write",
    "out-of-bounds write": "out-of-bounds-write",
    "out-of-bounds-write": "out-of-bounds-write",
    "core.nulldereference": "null-dereference",
    "nullpointer": "null-dereference",
    "ctunullpointer": "null-dereference",
    "nullpointerarithmeticoutofmemory": "null-dereference",
    "nullpointeroutofmemory": "null-dereference",
    "nullpointeroutofresources": "null-dereference",
    "nullpointerredundantcheck": "null-dereference",
    "possible null dereference": "null-dereference",
    "null-dereference": "null-dereference",
    "doublefree": "double-free",
    "unix.malloc": "double-free",
    "repeated-free": "double-free",
    "double free": "double-free",
    "double-free": "double-free",
    "unbounded-strcpy": "unbounded-copy",
    "unbounded copy": "unbounded-copy",
    "unbounded-copy": "unbounded-copy",
    "uncontrolled-format-string": "uncontrolled-format-string",
    "uncontrolled format string": "uncontrolled-format-string",
    "shell-command": "shell-command-injection",
    "shell command injection candidate": "shell-command-injection",
    "shell-command-injection": "shell-command-injection",
}

_TITLES = {
    "out-of-bounds-write": "Out-of-bounds write",
    "null-dereference": "Possible null dereference",
    "double-free": "Double free",
    "unbounded-copy": "Unbounded copy",
    "uncontrolled-format-string": "Uncontrolled format string",
    "shell-command-injection": "Shell command injection candidate",
}

_SINK_SYMBOLS = {
    "out-of-bounds-write": "array-write",
    "null-dereference": "pointer-dereference",
    "double-free": "free",
    "unbounded-copy": "strcpy",
    "uncontrolled-format-string": "printf",
    "shell-command-injection": "system",
}

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_STATUSES = {"candidate", "confirmed", "rejected", "needs-review", "skipped"}
_LOCATION_FIELDS = {"path", "line", "column", "end_line", "end_column", "function"}


def canonical_kind(value: str) -> str | None:
    """Return a supported canonical security kind, or None for non-security output."""

    key = value.strip().lower()
    if key.startswith("sast-lab."):
        key = key.removeprefix("sast-lab.")
    if ".sast-lab." in key:
        key = key.rsplit(".sast-lab.", 1)[1]
    return _KIND_ALIASES.get(key)


def title_for(kind: str) -> str:
    return _TITLES.get(kind, kind.replace("-", " ").title())


def sink_for(kind: str, location: dict[str, Any]) -> dict[str, Any]:
    return {
        "symbol": _SINK_SYMBOLS.get(kind, kind),
        "reached": True,
        "location": deepcopy(location),
    }


def normalize_path(path: str, analysis_root: Path) -> str:
    candidate = Path(path)
    if candidate.is_absolute():
        try:
            candidate = candidate.resolve().relative_to(analysis_root.resolve())
        except ValueError:
            # Persisted tool output can outlive or move away from the absolute
            # workspace where it was produced. Recover the longest suffix that
            # still resolves inside the current analysis root before falling
            # back to the basename. This keeps fixture identities stable after
            # packaging without trusting arbitrary external paths.
            current_root = analysis_root.resolve()
            recovered = None
            for index in range(1, len(candidate.parts)):
                suffix = Path(*candidate.parts[index:])
                resolved = (current_root / suffix).resolve()
                try:
                    resolved.relative_to(current_root)
                except ValueError:
                    continue
                if resolved.exists():
                    recovered = suffix
                    break
            candidate = recovered or Path(candidate.name)
    normalized = candidate.as_posix()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def finding_fingerprint(finding: dict[str, Any]) -> str:
    location = finding["location"]
    sink = finding.get("sink") or {}
    identity = {
        "path": location["path"],
        "kind": finding["kind"],
        "function": location.get("function") or "?",
        "sink": sink.get("symbol") or "?",
        "line": int(location["line"]),
    }
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def finalize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Fill stable common fields and validate the minimum in-memory contract."""

    result = deepcopy(finding)
    result["schema_version"] = SCHEMA_VERSION
    result["kind"] = canonical_kind(result["kind"]) or result["kind"]
    result.setdefault("title", title_for(result["kind"]))
    result.setdefault("severity", "medium")
    result.setdefault("confidence", 0.5)
    result.setdefault("status", "candidate")
    result.setdefault("source", None)
    result.setdefault("sink", sink_for(result["kind"], result["location"]))
    result.setdefault("path", [])
    result.setdefault("barriers", [])
    result.setdefault("required_conditions", [])
    result.setdefault("evidence", [])
    result.setdefault("origins", [])
    result.setdefault("uncertainty", round(1.0 - float(result["confidence"]), 4))
    result.setdefault("validation", {"backend": None, "route": False, "reasons": []})
    result.setdefault("metadata", {})
    fingerprint = finding_fingerprint(result)
    result["fingerprint"] = fingerprint
    result["id"] = f"SAST-{fingerprint[:12].upper()}"
    validate_finding(result)
    return result


def validate_finding(finding: dict[str, Any]) -> None:
    required = {
        "schema_version",
        "id",
        "fingerprint",
        "kind",
        "title",
        "severity",
        "confidence",
        "status",
        "location",
        "source",
        "sink",
        "path",
        "barriers",
        "required_conditions",
        "evidence",
        "origins",
        "uncertainty",
        "validation",
        "metadata",
    }
    missing = sorted(required - finding.keys())
    if missing:
        raise ValueError(f"finding missing required keys: {', '.join(missing)}")
    unexpected = sorted(finding.keys() - required)
    if unexpected:
        raise ValueError(f"finding has unexpected keys: {', '.join(unexpected)}")
    location = finding["location"]
    if not isinstance(location, dict):
        raise ValueError("finding.location must be an object")
    unexpected_location = sorted(location.keys() - _LOCATION_FIELDS)
    if unexpected_location:
        raise ValueError(f"location has unexpected keys: {', '.join(unexpected_location)}")
    if not isinstance(location.get("path"), str) or not location["path"]:
        raise ValueError("finding.location.path must be a non-empty string")
    if isinstance(location.get("line"), bool) or not isinstance(location.get("line"), int) or location["line"] < 1:
        raise ValueError("finding.location requires a path and positive line")
    for key in ("column", "end_line", "end_column"):
        if key in location and (
            isinstance(location[key], bool) or not isinstance(location[key], int) or location[key] < 1
        ):
            raise ValueError(f"location.{key} must be a positive integer")
    if "function" in location and not isinstance(location["function"], str):
        raise ValueError("location.function must be a string")
    if not isinstance(finding["severity"], str) or finding["severity"] not in _SEVERITY_RANK:
        raise ValueError(f"unsupported severity: {finding['severity']}")
    if not isinstance(finding["status"], str) or finding["status"] not in _STATUSES:
        raise ValueError(f"unsupported status: {finding['status']}")
    if finding["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"unsupported schema version: {finding['schema_version']}")
    if not isinstance(finding["id"], str) or re.fullmatch(r"SAST-[A-F0-9]{12}", finding["id"]) is None:
        raise ValueError("id must match SAST-[A-F0-9]{12}")
    if not isinstance(finding["fingerprint"], str) or re.fullmatch(r"[a-f0-9]{64}", finding["fingerprint"]) is None:
        raise ValueError("fingerprint must be a lowercase SHA-256 hex string")
    if not isinstance(finding["kind"], str) or not finding["kind"]:
        raise ValueError("kind must be a non-empty string")
    if not isinstance(finding["title"], str) or not finding["title"]:
        raise ValueError("title must be a non-empty string")
    if isinstance(finding["confidence"], bool) or not isinstance(finding["confidence"], (int, float)):
        raise ValueError("confidence must be numeric")
    if not 0.0 <= float(finding["confidence"]) <= 1.0:
        raise ValueError("confidence must be between 0 and 1")
    if isinstance(finding["uncertainty"], bool) or not isinstance(finding["uncertainty"], (int, float)):
        raise ValueError("uncertainty must be numeric")
    if not 0.0 <= float(finding["uncertainty"]) <= 1.0:
        raise ValueError("uncertainty must be between 0 and 1")
    for key in ("path", "barriers", "required_conditions", "evidence", "origins"):
        if not isinstance(finding[key], list):
            raise ValueError(f"{key} must be a list")
    if not all(isinstance(item, dict) for item in finding["path"]):
        raise ValueError("path entries must be objects")
    if not all(isinstance(item, dict) for item in finding["barriers"]):
        raise ValueError("barrier entries must be objects")
    if not all(isinstance(item, str) for item in finding["required_conditions"]):
        raise ValueError("required_conditions entries must be strings")
    if not all(isinstance(item, dict) for item in finding["evidence"]):
        raise ValueError("evidence entries must be objects")
    if not all(isinstance(item, str) for item in finding["origins"]):
        raise ValueError("origins entries must be strings")
    if finding["source"] is not None and not isinstance(finding["source"], dict):
        raise ValueError("source must be an object or null")
    if finding["sink"] is not None and not isinstance(finding["sink"], dict):
        raise ValueError("sink must be an object or null")
    validation = finding["validation"]
    if not isinstance(validation, dict) or not {"backend", "route", "reasons"}.issubset(validation):
        raise ValueError("validation requires backend, route, and reasons")
    if validation["backend"] is not None and not isinstance(validation["backend"], str):
        raise ValueError("validation.backend must be a string or null")
    if not isinstance(validation["route"], bool):
        raise ValueError("validation.route must be boolean")
    if not isinstance(validation["reasons"], list) or not all(
        isinstance(item, str) for item in validation["reasons"]
    ):
        raise ValueError("validation.reasons must be a list of strings")
    if not isinstance(finding["metadata"], dict):
        raise ValueError("metadata must be an object")


def _merge_unique(left: Iterable[Any], right: Iterable[Any]) -> list[Any]:
    merged: list[Any] = []
    seen: set[str] = set()
    for item in [*left, *right]:
        marker = json.dumps(item, sort_keys=True, separators=(",", ":"))
        if marker not in seen:
            seen.add(marker)
            merged.append(deepcopy(item))
    return merged


def merge_findings(findings: Iterable[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Merge independent candidates by stable fingerprint before any exploration."""

    by_fingerprint: dict[str, dict[str, Any]] = {}
    duplicate_count = 0
    for raw in findings:
        candidate = finalize_finding(raw)
        fingerprint = candidate["fingerprint"]
        if fingerprint not in by_fingerprint:
            by_fingerprint[fingerprint] = candidate
            continue

        duplicate_count += 1
        current = by_fingerprint[fingerprint]
        if current["severity"] != candidate["severity"]:
            conflicts = current["metadata"].setdefault("conflicts", [])
            conflicts.append(
                {
                    "field": "severity",
                    "values": sorted({current["severity"], candidate["severity"]}),
                }
            )
        if _SEVERITY_RANK[candidate["severity"]] > _SEVERITY_RANK[current["severity"]]:
            current["severity"] = candidate["severity"]
        current["confidence"] = max(float(current["confidence"]), float(candidate["confidence"]))
        current["uncertainty"] = min(float(current["uncertainty"]), float(candidate["uncertainty"]))
        current["origins"] = _merge_unique(current["origins"], candidate["origins"])
        current["evidence"] = _merge_unique(current["evidence"], candidate["evidence"])
        current["path"] = _merge_unique(current.get("path", []), candidate.get("path", []))
        current["barriers"] = _merge_unique(current.get("barriers", []), candidate.get("barriers", []))
        current["required_conditions"] = _merge_unique(
            current.get("required_conditions", []), candidate.get("required_conditions", [])
        )
        current_assumptions = current["metadata"].get("fixture_assumptions", [])
        candidate_assumptions = candidate["metadata"].get("fixture_assumptions", [])
        if current_assumptions or candidate_assumptions:
            current["metadata"]["fixture_assumptions"] = _merge_unique(
                current_assumptions, candidate_assumptions
            )
        if current.get("source") is None and candidate.get("source") is not None:
            current["source"] = deepcopy(candidate["source"])
        current["metadata"]["independent_origin_count"] = len(current["origins"])

    merged = list(by_fingerprint.values())
    for finding in merged:
        finding["metadata"].setdefault("independent_origin_count", len(finding["origins"]))
        validate_finding(finding)
    return sorted(merged, key=lambda item: item["fingerprint"]), duplicate_count
