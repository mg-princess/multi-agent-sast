"""Deterministically coalesce repeated analyzer sites with one root cause."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from copy import deepcopy
from typing import Any


def coalesce_selected_candidate_families(
    findings: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return routed representatives and preserved coalesced members.

    The MVP only coalesces Cppcheck null-allocation diagnostics when the
    function, property, sink, causal message, and required conditions match.
    Other properties and producers keep their line-level identity.
    """

    grouped: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    passthrough: list[dict[str, Any]] = []
    for finding in findings:
        key = _family_key(finding)
        if key is None:
            passthrough.append(finding)
        else:
            grouped[key].append(finding)

    representatives = list(passthrough)
    coalesced: list[dict[str, Any]] = []
    for key in sorted(grouped, key=lambda value: json.dumps(value, sort_keys=True)):
        members = grouped[key]
        if len(members) == 1:
            representatives.append(members[0])
            continue
        ordered = sorted(
            members,
            key=lambda item: (
                -float(item["confidence"]),
                int(item["location"]["line"]),
                item["id"],
            ),
        )
        representative = deepcopy(ordered[0])
        family_id = "family-" + hashlib.sha256(
            json.dumps(key, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:16]
        member_context = [
            {
                "finding_id": item["id"],
                "location": deepcopy(item["location"]),
                "confidence": item["confidence"],
            }
            for item in sorted(
                members,
                key=lambda item: (
                    item["location"]["path"],
                    int(item["location"]["line"]),
                    item["id"],
                ),
            )
        ]
        representative["metadata"]["candidate_family"] = {
            "family_id": family_id,
            "policy": "cppcheck-null-root-cause-v1",
            "representative_id": representative["id"],
            "member_count": len(member_context),
            "members": member_context,
        }
        representatives.append(representative)
        for item in ordered[1:]:
            member = deepcopy(item)
            member["metadata"]["coalesced_into"] = {
                "family_id": family_id,
                "representative_id": representative["id"],
                "policy": "cppcheck-null-root-cause-v1",
            }
            coalesced.append(member)

    representatives.sort(
        key=lambda item: (
            item["location"]["path"],
            int(item["location"]["line"]),
            item["id"],
        )
    )
    coalesced.sort(
        key=lambda item: (
            item["location"]["path"],
            int(item["location"]["line"]),
            item["id"],
        )
    )
    return representatives, coalesced


def _family_key(finding: dict[str, Any]) -> tuple[Any, ...] | None:
    if finding.get("kind") != "null-dereference" or "cppcheck" not in finding.get(
        "origins", []
    ):
        return None
    location = finding.get("location") or {}
    function = location.get("function")
    if not isinstance(function, str) or not function:
        return None
    messages = sorted(
        str(evidence.get("message", "")).strip()
        for evidence in finding.get("evidence", [])
        if evidence.get("producer") == "cppcheck" and evidence.get("message")
    )
    if not messages:
        return None
    sink = finding.get("sink") or {}
    return (
        location.get("path"),
        function,
        finding["kind"],
        sink.get("symbol"),
        tuple(messages),
        tuple(finding.get("required_conditions", [])),
    )
