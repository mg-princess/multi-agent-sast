"""Conditional validation boundary used by the executable MVP."""

from __future__ import annotations

from copy import deepcopy
from typing import Any


_DIRECT_DEFECTS = {"out-of-bounds-write", "null-dereference", "double-free"}
_INPUT_DEPENDENT = {"unbounded-copy", "uncontrolled-format-string", "shell-command-injection"}


class DeterministicFixtureValidator:
    """A transparent fixture-only stand-in for the future AI Path Validator."""

    backend = "deterministic-fixture-validator"
    mocked = True

    def validate(self, finding: dict[str, Any], summary: dict[str, Any]) -> dict[str, Any]:
        result = deepcopy(finding)
        kind = result["kind"]
        validated_barriers = [barrier for barrier in summary.get("barriers", []) if barrier.get("validated")]
        source = result.get("source") or {}

        if validated_barriers:
            verdict = "rejected"
            confidence = 0.9
            rationale = "A validated barrier blocks the required path."
        elif kind in _DIRECT_DEFECTS:
            verdict = "confirmed"
            confidence = max(float(result["confidence"]), 0.9)
            rationale = "The synthetic fixture contains a direct memory-state violation at the sink."
        elif kind in _INPUT_DEPENDENT and source.get("attacker_controlled"):
            verdict = "confirmed"
            confidence = max(float(result["confidence"]), 0.84)
            rationale = "The fixture hypothesis explicitly assumes attacker control and supplies a parameter-to-sink path with no validated barrier."
        else:
            verdict = "needs-review"
            confidence = min(float(result["confidence"]), 0.64)
            rationale = "Input control or a required source-to-sink edge remains unproven."

        result["status"] = verdict
        result["confidence"] = round(confidence, 4)
        result["uncertainty"] = round(1.0 - confidence, 4)
        result["validation"].update(
            {
                "backend": self.backend,
                "mocked": self.mocked,
                "verdict": verdict,
                "rationale": rationale,
                "checked_barriers": validated_barriers,
                "exploitability": (
                    "conditional-on-fixture-assumptions" if kind in _INPUT_DEPENDENT and verdict == "confirmed" else verdict
                ),
                "assumptions": result.get("metadata", {}).get("fixture_assumptions", []),
            }
        )
        result["metadata"]["validator_scope"] = "synthetic-fixtures-only"
        return result
