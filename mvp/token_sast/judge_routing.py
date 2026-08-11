"""Deterministic escalation policy for the optional AI Judge/Reporter."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class JudgeRoutingPolicy:
    """Escalate only findings that benefit from a second semantic opinion.

    The Path Validator remains the security verdict owner.  The Judge is used
    for unresolved, contradictory, or especially risky evidence rather than as
    a mandatory formatting pass over every validated finding.
    """

    mode: str = "conditional"
    high_uncertainty_threshold: float = 0.35

    def __post_init__(self) -> None:
        if self.mode not in {"always", "conditional", "risk-only"}:
            raise ValueError(
                "judge routing mode must be 'always', 'conditional', or 'risk-only'"
            )
        if not 0.0 <= self.high_uncertainty_threshold <= 1.0:
            raise ValueError("judge high uncertainty threshold must be between 0 and 1")

    def decide(self, finding: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "always":
            return {
                "route": True,
                "reasons": ["always_judge_baseline"],
                "mode": self.mode,
                "high_uncertainty_threshold": self.high_uncertainty_threshold,
            }

        reasons: list[str] = []
        validation = finding.get("validation", {})
        status = finding.get("status")
        severity = finding.get("severity")
        uncertainty = float(finding.get("uncertainty", 1.0))

        if status == "needs-review" and self.mode == "conditional":
            reasons.append("validator_needs_review")
        semantic_gate = validation.get("semantic_gate")
        if isinstance(semantic_gate, dict) and not semantic_gate.get("passed", True):
            reasons.append("validator_semantic_conflict")
        if validation.get("model_verdict") not in {None, validation.get("verdict")}:
            reasons.append("model_and_effective_verdict_disagree")
        if "conflicting_evidence" in validation.get("reasons", []):
            reasons.append("conflicting_evidence")
        if severity == "critical":
            reasons.append("critical_severity")
        elif severity == "high" and uncertainty >= self.high_uncertainty_threshold:
            reasons.append("high_severity_with_uncertainty")

        deep_validation = finding.get("metadata", {}).get("deep_validation", {})
        if (
            severity in {"critical", "high"}
            and isinstance(deep_validation, dict)
            and deep_validation.get("status") in {"tool_error", "invalid_compile_context", "lease_lost"}
        ):
            reasons.append("deep_validation_inconclusive")

        return {
            "route": bool(reasons),
            "reasons": list(dict.fromkeys(reasons)) or ["validator_result_sufficient"],
            "mode": self.mode,
            "high_uncertainty_threshold": self.high_uncertainty_threshold,
        }


def deterministic_judge_decision(finding: dict[str, Any], route: dict[str, Any]) -> dict[str, Any]:
    """Create an auditable non-AI reporting decision for a non-escalated item."""

    status = finding.get("status")
    disposition = (
        "drop"
        if status == "rejected"
        else "defer"
        if status == "needs-review"
        else "report"
    )
    return {
        "finding_id": finding["id"],
        "disposition": disposition,
        "severity": finding["severity"],
        "confidence": finding["confidence"],
        "summary": finding["title"],
        "rationale": (
            "The deterministic Judge routing policy preserved the Path Validator result; "
            + ", ".join(route["reasons"])
            + "."
        ),
    }
