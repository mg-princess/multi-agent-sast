"""Conditional Path Validator routing policy."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


_DANGEROUS_SINKS = {"array-write", "free", "pointer-dereference", "printf", "strcpy", "system"}


@dataclass(frozen=True)
class RoutingPolicy:
    high_uncertainty_threshold: float = 0.65

    def decide(self, finding: dict[str, Any]) -> dict[str, Any]:
        reasons: list[str] = []
        sink = finding.get("sink") or {}
        if sink.get("reached") and sink.get("symbol") in _DANGEROUS_SINKS:
            reasons.append("dangerous_sink_reached")
        if finding.get("metadata", {}).get("conflicts"):
            reasons.append("conflicting_evidence")
        if float(finding.get("uncertainty", 0.0)) >= self.high_uncertainty_threshold:
            reasons.append("high_uncertainty")
        return {
            "route": bool(reasons),
            "reasons": reasons or ["low_risk_static_evidence_only"],
            "high_uncertainty_threshold": self.high_uncertainty_threshold,
        }
