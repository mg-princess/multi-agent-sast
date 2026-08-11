from __future__ import annotations

import unittest

from token_sast.judge_routing import JudgeRoutingPolicy, deterministic_judge_decision
from token_sast.schema import finalize_finding


class JudgeRoutingTests(unittest.TestCase):
    def finding(
        self,
        *,
        severity: str = "high",
        confidence: float = 0.95,
        status: str = "confirmed",
    ) -> dict[str, object]:
        finding = finalize_finding(
            {
                "kind": "out-of-bounds-write",
                "severity": severity,
                "confidence": confidence,
                "location": {"path": "fixture.c", "line": 3},
            }
        )
        finding["status"] = status
        finding["uncertainty"] = round(1.0 - confidence, 4)
        finding["validation"].update(
            {
                "verdict": status,
                "model_verdict": status,
                "semantic_gate": {"passed": True, "reasons": []},
                "reasons": ["dangerous_sink_reached"],
            }
        )
        return finding

    def test_confident_high_finding_uses_deterministic_reporter(self) -> None:
        finding = self.finding()
        route = JudgeRoutingPolicy().decide(finding)
        self.assertFalse(route["route"])
        self.assertEqual(route["reasons"], ["validator_result_sufficient"])
        self.assertEqual(deterministic_judge_decision(finding, route)["disposition"], "report")

    def test_unresolved_or_critical_finding_routes_to_ai_judge(self) -> None:
        unresolved = self.finding(confidence=0.49, status="needs-review")
        self.assertTrue(JudgeRoutingPolicy().decide(unresolved)["route"])
        critical = self.finding(severity="critical", confidence=0.99)
        self.assertIn("critical_severity", JudgeRoutingPolicy().decide(critical)["reasons"])

    def test_risk_only_defers_plain_needs_review_without_ai_judge(self) -> None:
        finding = self.finding(severity="medium", confidence=0.49, status="needs-review")
        route = JudgeRoutingPolicy(mode="risk-only").decide(finding)
        self.assertFalse(route["route"])
        self.assertEqual(route["reasons"], ["validator_result_sufficient"])
        self.assertEqual(deterministic_judge_decision(finding, route)["disposition"], "defer")

    def test_risk_only_still_escalates_semantic_conflict(self) -> None:
        finding = self.finding(severity="medium", confidence=0.49, status="needs-review")
        finding["validation"]["semantic_gate"] = {
            "passed": False,
            "reasons": ["path_incomplete"],
        }
        route = JudgeRoutingPolicy(mode="risk-only").decide(finding)
        self.assertTrue(route["route"])
        self.assertIn("validator_semantic_conflict", route["reasons"])

    def test_rejected_finding_is_deterministically_dropped(self) -> None:
        finding = self.finding(severity="medium", status="rejected")
        route = JudgeRoutingPolicy().decide(finding)
        self.assertFalse(route["route"])
        self.assertEqual(deterministic_judge_decision(finding, route)["disposition"], "drop")

    def test_always_mode_reproduces_baseline_escalation(self) -> None:
        route = JudgeRoutingPolicy(mode="always").decide(self.finding(severity="low"))
        self.assertTrue(route["route"])
        self.assertEqual(route["reasons"], ["always_judge_baseline"])


if __name__ == "__main__":
    unittest.main()
