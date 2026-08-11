from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from token_sast.cache import FunctionSummaryCache
from token_sast.routing import RoutingPolicy
from token_sast.schema import finalize_finding


class RoutingAndCacheTests(unittest.TestCase):
    def finding(self, *, reached: bool, uncertainty: float, severity: str = "low") -> dict[str, object]:
        return finalize_finding(
            {
                "kind": "shell-command-injection",
                "severity": severity,
                "confidence": 1.0 - uncertainty,
                "uncertainty": uncertainty,
                "location": {"path": "fixtures/a.c", "line": 4, "function": "candidate"},
                "sink": {
                    "symbol": "system",
                    "reached": reached,
                    "location": {"path": "fixtures/a.c", "line": 4},
                },
                "origins": ["rg-evidence"],
            }
        )

    def test_low_risk_candidate_skips_validator(self) -> None:
        decision = RoutingPolicy(0.65).decide(self.finding(reached=False, uncertainty=0.2))
        self.assertFalse(decision["route"])
        self.assertEqual(decision["reasons"], ["low_risk_static_evidence_only"])

    def test_high_uncertainty_routes_without_reached_sink(self) -> None:
        decision = RoutingPolicy(0.65).decide(self.finding(reached=False, uncertainty=0.7))
        self.assertTrue(decision["route"])
        self.assertIn("high_uncertainty", decision["reasons"])

    def test_reached_unknown_sink_is_not_automatically_dangerous(self) -> None:
        finding = self.finding(reached=True, uncertainty=0.2)
        finding["sink"]["symbol"] = "project_log"
        decision = RoutingPolicy(0.65).decide(finding)
        self.assertFalse(decision["route"])

    def test_cache_key_separates_tracked_value_property_and_body(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cache = FunctionSummaryCache(Path(directory) / "cache.json")
            common = {
                "repository_id": "repo",
                "path": "a.c",
                "function": "copy",
                "body_hash": "body-a",
                "tracked_value": "input",
                "property_name": "unbounded-copy",
            }
            first_key, first_data = cache.make_key(**common)
            cache.put(first_key, first_data, {"result": "summary"})
            self.assertEqual(cache.get(first_key), {"result": "summary"})
            changed_property, _ = cache.make_key(**{**common, "property_name": "format-string"})
            changed_value, _ = cache.make_key(**{**common, "tracked_value": "other"})
            changed_body, _ = cache.make_key(**{**common, "body_hash": "body-b"})
            self.assertNotEqual(first_key, changed_property)
            self.assertNotEqual(first_key, changed_value)
            self.assertNotEqual(first_key, changed_body)
            self.assertEqual(cache.stats()["hits"], 1)


if __name__ == "__main__":
    unittest.main()
