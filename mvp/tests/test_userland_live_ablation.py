from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from run_userland_live_ablation import (
    _profile_config,
    build_comparison,
)


def _finding(identifier: str, function: str, status: str = "confirmed") -> dict:
    return {
        "id": identifier,
        "kind": "null-dereference",
        "status": status,
        "location": {"path": "sample.c", "line": 10, "function": function},
        "metadata": {
            "judge_reporter": {"decision": {"disposition": "report"}}
        },
    }


class UserlandLiveAblationTests(unittest.TestCase):
    def test_profiles_keep_default_pipeline_separate(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            common = {
                "experiment_root": root / "repo",
                "results_root": root / "results",
                "output_dir": root / "output",
                "batch_id": "batch-test",
            }
            baseline = _profile_config(profile="site-baseline", **common)
            optimized = _profile_config(profile="optimized", **common)
            self.assertFalse(baseline.coalesce_candidate_families)
            self.assertEqual(baseline.code_disclosure_mode, "full-function")
            self.assertFalse(baseline.reuse_function_summaries)
            self.assertEqual(baseline.judge_routing_mode, "always")
            self.assertTrue(optimized.coalesce_candidate_families)
            self.assertEqual(optimized.code_disclosure_mode, "progressive-summary")
            self.assertTrue(optimized.reuse_function_summaries)
            self.assertEqual(optimized.judge_routing_mode, "risk-only")

    def test_comparison_calculates_live_reductions_and_integrity(self) -> None:
        baseline_result = {
            "findings": [
                _finding("SAST-000000000001", "first"),
                _finding("SAST-000000000002", "first"),
                _finding("SAST-000000000003", "second"),
            ],
            "deferred_findings": [],
            "dropped_findings": [],
        }
        optimized_result = {
            "findings": [
                _finding("SAST-000000000002", "first"),
                _finding("SAST-000000000003", "second"),
            ],
            "deferred_findings": [],
            "dropped_findings": [],
        }
        baseline_metrics = {
            "agent_calls": 20,
            "exact_agent_session_tokens": 400_000,
            "input_tokens": 390_000,
            "processed_candidates": 9,
        }
        optimized_metrics = {
            "agent_calls": 5,
            "exact_agent_session_tokens": 100_000,
            "input_tokens": 95_000,
            "processed_candidates": 2,
        }
        comparison = build_comparison(
            baseline_result,
            optimized_result,
            baseline_metrics=baseline_metrics,
            optimized_metrics=optimized_metrics,
            batch_id="batch-test",
            model="test-model",
        )
        self.assertEqual(comparison["reductions"]["agent_calls"]["avoided"], 15)
        self.assertEqual(
            comparison["reductions"]["exact_agent_session_tokens"][
                "reduction_percent"
            ],
            75.0,
        )
        self.assertTrue(comparison["integrity"]["same_root_cause_keys"])
        self.assertEqual(
            comparison["integrity"]["root_cause_retention"]["retention_percent"],
            100.0,
        )
        self.assertTrue(
            comparison["integrity"]["same_statuses_for_common_root_causes"]
        )
        self.assertFalse(comparison["integrity"]["quality_tradeoff_detected"])


if __name__ == "__main__":
    unittest.main()
