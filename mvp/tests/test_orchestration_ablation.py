from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from run_orchestration_ablation import run_ablation


PROJECT_ROOT = Path(__file__).resolve().parents[2]
EXPERIMENT = PROJECT_ROOT / "experiments" / "sast-tools"


class OrchestrationAblationTests(unittest.TestCase):
    def test_replay_ablation_is_reproducible_and_labels_projection(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            output = Path(directory_name)
            report = run_ablation(EXPERIMENT, output)
            self.assertTrue(report["integrity"]["same_reported_finding_ids"])
            self.assertEqual(
                report["observed_runs"]["always_judge_cold"]["judge_ai_candidates"], 6
            )
            self.assertEqual(
                report["observed_runs"]["conditional_judge_cold"]["judge_ai_candidates"], 3
            )
            self.assertEqual(
                report["observed_runs"]["conditional_judge_warm"]["agent_calls"], 0
            )
            self.assertEqual(
                report["projected_naive_counterfactual"]["measurement_type"],
                "projected-not-executed",
            )
            persisted = json.loads(
                (output / "orchestration-ablation.json").read_text(encoding="utf-8")
            )
            self.assertEqual(persisted, report)
            markdown = (output / "orchestration-ablation.md").read_text(encoding="utf-8")
            self.assertIn("해석 주의", markdown)
            self.assertIn("replay fixture", markdown)


if __name__ == "__main__":
    unittest.main()
