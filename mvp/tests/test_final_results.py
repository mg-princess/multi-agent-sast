from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from finalize_userland_results import finalize, markdown


class FinalResultTests(unittest.TestCase):
    def test_refinement_replaces_final_state_and_preserves_history(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            initial_run = root / "initial.json"
            initial_run.write_text(
                json.dumps(
                    {
                        "findings": [],
                        "deferred_findings": [
                            {
                                "id": "SAST-1",
                                "kind": "unbounded-copy",
                                "title": "copy",
                                "status": "needs-review",
                                "severity": "high",
                                "confidence": 0.5,
                                "location": {"path": "a.c", "line": 10},
                                "origins": ["semgrep-ce"],
                                "required_conditions": ["source exceeds capacity"],
                                "validation": {"rationale": "length unknown"},
                                "metadata": {
                                    "judge_reporter": {
                                        "decision": {"disposition": "defer"}
                                    }
                                },
                            }
                        ],
                        "dropped_findings": [],
                    }
                ),
                encoding="utf-8",
            )
            summary = root / "summary.json"
            summary.write_text(
                json.dumps(
                    {
                        "batches": [
                            {
                                "batch_id": "batch-a",
                                "property": "unbounded-copy",
                                "cold": {"artifact": str(initial_run)},
                                "decisions": [{"id": "SAST-1"}],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            refinement = root / "refinement.json"
            refinement.write_text(
                json.dumps(
                    {
                        "findings": [],
                        "deferred_findings": [],
                        "dropped_findings": [
                            {
                                "id": "SAST-1",
                                "status": "rejected",
                                "severity": "high",
                                "confidence": 0.9,
                                "origins": ["semgrep-ce", "rg-specification"],
                                "validation": {
                                    "rationale": "a bounds check dominates the sink",
                                    "checked_conditions": [
                                        {
                                            "condition": "source exceeds capacity",
                                            "state": "unsatisfied",
                                            "evidence": "bounded",
                                        }
                                    ],
                                    "assumptions": [],
                                },
                                "metadata": {
                                    "judge_reporter": {
                                        "decision": {"disposition": "drop"}
                                    }
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            result = finalize(summary, [("ast-refinement", refinement)])
            finding = result["findings"][0]
            self.assertEqual(finding["final"]["status"], "rejected")
            self.assertEqual(finding["final"]["disposition"], "drop")
            self.assertEqual(len(finding["history"]), 2)
            self.assertTrue(finding["changed_after_refinement"])
            self.assertIn("ai-specification-expansion", finding["origin_classes"])
            self.assertIn("SAST 탐지 리포트", markdown(result))


if __name__ == "__main__":
    unittest.main()
