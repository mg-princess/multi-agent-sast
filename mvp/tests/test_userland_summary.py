from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from summarize_userland_batches import markdown, summarize


class UserlandSummaryTests(unittest.TestCase):
    def test_summary_counts_decisions_and_cache_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            selection = root / "selection.json"
            selection.write_text(
                json.dumps(
                    {
                        "selection_policy_version": "test-v1",
                        "selected_batches": [
                            {
                                "batch_id": "batch-a",
                                "selection_rank": 1,
                                "property": "null-dereference",
                                "entry_point": {"symbol": "main"},
                                "function_count": 1,
                                "tool_candidate_count": 1,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            base = {
                "findings": [
                    {
                        "id": "SAST-1",
                        "status": "confirmed",
                        "severity": "medium",
                        "confidence": 0.9,
                        "location": {"path": "a.c", "line": 1},
                        "validation": {"rationale": "reachable"},
                        "metadata": {},
                    }
                ],
                "deferred_findings": [],
                "dropped_findings": [],
                "statistics": {
                    "roles": {"candidate_explorer": {"agent_calls": 1, "agent_cache_hits": 0, "input_tokens": 10, "output_tokens": 2, "reasoning_output_tokens": 1}},
                    "cache": {"hits": 0, "misses": 1},
                    "agent_cache": {"saved_tokens": 0},
                },
            }
            cold, warm = root / "cold.json", root / "warm.json"
            cold.write_text(json.dumps(base), encoding="utf-8")
            warm_payload = json.loads(json.dumps(base))
            warm_payload["statistics"]["roles"]["candidate_explorer"].update(
                {"agent_calls": 0, "agent_cache_hits": 1}
            )
            warm_payload["statistics"]["cache"] = {"hits": 1, "misses": 0}
            warm_payload["statistics"]["agent_cache"] = {"saved_tokens": 12}
            warm.write_text(json.dumps(warm_payload), encoding="utf-8")
            result = summarize(selection, [("batch-a", cold, warm)])
            self.assertEqual(result["totals"]["confirmed"], 1)
            self.assertEqual(result["totals"]["warm_saved_tokens"], 12)
            self.assertIn("batch-a", markdown(result))


if __name__ == "__main__":
    unittest.main()
