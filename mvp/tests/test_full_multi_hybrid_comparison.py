from __future__ import annotations

import unittest

from run_userland_full_multi_hybrid import _build_comparison, _simple_summary


def _result(status: str, disposition: str) -> dict:
    return {
        "findings": [
            {
                "id": "SAST-TEST",
                "kind": "null-dereference",
                "location": {"path": "a.c", "line": 1, "column": 1},
                "status": status,
                "validation": {"rationale": "test"},
                "metadata": {
                    "judge_reporter": {
                        "decision": {
                            "disposition": disposition,
                            "rationale": "test",
                        }
                    }
                },
            }
        ],
        "deferred_findings": [],
        "dropped_findings": [],
    }


def _metrics() -> dict:
    return {
        "artifact": "result.json",
        "sha256": "0" * 64,
        "elapsed_seconds": 10.0,
        "processed_candidates": 1,
        "agent_calls": 2,
        "agent_requests": 2,
        "input_tokens": 100,
        "output_tokens": 10,
        "reasoning_output_tokens": 1,
        "session_tokens": 110,
        "agent_cache_hits": 0,
        "roles": {},
    }


class FullMultiHybridComparisonTests(unittest.TestCase):
    def test_disposition_and_detailed_status_agreement_are_separate(self) -> None:
        comparison = _build_comparison(
            full_result=_result("needs-review", "report"),
            full_metrics=_metrics(),
            hybrid_result=_result("confirmed", "report"),
            hybrid_metrics=_metrics(),
            routing={
                "decisions": [],
                "deterministically_closed": 0,
                "multi_agent_escalations": 1,
            },
            security_summary={
                "model_call": {
                    "executed": True,
                    "usage": {
                        "input_tokens": 5,
                        "output_tokens": 1,
                        "reasoning_output_tokens": 0,
                    },
                },
                "delta_validation": {
                    "counts": {"reportable": 0, "suppressed": 0, "deferred": 0}
                },
            },
            canonical={"SAST-TEST": {"status": "confirmed", "disposition": "report"}},
            model="model-test",
        )

        self.assertEqual(comparison["integrity"]["same_disposition_count"], 1)
        self.assertEqual(comparison["integrity"]["same_status_count"], 0)
        self.assertEqual(comparison["profiles"]["hybrid"]["agent_requests"], 3)
        summary = _simple_summary(comparison)
        self.assertIn("최종 처분(report/drop/defer) 일치: 1/1", summary)
        self.assertIn("세부 상태까지 일치: 0/1", summary)


if __name__ == "__main__":
    unittest.main()
