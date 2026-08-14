from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from run_dynamic_hybrid import (
    _candidate_inventory,
    _ensure_run_configuration,
    _merge_final_findings,
    _run_configuration,
    run_dynamic_hybrid,
)


def _candidate(candidate_id: str) -> dict:
    return {
        "id": candidate_id,
        "kind": "unbounded-copy",
        "location": {"path": "sample.c", "line": 3},
        "origins": ["semgrep-ce"],
        "metadata": {"selected_batch_refs": ["batch-dynamic"]},
    }


class DynamicHybridTests(unittest.TestCase):
    def test_resume_requires_the_same_execution_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            output = root / "output"
            common = {
                "analysis_root": root,
                "max_batches": 3,
                "max_candidates": 100,
                "max_functions": 100,
                "max_agent_calls": 100,
                "max_agent_tokens": 500_000,
                "model": "model-test",
                "codex_executable": "codex",
                "agent_max_output_tokens": 2_048,
                "security_model": None,
            }
            original = _run_configuration(**common)
            _ensure_run_configuration(output, original, resume=False)
            _ensure_run_configuration(output, original, resume=True)

            changed = _run_configuration(**{**common, "max_batches": 5})
            with self.assertRaisesRegex(ValueError, "configuration differs"):
                _ensure_run_configuration(output, changed, resume=True)

    def test_candidate_inventory_includes_skipped_and_unprocessed_candidates(self) -> None:
        result = {
            "findings": [_candidate("SAST-A")],
            "deferred_findings": [],
            "dropped_findings": [],
            "skipped_candidates": [_candidate("SAST-B")],
            "unprocessed_candidates": [_candidate("SAST-C")],
        }
        self.assertEqual(
            [item["id"] for item in _candidate_inventory(result)],
            ["SAST-A", "SAST-B", "SAST-C"],
        )

    def test_final_merge_preserves_deterministic_and_multi_routes(self) -> None:
        candidates = [_candidate("SAST-A"), _candidate("SAST-B")]
        routing = {
            "decisions": [
                {
                    "candidate_id": "SAST-A",
                    "property": "unbounded-copy",
                    "location": {"path": "sample.c", "line": 3},
                    "route": "deterministic",
                    "status": "rejected",
                    "disposition": "drop",
                    "reason": "proof",
                    "evidence": "bounded",
                },
                {
                    "candidate_id": "SAST-B",
                    "property": "unbounded-copy",
                    "location": {"path": "sample.c", "line": 3},
                    "route": "multi-agent",
                    "status": "deferred",
                    "disposition": "defer",
                    "reason": "unresolved",
                    "evidence": "needs model",
                },
            ]
        }
        multi_result = {
            "findings": [
                {
                    **_candidate("SAST-B"),
                    "status": "confirmed",
                    "validation": {"rationale": "path complete"},
                    "metadata": {
                        "judge_reporter": {
                            "decision": {
                                "disposition": "report",
                                "rationale": "confirmed by roles",
                            }
                        }
                    },
                }
            ],
            "deferred_findings": [],
            "dropped_findings": [],
        }
        merged = _merge_final_findings(candidates, routing, multi_result)
        by_id = {item["id"]: item for item in merged}
        self.assertEqual(by_id["SAST-A"]["route"], "deterministic")
        self.assertEqual(by_id["SAST-A"]["final"]["disposition"], "drop")
        self.assertEqual(
            by_id["SAST-A"]["metadata"]["selected_batch_refs"],
            ["batch-dynamic"],
        )
        self.assertEqual(by_id["SAST-B"]["route"], "multi-agent")
        self.assertEqual(by_id["SAST-B"]["final"]["disposition"], "report")
        self.assertEqual(by_id["SAST-B"]["validation"]["rationale"], "path complete")

    def test_dynamic_runner_dispatches_only_escalated_candidate_ids(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name) / "repository"
            output = Path(directory_name) / "output"
            root.mkdir()
            (root / "sample.c").write_text(
                "int main(void) { return 0; }\n", encoding="utf-8"
            )
            first = {
                **_candidate("SAST-A"),
                "kind": "shell-command-injection",
            }
            second = {
                **_candidate("SAST-B"),
                "kind": "null-dereference",
            }

            def fake_prepare(analysis_root, output_dir, rules_path, **kwargs):
                output_dir.mkdir(parents=True, exist_ok=True)
                for name in ("raw-results.json", "semgrep-results.json"):
                    (output_dir / name).write_text("{}\n", encoding="utf-8")
                payload = {"selected_batches": [], "selected_batch_ids": []}
                (output_dir / "batch-selection.json").write_text(
                    json.dumps(payload), encoding="utf-8"
                )
                return payload

            def fake_enhanced(**kwargs):
                enhanced = kwargs["output_dir"]
                enhanced.mkdir(parents=True, exist_ok=True)
                selection = {
                    "selected_batches": [
                        {
                            "batch_id": "batch-dynamic",
                            "property": "null-dereference",
                            "entry_point": {
                                "path": "sample.c",
                                "line": 1,
                                "symbol": "main",
                            },
                            "function_count": 1,
                            "tool_candidate_count": 2,
                        }
                    ],
                    "candidate_sources": {"baseline": 1, "combined": 2},
                }
                summary = {
                    "status": "completed",
                    "model_call": {
                        "executed": False,
                        "usage": {"input_tokens": 0, "output_tokens": 0},
                    },
                }
                artifacts = {
                    "summary.json": summary,
                    "enhanced-batch-selection.json": selection,
                    "enhanced-findings.json": {"findings": [first, second]},
                    "validated-security-model.json": {
                        "model_version": "test",
                        "wrappers": [],
                        "sources": [],
                        "sanitizers": [],
                    },
                    "validation-results.json": {
                        "receipts": [
                            {
                                "candidate_id": "SAST-A",
                                "disposition": "suppressed",
                                "confidence": 0.9,
                                "counterevidence_or_proof_gap": "closed",
                            }
                        ]
                    },
                }
                for name, payload in artifacts.items():
                    (enhanced / name).write_text(
                        json.dumps(payload), encoding="utf-8"
                    )
                return summary

            preflight = {
                "findings": [first, second],
                "deferred_findings": [],
                "dropped_findings": [],
                "skipped_candidates": [],
                "unprocessed_candidates": [],
            }
            multi = {
                "findings": [
                    {
                        **second,
                        "status": "confirmed",
                        "validation": {"rationale": "confirmed"},
                        "metadata": {
                            "judge_reporter": {
                                "decision": {
                                    "disposition": "report",
                                    "rationale": "confirmed",
                                }
                            }
                        },
                    }
                ],
                "deferred_findings": [],
                "dropped_findings": [],
                "statistics": {
                    "totals": {
                        "agent_calls": 2,
                        "input_tokens": 10,
                        "output_tokens": 2,
                    }
                },
            }
            with (
                patch("run_dynamic_hybrid.prepare_batches", side_effect=fake_prepare),
                patch("run_dynamic_hybrid.run_enhanced_static", side_effect=fake_enhanced),
                patch("run_dynamic_hybrid.run_pipeline", side_effect=[preflight, multi]) as pipeline,
            ):
                summary = run_dynamic_hybrid(
                    analysis_root=root,
                    output_dir=output,
                    proposed_model={"model_version": "test"},
                    multi_runtime=object(),
                )

            multi_config = pipeline.call_args_list[1].args[0]
            self.assertEqual(multi_config.selected_candidate_ids, ("SAST-B",))
            self.assertEqual(summary["routing"]["deterministically_closed"], 1)
            self.assertEqual(summary["routing"]["multi_agent_escalations"], 1)
            final = json.loads((output / "final-findings.json").read_text())
            outcomes = {item["id"]: item["final"]["disposition"] for item in final["findings"]}
            self.assertEqual(outcomes, {"SAST-A": "drop", "SAST-B": "report"})


if __name__ == "__main__":
    unittest.main()
