from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sast_launcher import (
    ACTION_LABELS,
    _safe_slug,
    _attach_enhanced_summary,
    _write_baseline_summary,
    build_compare_command,
    build_enhance_command,
    build_hybrid_command,
    build_prepare_command,
)


class SastLauncherTests(unittest.TestCase):
    def test_public_menu_includes_full_multi_hybrid_comparison(self) -> None:
        self.assertEqual(set(ACTION_LABELS), {"test", "scan", "hybrid", "compare"})
        self.assertIn("기본 정적 분석", ACTION_LABELS["scan"])
        self.assertIn("동적", ACTION_LABELS["hybrid"])
        self.assertIn("Full Multi", ACTION_LABELS["compare"])

    def test_prepare_command_has_no_agent_backend(self) -> None:
        command = build_prepare_command(Path("/tmp/target"), Path("/tmp/output"))
        self.assertIn("mvp/prepare_userland_batches.py", command)
        self.assertNotIn("--agent-backend", command)
        self.assertNotIn("--model", command)

    def test_enhance_command_is_explicit_and_bounded_to_one_model_stage(self) -> None:
        command = build_enhance_command(
            Path("/tmp/target"),
            Path("/tmp/run/baseline"),
            Path("/tmp/run/enhanced"),
            model="model-test",
        )
        self.assertIn("mvp/run_enhanced_static.py", command)
        self.assertEqual(command[command.index("--model") + 1], "model-test")
        self.assertNotIn("mvp/run_mvp.py", command)

    def test_enhance_command_can_replay_stored_model_without_live_role(self) -> None:
        command = build_enhance_command(
            Path("/tmp/target"),
            Path("/tmp/run/baseline"),
            Path("/tmp/run/enhanced"),
            model="model-test",
            security_model=Path("/tmp/security-model.json"),
        )
        self.assertEqual(
            command[command.index("--security-model") + 1],
            "/tmp/security-model.json",
        )

    def test_compare_command_exposes_fresh_and_resumable_paired_run(self) -> None:
        command = build_compare_command(
            Path("/tmp/userland-master"),
            Path("/tmp/comparison"),
            model="model-test",
            resume=True,
        )
        self.assertIn("mvp/run_userland_full_multi_hybrid.py", command)
        self.assertEqual(
            command[command.index("--analysis-root") + 1], "/tmp/userland-master"
        )
        self.assertEqual(command[command.index("--output-dir") + 1], "/tmp/comparison")
        self.assertEqual(command[command.index("--model") + 1], "model-test")
        self.assertIn("--resume", command)

    def test_hybrid_command_is_dynamic_and_configurable(self) -> None:
        command = build_hybrid_command(
            Path("/tmp/repository"),
            Path("/tmp/hybrid"),
            model="model-test",
            max_batches=5,
            security_model=Path("/tmp/security-model.json"),
            plan_only=True,
        )
        self.assertIn("mvp/run_dynamic_hybrid.py", command)
        self.assertEqual(command[command.index("--max-batches") + 1], "5")
        self.assertIn("--plan-only", command)
        self.assertNotIn("--selected-batch-id", command)
        self.assertNotIn("--candidate-id", command)

    def test_baseline_summary_records_zero_agent_usage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _write_baseline_summary(
                root,
                Path("/tmp/target"),
                [
                    {
                        "batch_id": "batch-test",
                        "property": "shell-command-injection",
                        "entry_point": {"symbol": "main"},
                        "function_count": 4,
                        "tool_candidate_count": 1,
                    }
                ],
            )
            payload = json.loads((root / "summary.json").read_text())
        self.assertEqual(payload["agent_calls"], 0)
        self.assertEqual(payload["agent_tokens"], 0)
        self.assertEqual(payload["mode"], "baseline-static-and-batching")

    def test_enhanced_summary_updates_top_level_usage_and_delta(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            enhanced = root / "enhanced"
            enhanced.mkdir()
            _write_baseline_summary(root, Path("/tmp/target"), [])
            (enhanced / "summary.json").write_text(
                json.dumps(
                    {
                        "model_call": {
                            "executed": True,
                            "usage": {"total_tokens": 321},
                        },
                        "security_model": {
                            "validated_wrappers": 1,
                            "compiled_rules": 1,
                        },
                        "delta": {"added_unique_candidates": 4},
                        "enhanced_batch_selection": {"selected_batch_ids": ["b"]},
                        "delta_validation": {
                            "candidate_count": 4,
                            "coverage_complete": True,
                            "counts": {"reportable": 0, "suppressed": 4, "deferred": 0},
                        },
                    }
                )
            )
            _attach_enhanced_summary(root, enhanced)
            payload = json.loads((root / "summary.json").read_text())
        self.assertEqual(payload["agent_calls"], 1)
        self.assertEqual(payload["agent_tokens"], 321)
        self.assertEqual(payload["enhanced_static"]["added_unique_candidates"], 4)
        self.assertEqual(
            payload["enhanced_static"]["delta_validation"]["counts"]["suppressed"],
            4,
        )

    def test_target_name_is_sanitized_for_result_directory(self) -> None:
        self.assertEqual(_safe_slug(Path("C++ target (copy)")), "C-target-copy")


if __name__ == "__main__":
    unittest.main()
