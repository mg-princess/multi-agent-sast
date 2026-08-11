from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sast_launcher import ACTION_LABELS, _safe_slug, build_batch_command


class SastLauncherTests(unittest.TestCase):
    def test_public_menu_has_only_test_and_scan(self) -> None:
        self.assertEqual(set(ACTION_LABELS), {"test", "scan"})

    def test_batch_command_uses_generated_artifacts_and_shared_cache(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target repo"
            preparation = root / "run" / "preparation"
            run_root = root / "run"
            command, result_path = build_batch_command(
                {
                    "batch_id": "batch-test",
                    "tool_candidate_count": 2,
                    "function_count": 4,
                    "function_ids": ["a", "b", "c", "d", "e"],
                },
                analysis_root=target,
                preparation_dir=preparation,
                run_root=run_root,
            )
        self.assertEqual(command[command.index("--experiment-root") + 1], str(target))
        self.assertEqual(
            command[command.index("--batch-selection") + 1],
            str(preparation / "batch-selection.json"),
        )
        self.assertIn("--judge-routing", command)
        self.assertEqual(command[command.index("--judge-routing") + 1], "risk-only")
        self.assertEqual(command[command.index("--max-candidates") + 1], "2")
        self.assertEqual(command[command.index("--max-functions") + 1], "5")
        self.assertEqual(
            command[command.index("--agent-cache") + 1],
            str(run_root / "cache" / "agent-cache.json"),
        )
        self.assertEqual(result_path, run_root / "batches" / "batch-test" / "result.json")

    def test_target_name_is_sanitized_for_result_directory(self) -> None:
        self.assertEqual(_safe_slug(Path("C++ target (copy)")), "C-target-copy")

    def test_automatic_scan_caps_each_batch_scope(self) -> None:
        command, _ = build_batch_command(
            {
                "batch_id": "batch-large",
                "tool_candidate_count": 99,
                "function_count": 80,
                "function_ids": [str(index) for index in range(80)],
            },
            analysis_root=Path("/tmp/target"),
            preparation_dir=Path("/tmp/run/preparation"),
            run_root=Path("/tmp/run"),
        )
        self.assertEqual(command[command.index("--max-candidates") + 1], "10")
        self.assertEqual(command[command.index("--max-functions") + 1], "25")


if __name__ == "__main__":
    unittest.main()
