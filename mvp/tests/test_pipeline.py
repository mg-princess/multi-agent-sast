from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from token_sast.pipeline import PipelineConfig, run_pipeline
from token_sast.clang_analyzer import ClangAnalyzerConfig
from token_sast.schema import canonical_kind


PROJECT_ROOT = Path(__file__).resolve().parents[2]
EXPERIMENT = PROJECT_ROOT / "experiments" / "sast-tools"


class PipelineTests(unittest.TestCase):
    def config(self, directory: Path, output_name: str, *, max_functions: int = 100) -> PipelineConfig:
        return PipelineConfig(
            analysis_root=EXPERIMENT,
            raw_results=EXPERIMENT / "results" / "raw-results.json",
            semgrep_results=EXPERIMENT / "results" / "semgrep-results.json",
            ai_candidates=EXPERIMENT / "ai-candidates.json",
            cache_path=directory / "cache.json",
            output_path=directory / output_name,
            max_functions=max_functions,
        )

    def test_pipeline_matches_expected_and_reuses_cache(self) -> None:
        expected = json.loads((EXPERIMENT / "expected.json").read_text(encoding="utf-8"))
        expected_keys = {
            (item["file"], item["line"], canonical_kind(item["kind"]))
            for item in expected["true_positives"]
        }
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            first = run_pipeline(self.config(directory, "first.json"))
            actual_keys = {
                (Path(item["location"]["path"]).name, item["location"]["line"], item["kind"])
                for item in first["findings"]
            }
            self.assertEqual(actual_keys, expected_keys)
            self.assertFalse(
                any(Path(item["location"]["path"]).name == "safe_lookalikes.c" for item in first["findings"])
            )
            self.assertEqual(first["statistics"]["candidates"]["duplicates_removed"], 6)
            self.assertEqual(first["statistics"]["cache"]["misses"], 6)
            self.assertEqual(first["statistics"]["roles"]["candidate_explorer"]["calls"], 6)
            self.assertEqual(first["statistics"]["roles"]["candidate_explorer"]["functions_disclosed"], 6)
            self.assertEqual(first["statistics"]["judge_routing"]["ai_candidates"], 0)
            self.assertEqual(first["statistics"]["judge_routing"]["deterministic_candidates"], 6)
            self.assertEqual(first["semantic_batch_plan"]["selected_batch_ids"], [])
            self.assertTrue(first["semantic_batch_plan"]["selection_deferred"])
            self.assertGreater(len(first["semantic_batch_plan"]["batches"]), 0)
            self.assertEqual(first["statistics"]["exploration"]["stop_reason"], "fixpoint_no_new_functions_or_security_facts")
            self.assertTrue(all(item["validation"]["mocked"] for item in first["findings"]))
            conditional = [
                item
                for item in first["findings"]
                if item["validation"].get("exploitability") == "conditional-on-fixture-assumptions"
            ]
            self.assertEqual(len(conditional), 3)
            self.assertTrue(all(item["validation"]["assumptions"] for item in conditional))
            cache_payload = json.loads((directory / "cache.json").read_text(encoding="utf-8"))
            cached_sources = [
                source
                for entry in cache_payload["entries"].values()
                for source in entry["summary"]["sources"]
            ]
            self.assertFalse(any(source.get("attacker_controlled") for source in cached_sources))

            second = run_pipeline(self.config(directory, "second.json"))
            self.assertEqual(second["statistics"]["cache"]["hits"], 6)
            self.assertEqual(second["statistics"]["roles"]["candidate_explorer"]["calls"], 0)
            self.assertEqual(second["statistics"]["roles"]["candidate_explorer"]["functions_disclosed"], 0)
            self.assertEqual(
                [item["id"] for item in first["findings"]],
                [item["id"] for item in second["findings"]],
            )

    def test_function_budget_preserves_unprocessed_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            result = run_pipeline(self.config(Path(directory_name), "budget.json", max_functions=0))
            self.assertEqual(result["statistics"]["exploration"]["stop_reason"], "function_budget_exhausted")
            self.assertEqual(result["statistics"]["candidates"]["processed_candidates"], 0)
            self.assertEqual(result["statistics"]["candidates"]["unprocessed_candidates"], 6)
            self.assertEqual(len(result["unprocessed_candidates"]), 6)

    def test_dynamic_clang_mode_excludes_stored_clang_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            config = replace(
                self.config(directory, "dynamic-clang.json"),
                clang_analyzer=ClangAnalyzerConfig(
                    enabled=True, executable="definitely-not-a-clang-binary"
                ),
                lease_queue_path=directory / "deep-jobs.sqlite",
            )
            result = run_pipeline(config)
            self.assertEqual(result["statistics"]["candidates"]["by_origin"]["clang-analyzer"], 0)
            self.assertEqual(
                result["statistics"]["tools"]["clang-analyzer"]["mode"],
                "dynamic-deep-validation-only",
            )
            self.assertGreater(result["deep_validation"]["routed_candidates"], 0)
            warm = run_pipeline(replace(config, output_path=directory / "dynamic-clang-warm.json"))
            self.assertEqual(
                warm["deep_validation"]["lease_queue"]["reused_completed_results"],
                warm["deep_validation"]["routed_candidates"],
            )
            self.assertTrue(
                all(
                    item["metadata"]["deep_validation"].get("lease_cache_hit")
                    for item in warm["findings"]
                    if "deep_validation" in item["metadata"]
                )
            )

    def test_selected_candidate_ids_revalidate_only_requested_finding(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            baseline = run_pipeline(self.config(directory, "baseline.json"))
            selected_id = baseline["findings"][0]["id"]
            targeted = run_pipeline(
                replace(
                    self.config(directory, "targeted.json"),
                    selected_candidate_ids=(selected_id,),
                )
            )
            self.assertEqual(targeted["statistics"]["candidates"]["processed_candidates"], 1)
            self.assertEqual(targeted["statistics"]["candidates"]["selected_candidate_ids"], [selected_id])
            self.assertEqual([item["id"] for item in targeted["findings"]], [selected_id])


if __name__ == "__main__":
    unittest.main()
