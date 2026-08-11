from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from token_sast.repository import RepositoryMap
from token_sast.spec_collection import collect_specification_evidence


class SpecificationCollectionTests(unittest.TestCase):
    def test_specification_rg_match_creates_routable_candidate_without_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "candidate.c").write_text(
                "char *getenv(const char *name);\n"
                "void sanitize(char *value);\n"
                "void null_guard(char *value);\n"
                "int system(const char *command);\n"
                "void run(void) { char *value = getenv(\"X\"); sanitize(value); null_guard(value); system(value); }\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            specification = {
                "model_version": "unit",
                "focus_kinds": ["shell-command-injection"],
                "sources": [
                    {"symbol_pattern": "getenv", "kind": "environment", "rationale": "input"}
                ],
                "sinks": [
                    {"symbol_pattern": "system", "property": "shell-command-injection", "rationale": "shell"}
                ],
                "barriers": [
                    {"symbol_pattern": "sanitize", "property": "shell-command-injection", "rationale": "candidate barrier"},
                    {"symbol_pattern": "null_guard", "property": "null-dereference", "rationale": "different property"},
                ],
                "notes": [],
            }
            findings, stats = collect_specification_evidence(
                root, [], specification, repository
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["kind"], "shell-command-injection")
            self.assertEqual(findings[0]["origins"], ["rg-specification"])
            self.assertEqual(findings[0]["source"]["symbol"], "value")
            self.assertEqual(findings[0]["source"]["producer_symbol"], "getenv")
            self.assertEqual(findings[0]["barriers"][0]["symbol"], "sanitize")
            self.assertEqual(len(findings[0]["barriers"]), 1)
            self.assertEqual(stats["generated_candidates"], 1)
            self.assertEqual(stats["source_matches"], 2)
            self.assertEqual(stats["barrier_matches"], 4)

    def test_null_api_match_is_observation_not_generated_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "sample.c").write_text(
                "void selected(void *handle) { project_queue(handle); }\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            specification = {
                "focus_kinds": ["null-dereference"],
                "sources": [],
                "sinks": [
                    {
                        "symbol_pattern": "project_queue",
                        "property": "null-dereference",
                        "rationale": "The API may consume a handle.",
                    }
                ],
                "barriers": [],
            }
            findings, stats = collect_specification_evidence(
                root, [], specification, repository
            )
            self.assertEqual(findings, [])
            self.assertEqual(stats["sink_matches"], 1)
            self.assertEqual(stats["generated_candidates"], 0)
            self.assertEqual(stats["unmatched_sink_observations"], 1)


if __name__ == "__main__":
    unittest.main()
