from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from token_sast.repository import RepositoryMap
from token_sast.schema import finalize_finding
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
            self.assertEqual(findings[0]["origins"], ["ai-specification"])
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

    def test_verified_project_wrapper_creates_ai_origin_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "wrapper.c").write_text(
                "int system(const char *command);\n"
                "int run_command(const char *value) { return system(value); }\n"
                "void entry(char *user_value) { run_command(user_value); }\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            specification = {
                "focus_kinds": ["shell-command-injection"],
                "sources": [],
                "sinks": [],
                "barriers": [],
                "wrapper_sinks": [
                    {
                        "wrapper_symbol": "run_command",
                        "wrapped_sink_symbol": "system",
                        "property": "shell-command-injection",
                        "argument_index": 0,
                        "rationale": "The project wrapper forwards its argument to system.",
                    }
                ],
            }
            findings, stats = collect_specification_evidence(
                root, [], specification, repository
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["origins"], ["ai-specification"])
            self.assertEqual(findings[0]["location"]["function"], "entry")
            self.assertEqual(findings[0]["sink"]["symbol"], "run_command")
            self.assertEqual(findings[0]["sink"]["wrapped_symbol"], "system")
            self.assertEqual(findings[0]["metadata"]["tracked_value"], "user_value")
            self.assertEqual(stats["generated_wrapper_candidates"], 1)
            self.assertEqual(len(stats["verified_wrapper_patterns"]), 1)

    def test_unverified_wrapper_is_rejected_before_repository_search(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "wrapper.c").write_text(
                "void safe_wrapper(const char *value) { (void)value; }\n"
                "void entry(char *user_value) { safe_wrapper(user_value); }\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            specification = {
                "focus_kinds": ["shell-command-injection"],
                "sources": [],
                "sinks": [],
                "barriers": [],
                "wrapper_sinks": [
                    {
                        "wrapper_symbol": "safe_wrapper",
                        "wrapped_sink_symbol": "system",
                        "property": "shell-command-injection",
                        "argument_index": 0,
                        "rationale": "Unsupported hypothesis.",
                    }
                ],
            }
            findings, stats = collect_specification_evidence(
                root, [], specification, repository
            )
            self.assertEqual(findings, [])
            self.assertEqual(stats["generated_wrapper_candidates"], 0)
            self.assertEqual(
                stats["rejected_nonliteral_patterns"]["wrappers"][0]["reason"],
                "wrapped-sink-not-observed-in-wrapper",
            )

    def test_seed_grounded_variant_query_finds_another_sink_site(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "variants.c").write_text(
                "int system(const char *command);\n"
                "void first(char *value) { system(value); }\n"
                "void second(char *other) { system(other); }\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            seed = finalize_finding(
                {
                    "kind": "shell-command-injection",
                    "severity": "high",
                    "confidence": 0.8,
                    "location": {"path": "variants.c", "line": 2, "function": "first"},
                    "sink": {
                        "symbol": "system",
                        "reached": True,
                        "location": {"path": "variants.c", "line": 2, "function": "first"},
                    },
                    "origins": ["semgrep-ce"],
                    "evidence": [],
                }
            )
            specification = {
                "focus_kinds": ["shell-command-injection"],
                "sources": [],
                "sinks": [],
                "barriers": [],
                "variant_queries": [
                    {
                        "seed_finding_id": seed["id"],
                        "sink_symbol": "system",
                        "property": "shell-command-injection",
                        "argument_index": 0,
                        "rationale": "Search for the same sink shape missed by another parser.",
                    }
                ],
            }
            findings, stats = collect_specification_evidence(
                root, [seed], specification, repository
            )
            variants = [
                finding
                for finding in findings
                if "ai-variant-mining" in finding["origins"]
            ]
            self.assertEqual(len(variants), 1)
            self.assertEqual(variants[0]["location"]["function"], "second")
            self.assertEqual(variants[0]["metadata"]["tracked_value"], "other")
            self.assertEqual(stats["generated_variant_candidates"], 1)

    def test_registered_static_sink_coverage_skips_direct_and_variant_search(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "covered.c").write_text(
                "char *strcpy(char *dst, const char *src);\n"
                "void first(char *dst, char *src) { strcpy(dst, src); }\n"
                "void second(char *dst, char *other) { strcpy(dst, other); }\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            seed = finalize_finding(
                {
                    "kind": "unbounded-copy",
                    "severity": "high",
                    "confidence": 0.8,
                    "location": {"path": "covered.c", "line": 2, "function": "first"},
                    "sink": {
                        "symbol": "strcpy",
                        "reached": True,
                        "location": {"path": "covered.c", "line": 2, "function": "first"},
                    },
                    "origins": ["semgrep-ce"],
                    "evidence": [
                        {
                            "producer": "semgrep-ce",
                            "rule_id": "local.sast-lab.unbounded-strcpy",
                            "message": "Exact strcpy call-shape rule.",
                            "locations": [{"path": "covered.c", "line": 2}],
                        }
                    ],
                }
            )
            specification = {
                "focus_kinds": ["unbounded-copy"],
                "sources": [],
                "sinks": [
                    {
                        "symbol_pattern": "strcpy",
                        "property": "unbounded-copy",
                        "rationale": "Already covered.",
                    }
                ],
                "barriers": [],
                "variant_queries": [
                    {
                        "seed_finding_id": seed["id"],
                        "sink_symbol": "strcpy",
                        "property": "unbounded-copy",
                        "argument_index": 0,
                        "rationale": "Should be suppressed by registered coverage.",
                    }
                ],
            }
            findings, stats = collect_specification_evidence(
                root,
                [seed],
                specification,
                repository,
                allowed_paths={"covered.c"},
                static_tool_covered_paths={"semgrep-ce": {"covered.c"}},
            )
            self.assertEqual([finding["id"] for finding in findings], [seed["id"]])
            self.assertEqual(findings[0]["origins"], ["semgrep-ce"])
            self.assertEqual(stats["sink_patterns"], [])
            self.assertEqual(stats["verified_variant_patterns"], [])
            self.assertEqual(len(stats["skipped_covered_sink_patterns"]), 1)
            self.assertEqual(
                stats["variant_policy"],
                {
                    "proposed_queries": 1,
                    "unique_queries_after_merge": 1,
                    "executed_queries": 0,
                    "invalid_queries": 0,
                    "merged_duplicate_queries": 0,
                    "skipped_static_coverage_queries": 1,
                    "partial_static_coverage_queries": 0,
                    "corrected_standard_argument_queries": 1,
                },
            )

    def test_same_variant_shape_is_merged_before_search(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "variants.c").write_text(
                "int system(const char *command);\n"
                "void first(char *one) { system(one); }\n"
                "void second(char *two) { system(two); }\n"
                "void third(char *three) { system(three); }\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)

            def seed(line: int, function: str) -> dict[str, object]:
                return finalize_finding(
                    {
                        "kind": "shell-command-injection",
                        "severity": "high",
                        "confidence": 0.8,
                        "location": {
                            "path": "variants.c",
                            "line": line,
                            "function": function,
                        },
                        "sink": {
                            "symbol": "system",
                            "reached": True,
                            "location": {
                                "path": "variants.c",
                                "line": line,
                                "function": function,
                            },
                        },
                        "origins": ["ai-candidate"],
                        "evidence": [],
                    }
                )

            seeds = [seed(2, "first"), seed(3, "second")]
            specification = {
                "focus_kinds": ["shell-command-injection"],
                "sources": [],
                "sinks": [],
                "barriers": [],
                "variant_queries": [
                    {
                        "seed_finding_id": item["id"],
                        "sink_symbol": "system",
                        "property": "shell-command-injection",
                        "argument_index": 0,
                        "rationale": "Same variant shape.",
                    }
                    for item in seeds
                ],
            }
            findings, stats = collect_specification_evidence(
                root, seeds, specification, repository
            )
            variants = [
                finding
                for finding in findings
                if "ai-variant-mining" in finding["origins"]
            ]
            self.assertEqual(len(variants), 1)
            self.assertEqual(variants[0]["location"]["function"], "third")
            self.assertEqual(len(stats["verified_variant_patterns"]), 1)
            self.assertEqual(stats["variant_policy"]["merged_duplicate_queries"], 1)
            self.assertEqual(stats["variant_policy"]["executed_queries"], 1)

    def test_partial_static_coverage_searches_only_uncovered_paths(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "covered.c").write_text(
                "char *strcpy(char *dst, const char *src);\n"
                "void first(char *dst, char *src) { strcpy(dst, src); }\n",
                encoding="utf-8",
            )
            (root / "uncovered.c").write_text(
                "char *strcpy(char *dst, const char *src);\n"
                "void second(char *dst, char *other) { strcpy(dst, other); }\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            seed = finalize_finding(
                {
                    "kind": "unbounded-copy",
                    "severity": "high",
                    "confidence": 0.8,
                    "location": {"path": "covered.c", "line": 2, "function": "first"},
                    "sink": {
                        "symbol": "strcpy",
                        "reached": True,
                        "location": {"path": "covered.c", "line": 2, "function": "first"},
                    },
                    "origins": ["semgrep-ce"],
                    "evidence": [
                        {
                            "producer": "semgrep-ce",
                            "rule_id": "local.sast-lab.unbounded-strcpy",
                            "message": "Exact strcpy call-shape rule.",
                            "locations": [{"path": "covered.c", "line": 2}],
                        }
                    ],
                }
            )
            specification = {
                "focus_kinds": ["unbounded-copy"],
                "sources": [],
                "sinks": [
                    {
                        "symbol_pattern": "strcpy",
                        "property": "unbounded-copy",
                        "rationale": "Direct sink proposal.",
                    }
                ],
                "barriers": [],
                "variant_queries": [
                    {
                        "seed_finding_id": seed["id"],
                        "sink_symbol": "strcpy",
                        "property": "unbounded-copy",
                        "argument_index": 0,
                        "rationale": "Search only where the scanner did not succeed.",
                    }
                ],
            }
            findings, stats = collect_specification_evidence(
                root,
                [seed],
                specification,
                repository,
                allowed_paths={"covered.c", "uncovered.c"},
                static_tool_covered_paths={"semgrep-ce": {"covered.c"}},
            )
            variant = next(
                finding
                for finding in findings
                if "ai-variant-mining" in finding["origins"]
            )
            self.assertEqual(variant["location"]["path"], "uncovered.c")
            self.assertEqual(variant["metadata"]["tracked_value"], "other")
            self.assertEqual(stats["sink_patterns"], [])
            self.assertEqual(
                stats["verified_variant_patterns"][0]["search_paths"],
                ["uncovered.c"],
            )
            self.assertEqual(
                stats["variant_policy"]["partial_static_coverage_queries"], 1
            )
            self.assertEqual(stats["variant_sink_matches"], 2)
            self.assertEqual(stats["generated_variant_candidates"], 1)

    def test_standard_sink_argument_index_overrides_ai_proposal(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "copy.c").write_text(
                "char *strcpy(char *dst, const char *src);\n"
                "void first(char *dst, char *src) { strcpy(dst, src); }\n"
                "void second(char *dst2, char *src2) { strcpy(dst2, src2); }\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            seed = finalize_finding(
                {
                    "kind": "unbounded-copy",
                    "severity": "high",
                    "confidence": 0.8,
                    "location": {"path": "copy.c", "line": 2, "function": "first"},
                    "sink": {
                        "symbol": "strcpy",
                        "reached": True,
                        "location": {"path": "copy.c", "line": 2, "function": "first"},
                    },
                    "origins": ["ai-candidate"],
                    "evidence": [],
                }
            )
            specification = {
                "focus_kinds": ["unbounded-copy"],
                "sources": [],
                "sinks": [],
                "barriers": [],
                "variant_queries": [
                    {
                        "seed_finding_id": seed["id"],
                        "sink_symbol": "strcpy",
                        "property": "unbounded-copy",
                        "argument_index": 0,
                        "rationale": "AI proposed the destination argument.",
                    }
                ],
            }
            findings, stats = collect_specification_evidence(
                root, [seed], specification, repository
            )
            variant = next(
                finding
                for finding in findings
                if "ai-variant-mining" in finding["origins"]
            )
            self.assertEqual(variant["metadata"]["tracked_value"], "src2")
            self.assertEqual(
                stats["verified_variant_patterns"][0]["argument_index"], 1
            )
            self.assertEqual(
                stats["verified_variant_patterns"][0]["argument_index_source"],
                "deterministic-standard-sink-model",
            )
            self.assertEqual(
                stats["variant_policy"]["corrected_standard_argument_queries"], 1
            )

    def test_variant_query_cannot_change_seed_property(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "candidate.c").write_text(
                "int system(const char *command);\n"
                "void first(char *value) { system(value); }\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            seed = finalize_finding(
                {
                    "kind": "shell-command-injection",
                    "severity": "high",
                    "confidence": 0.8,
                    "location": {"path": "candidate.c", "line": 2},
                    "sink": {
                        "symbol": "system",
                        "reached": True,
                        "location": {"path": "candidate.c", "line": 2},
                    },
                    "origins": ["semgrep-ce"],
                    "evidence": [],
                }
            )
            specification = {
                "focus_kinds": [],
                "sources": [],
                "sinks": [],
                "barriers": [],
                "variant_queries": [
                    {
                        "seed_finding_id": seed["id"],
                        "sink_symbol": "system",
                        "property": "unbounded-copy",
                        "argument_index": 0,
                        "rationale": "Invalid property change.",
                    }
                ],
            }
            findings, stats = collect_specification_evidence(
                root, [seed], specification, repository
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["id"], seed["id"])
            self.assertEqual(stats["generated_variant_candidates"], 0)
            self.assertEqual(
                stats["rejected_nonliteral_patterns"]["variants"][0]["reason"],
                "property-does-not-match-seed",
            )


if __name__ == "__main__":
    unittest.main()
