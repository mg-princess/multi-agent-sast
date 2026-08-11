from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from token_sast.cache import FunctionSummaryCache
from token_sast.exploration import expand_callee_summaries
from token_sast.repository import RepositoryMap


class OnDemandExplorationTests(unittest.TestCase):
    def test_summary_discloses_bounded_file_scope_initializer_for_tracked_value(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "format.c").write_text(
                'char Usage[] =\n  "fixed %s text";\n'
                "int main(void) { printf(Usage); return 0; }\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            summary = repository.summarize(
                repository.functions_named("main")[0],
                tracked_value="Usage",
                property_name="uncontrolled-format-string",
            )
            definition = summary["external_value_definitions"]
            self.assertEqual([item["line"] for item in definition], [1, 2])
            self.assertIn('"fixed %s text";', definition[1]["text"])
            self.assertLessEqual(len(definition), 8)

    def test_unbounded_copy_summary_prioritizes_capacity_and_sink_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            filler = "\n".join(f"  int unrelated_{index} = {index};" for index in range(20))
            (root / "copy.c").write_text(
                "void copy_value(const char *source) {\n"
                "  char destination[16];\n"
                f"{filler}\n"
                "  if (strlen(source) < sizeof(destination))\n"
                "    strcpy(destination, source);\n"
                "}\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            summary = repository.summarize(
                repository.functions_named("copy_value")[0],
                tracked_value="source",
                property_name="unbounded-copy",
            )
            evidence = {item["text"] for item in summary["evidence_lines"]}
            self.assertIn("char destination[16];", evidence)
            self.assertIn("strcpy(destination, source);", evidence)
            self.assertTrue(any("sizeof(destination)" in item for item in evidence))
            self.assertLessEqual(len(evidence), 12)

    def test_summary_bridges_short_tracked_value_path_without_full_function(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "flow.c").write_text(
                "void selected(int size) {\n"
                "  char *buffer = malloc(size);\n"
                "  int *params = (int *)buffer;\n"
                "  int unrelated = size + 1;\n"
                "  unrelated += 2;\n"
                "  if (size > 0) unrelated++;\n"
                "  *params = unrelated;\n"
                "}\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            record = repository.functions_named("selected")[0]
            summary = repository.summarize(
                record,
                tracked_value="params",
                property_name="null-dereference",
            )
            context = {item["line"]: item["text"] for item in summary["path_context_lines"]}
            evidence = {item["text"] for item in summary["evidence_lines"]}
            self.assertIn("char *buffer = malloc(size);", evidence)
            self.assertIn("int *params = (int *)buffer;", context.values())
            self.assertIn("*params = unrelated;", context.values())
            self.assertIn("int unrelated = size + 1;", context.values())
            self.assertLessEqual(summary["disclosed_line_count"], 24)

    def test_tracked_value_callee_is_expanded_once_then_reused_from_cache(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            source = root / "flow.c"
            source.write_text(
                "void leaf(int *target) { *target = 1; }\n"
                "void helper(int *pointer) { leaf(pointer); }\n"
                "void caller(int *value) { helper(value); }\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            caller = repository.functions_named("caller")[0]
            primary = repository.summarize(
                caller,
                tracked_value="value",
                property_name="null-dereference",
            )
            cache = FunctionSummaryCache(root / "cache.json")

            cold = expand_callee_summaries(
                repository,
                cache,
                primary,
                tracked_value="value",
                property_name="null-dereference",
                remaining_disclosures=2,
            )
            self.assertEqual(
                [
                    item["function"]["symbol"]
                    for item in cold["summary"]["related_function_summaries"]
                ],
                ["helper", "leaf"],
            )
            self.assertEqual(len(cold["disclosures"]), 2)
            self.assertEqual(cold["unresolved_edges"], [])

            warm = expand_callee_summaries(
                repository,
                cache,
                primary,
                tracked_value="value",
                property_name="null-dereference",
                remaining_disclosures=0,
            )
            self.assertEqual(len(warm["summary"]["related_function_summaries"]), 2)
            self.assertEqual(warm["disclosures"], [])
            self.assertEqual(cache.stats()["hits"], 2)

    def test_untracked_callee_is_not_disclosed(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "flow.c").write_text(
                "void helper(int *other) { *other = 1; }\n"
                "void caller(int *value, int *other) { helper(other); (void)value; }\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            caller = repository.functions_named("caller")[0]
            primary = repository.summarize(
                caller,
                tracked_value="value",
                property_name="null-dereference",
            )
            output = expand_callee_summaries(
                repository,
                FunctionSummaryCache(root / "cache.json"),
                primary,
                tracked_value="value",
                property_name="null-dereference",
                remaining_disclosures=1,
            )
            self.assertEqual(output["summary"]["related_function_summaries"], [])
            self.assertEqual(output["unresolved_edges"], [])
            self.assertEqual(
                output["pruned_edges"][0]["resolution"],
                "not-scheduled-no-tracked-flow",
            )

    def test_selected_batch_boundary_prevents_out_of_scope_disclosure(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "flow.c").write_text(
                "void outside(int *pointer) { *pointer = 1; }\n"
                "void selected(int *value) { outside(value); }\n",
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            selected = repository.functions_named("selected")[0]
            primary = repository.summarize(
                selected,
                tracked_value="value",
                property_name="null-dereference",
            )
            output = expand_callee_summaries(
                repository,
                FunctionSummaryCache(root / "cache.json"),
                primary,
                tracked_value="value",
                property_name="null-dereference",
                remaining_disclosures=5,
                allowed_functions=frozenset(
                    {
                        (
                            selected.path,
                            selected.name,
                            selected.start_line,
                            selected.end_line,
                        )
                    }
                ),
            )
            self.assertEqual(output["disclosures"], [])
            self.assertFalse(output["budget_exhausted"])
            self.assertEqual(
                output["pruned_edges"][0]["resolution"],
                "selected-batch-boundary",
            )


if __name__ == "__main__":
    unittest.main()
