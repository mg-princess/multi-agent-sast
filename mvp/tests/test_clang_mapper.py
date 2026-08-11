import shutil
import tempfile
import textwrap
import unittest
from pathlib import Path

from token_sast.clang_mapper import ClangASTMapper, ClangMapperError
from token_sast.graph import SemanticBatchBuilder, shard_batch


@unittest.skipUnless(shutil.which("clang"), "clang is required")
class ClangASTMapperTests(unittest.TestCase):
    def test_direct_and_indirect_calls_are_distinguished(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "flow.c").write_text(
                textwrap.dedent(
                    """
                    void leaf(char *value) { value[0] = 0; }
                    void caller(char *value, void (*callback)(char *)) {
                        leaf(value);
                        callback(value);
                    }
                    """
                ),
                encoding="utf-8",
            )
            graph = ClangASTMapper(root).build(allow_regex_fallback=False)
            caller = next(item for item in graph.functions.values() if item.symbol == "caller")
            edges = graph.outgoing(caller.id)
            self.assertEqual(graph.mapper, "clang-ast-json")
            self.assertTrue(any(item.callee_symbol == "leaf" and item.callee_id for item in edges))
            self.assertTrue(any(item.kind == "indirect" and item.unresolved_reason == "indirect-call" for item in edges))

    def test_ast_callsite_arguments_parameters_and_array_capacity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "facts.c").write_text(
                textwrap.dedent(
                    """
                    #include <string.h>
                    void sink(char *input) { char target[32]; strcpy(target, input); }
                    void entry(char *external) { sink(external); }
                    """
                ),
                encoding="utf-8",
            )
            graph = ClangASTMapper(root).build(allow_regex_fallback=False)
            sink = next(item for item in graph.functions.values() if item.symbol == "sink")
            edge = next(item for item in graph.incoming(sink.id) if graph.functions[item.caller_id].symbol == "entry")
            self.assertEqual(edge.arguments[0]["expression"], "external")
            self.assertEqual(edge.parameter_bindings[0]["parameter"], "input")
            self.assertGreaterEqual(edge.callsite["line"], 3)
            target_fact = next(item for item in graph.value_facts[sink.id] if item["symbol"] == "target")
            self.assertEqual(target_fact["capacity_elements"], 32)
            self.assertEqual(target_fact["provenance"], "clang-ast-json")

    def test_function_pointer_target_is_resolved_from_caller_argument(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "callback.c").write_text(
                textwrap.dedent(
                    """
                    void sink(char *value) { value[0] = 0; }
                    void run(void (*callback)(char *), char *value) { callback(value); }
                    void entry(char *external) { run(sink, external); }
                    """
                ),
                encoding="utf-8",
            )
            graph = ClangASTMapper(root).build(allow_regex_fallback=False)
            run = next(item for item in graph.functions.values() if item.symbol == "run")
            edge = next(item for item in graph.outgoing(run.id) if item.callee_symbol == "callback")
            self.assertEqual(edge.kind, "resolved-indirect")
            self.assertEqual(graph.functions[edge.callee_id].symbol, "sink")
            self.assertEqual(edge.provenance, "argument-propagated-function-pointer")

    def test_macro_call_preserves_expansion_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "macro.c").write_text(
                "void sink(char *value) {(void)value;}\n"
                "#define CALL_SINK(v) sink(v)\n"
                "void entry(char *input) { CALL_SINK(input); }\n",
                encoding="utf-8",
            )
            graph = ClangASTMapper(root).build(allow_regex_fallback=False)
            entry = next(item for item in graph.functions.values() if item.symbol == "entry")
            edge = next(item for item in graph.outgoing(entry.id) if item.callee_symbol == "sink")
            self.assertEqual(edge.kind, "macro-direct")
            self.assertIsNotNone(edge.macro)

    def test_allowed_paths_exclude_unselected_broken_translation_unit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "selected.c").write_text("int entry(void) { return 0; }\n", encoding="utf-8")
            (root / "broken.c").write_text('#include "missing.h"\n', encoding="utf-8")
            graph = ClangASTMapper(root).build(
                allow_regex_fallback=False,
                allowed_paths={"selected.c"},
            )
            summary = next(item for item in graph.diagnostics if item["kind"] == "clang-summary")
            self.assertEqual(summary["successful_translation_units"], 1)
            self.assertEqual(summary["failed_translation_units"], 0)

    def test_cpp_overload_uses_ast_declaration_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "overload.cpp").write_text(
                textwrap.dedent(
                    """
                    void sink(int value) { (void)value; }
                    void sink(const char *value) { (void)value; }
                    void caller(void) { sink(7); }
                    """
                ),
                encoding="utf-8",
            )
            graph = ClangASTMapper(root).build(allow_regex_fallback=False)
            caller = next(item for item in graph.functions.values() if item.symbol == "caller")
            edge = next(item for item in graph.outgoing(caller.id) if item.callee_symbol == "sink")
            self.assertIsNotNone(edge.callee_id)
            self.assertIn("int", graph.functions[edge.callee_id].signature)
            self.assertIsNone(edge.unresolved_reason)

    def test_recursive_component_is_not_split_across_shards(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "recursive.c").write_text(
                textwrap.dedent(
                    """
                    void b(char *value);
                    void a(char *value) { b(value); system(value); }
                    void b(char *value) { a(value); }
                    """
                ),
                encoding="utf-8",
            )
            graph = ClangASTMapper(root).build(allow_regex_fallback=False)
            batch = next(
                item for item in SemanticBatchBuilder(graph).build_catalog()
                if graph.functions[item.entry_point.function_id].symbol == "a"
                and item.property == "shell-command-injection"
            )
            shards = shard_batch(graph, batch, max_functions=1)
            self.assertEqual(len(shards), 1)
            self.assertEqual(len(shards[0].function_ids), 2)
            self.assertTrue(shards[0].oversized_single_component)
            self.assertTrue(all(item.edge_id for item in batch.critical_operations))

    def test_cross_translation_unit_overload_uses_type_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "api.h").write_text(
                "void sink(int value);\nvoid sink(const char *value);\n",
                encoding="utf-8",
            )
            (root / "defs.cpp").write_text(
                '#include "api.h"\nvoid sink(int value) {(void)value;}\nvoid sink(const char *value) {(void)value;}\n',
                encoding="utf-8",
            )
            (root / "caller.cpp").write_text(
                '#include "api.h"\nvoid caller(void) { sink(1); }\n',
                encoding="utf-8",
            )
            graph = ClangASTMapper(root).build(allow_regex_fallback=False)
            caller = next(item for item in graph.functions.values() if item.symbol == "caller")
            edge = next(item for item in graph.outgoing(caller.id) if item.callee_symbol == "sink")
            self.assertIsNotNone(edge.callee_id)
            self.assertEqual(graph.functions[edge.callee_id].signature, "void (int)")

    def test_ast_success_discards_comment_only_regex_critical_operation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "comment.c").write_text(
                "void entry(char *value) { /* system(value); */ (void)value; }\n",
                encoding="utf-8",
            )
            graph = ClangASTMapper(root).build(allow_regex_fallback=False)
            self.assertEqual(graph.critical_operations, [])
            self.assertEqual(SemanticBatchBuilder(graph).build_catalog(), [])

    def test_compile_command_directory_controls_relative_include_flags(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "include").mkdir()
            (root / "build").mkdir()
            (root / "include" / "generated.h").write_text("#define VALUE 7\n", encoding="utf-8")
            source = root / "src" / "uses_generated.c"
            source.write_text('#include "generated.h"\nint entry(void) { return VALUE; }\n', encoding="utf-8")
            (root / "compile_commands.json").write_text(
                '[{"directory":"' + str(root / "build") + '","file":"' + str(source) + '","arguments":["clang","-I../include","-c","' + str(source) + '"]}]',
                encoding="utf-8",
            )
            graph = ClangASTMapper(root).build(allow_regex_fallback=False)
            self.assertEqual(graph.mapper, "clang-ast-json")
            self.assertTrue(any(item.symbol == "entry" for item in graph.functions.values()))

    def test_compile_database_plugin_loading_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "sample.c"
            source.write_text("int entry(void) { return 0; }\n", encoding="utf-8")
            (root / "compile_commands.json").write_text(
                '[{"directory":"' + str(root) + '","file":"' + str(source)
                + '","arguments":["clang","-Xclang","-load","-Xclang","evil.so","'
                + str(source) + '"]}]',
                encoding="utf-8",
            )
            with self.assertRaises(ClangMapperError):
                ClangASTMapper(root).build(allow_regex_fallback=False)

    def test_build_profile_changes_analysis_context_and_batch_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "conditional.c"
            source.write_text(
                "void entry(char *value) {\n#if ENABLE_SINK\n system(value);\n#else\n (void)value;\n#endif\n}\n",
                encoding="utf-8",
            )

            def build(enabled):
                (root / "compile_commands.json").write_text(
                    '[{"directory":"' + str(root) + '","file":"' + str(source)
                    + '","arguments":["clang","-DENABLE_SINK=' + str(enabled)
                    + '","-c","' + str(source) + '"]}]',
                    encoding="utf-8",
                )
                return ClangASTMapper(root).build(allow_regex_fallback=False)

            enabled_graph = build(1)
            alternate_enabled_graph = build(2)
            disabled_graph = build(0)
            self.assertEqual(enabled_graph.repository_id, disabled_graph.repository_id)
            self.assertNotEqual(enabled_graph.analysis_context_id, disabled_graph.analysis_context_id)
            enabled_batches = SemanticBatchBuilder(enabled_graph).build_catalog()
            alternate_batches = SemanticBatchBuilder(alternate_enabled_graph).build_catalog()
            self.assertTrue(enabled_batches)
            self.assertNotEqual(enabled_batches[0].id, alternate_batches[0].id)
            self.assertFalse(SemanticBatchBuilder(disabled_graph).build_catalog())


if __name__ == "__main__":
    unittest.main()
