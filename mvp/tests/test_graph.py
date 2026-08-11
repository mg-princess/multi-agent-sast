import tempfile
import textwrap
import unittest
from pathlib import Path

from token_sast.graph import (
    GraphQueryBudgetExceeded,
    GraphQuerySession,
    RepositoryGraph,
    SemanticBatchBuilder,
    shard_batch,
)
from token_sast.repository import RepositoryMap


class RepositoryGraphTests(unittest.TestCase):
    def _build(self, source: str):
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name)
        (root / "flow.c").write_text(textwrap.dedent(source), encoding="utf-8")
        repository_map = RepositoryMap.build(root)
        return temporary, repository_map, RepositoryGraph.from_repository_map(repository_map)

    def test_ep_to_co_intersection_excludes_unrelated_reachable_branch(self):
        temporary, _, graph = self._build(
            """
            #include <stdlib.h>
            void sinker(char *v) { system(v); }
            void branch(char *v) { v[0] = 'x'; }
            void helper(char *v) { sinker(v); branch(v); }
            void entry(char *v) { helper(v); }
            void unrelated(void) { branch(0); }
            """
        )
        self.addCleanup(temporary.cleanup)
        entry = next(item for item in graph.entry_points if graph.functions[item.function_id].symbol == "entry")
        batch = next(
            item
            for item in SemanticBatchBuilder(graph).build_catalog()
            if item.entry_point.id == entry.id and item.property == "shell-command-injection"
        )
        symbols = {graph.functions[item].symbol for item in batch.function_ids}
        self.assertEqual(symbols, {"entry", "helper", "sinker"})

    def test_shards_are_bounded_and_preserve_boundary_edges(self):
        temporary, _, graph = self._build(
            """
            void c(char *v) { system(v); }
            void b(char *v) { c(v); }
            void a(char *v) { b(v); }
            """
        )
        self.addCleanup(temporary.cleanup)
        batch = next(
            item for item in SemanticBatchBuilder(graph).build_catalog()
            if graph.functions[item.entry_point.function_id].symbol == "a"
        )
        shards = shard_batch(graph, batch, max_functions=1)
        self.assertEqual(len(shards), 3)
        self.assertTrue(shards[0].outbound_edge_ids)
        self.assertTrue(shards[1].inbound_edge_ids)

    def test_graph_query_session_enforces_duplicate_and_count_limits(self):
        temporary, _, graph = self._build("void b(void) {}\nvoid a(void) { b(); }\n")
        self.addCleanup(temporary.cleanup)
        a_id = next(item.id for item in graph.functions.values() if item.symbol == "a")
        session = GraphQuerySession(graph, max_queries=1, max_functions_disclosed=2)
        result = session.query("get_callees", a_id)
        self.assertEqual(len(result["related_functions"]), 1)
        with self.assertRaises(GraphQueryBudgetExceeded):
            session.query("get_callees", a_id)

    def test_caller_trace_remaps_parameter_names_across_functions(self):
        temporary, _, graph = self._build(
            """
            void sink(char *value) { strcpy((char[8]){0}, value); }
            void middle(char *payload) { sink(payload); }
            void entry(char *external) { middle(external); }
            """
        )
        self.addCleanup(temporary.cleanup)
        sink_id = next(item.id for item in graph.functions.values() if item.symbol == "sink")
        trace = graph.trace_callers(sink_id, "value", max_depth=4)
        self.assertTrue(trace["traces"])
        steps = trace["traces"][0]["steps"]
        self.assertEqual(
            [(item["parameter"], item["upstream_tracked_value"]) for item in steps],
            [("value", "payload"), ("payload", "external")],
        )

    def test_graph_query_value_facts_and_caller_trace_are_bounded(self):
        temporary, _, graph = self._build(
            """
            void sink(char *value) { char target[16]; strcpy(target, value); }
            void entry(char *source) { sink(source); }
            """
        )
        self.addCleanup(temporary.cleanup)
        sink_id = next(item.id for item in graph.functions.values() if item.symbol == "sink")
        facts = GraphQuerySession(
            graph, max_queries=2, max_functions_disclosed=3, tracked_value="target"
        ).query("get_value_facts", sink_id)
        self.assertEqual(facts["value_facts"][0]["capacity_elements"], 16)
        trace_session = GraphQuerySession(
            graph, max_queries=2, max_functions_disclosed=3, tracked_value="value"
        )
        result = trace_session.query("trace_callers", sink_id)
        self.assertEqual(result["caller_trace"]["traces"][0]["steps"][0]["upstream_tracked_value"], "source")

    def test_source_callsite_offsets_survive_comments_and_literals(self):
        temporary, _, graph = self._build(
            '''
            void sink(char *value) { (void)value; }
            void entry(char *value) {
                puts("sink(fake)"); /* sink(commented); */
                sink(value);
            }
            '''
        )
        self.addCleanup(temporary.cleanup)
        entry_id = next(item.id for item in graph.functions.values() if item.symbol == "entry")
        sink_edges = [item for item in graph.outgoing(entry_id) if item.callee_symbol == "sink"]
        self.assertEqual(len(sink_edges), 1)
        self.assertEqual(sink_edges[0].arguments[0]["expression"], "value")

    def test_registered_static_handler_is_entry_point_not_registrar(self):
        temporary, _, graph = self._build(
            """
            static void handler(char *value) { system(value); }
            static void setup(void) { register_callback(handler); }
            """
        )
        self.addCleanup(temporary.cleanup)
        entry_symbols = {
            graph.functions[item.function_id].symbol: item.kind for item in graph.entry_points
        }
        self.assertEqual(entry_symbols.get("handler"), "callback-handler")
        self.assertNotIn("setup", entry_symbols)

    def test_callback_registration_in_comment_does_not_create_entry_point(self):
        temporary, _, graph = self._build(
            """
            static void handler(char *value) { system(value); }
            static void setup(void) { /* register_callback(handler); */ }
            """
        )
        self.addCleanup(temporary.cleanup)
        entry_symbols = {graph.functions[item.function_id].symbol for item in graph.entry_points}
        self.assertNotIn("handler", entry_symbols)

    def test_callback_position_heuristic_keeps_all_function_candidates(self):
        temporary, _, graph = self._build(
            """
            static void handler(char *value) { system(value); }
            static void owner(void) {}
            static void setup(void) { register_callback(handler, owner); }
            """
        )
        self.addCleanup(temporary.cleanup)
        entry_points = {
            graph.functions[item.function_id].symbol: item
            for item in graph.entry_points
        }
        self.assertIn("handler", entry_points)
        self.assertIn("owner", entry_points)
        self.assertEqual(entry_points["handler"].confidence, 0.55)


if __name__ == "__main__":
    unittest.main()
