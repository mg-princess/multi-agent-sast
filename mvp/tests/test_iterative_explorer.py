import tempfile
import textwrap
import unittest
from pathlib import Path

from token_sast.agent_backend import AgentCallResult, AgentUsage
from token_sast.agent_cache import AgentResponseCache, CachedAgentRuntime
from token_sast.agent_roles import MultiAgentCoordinator
from token_sast.graph import GraphQuerySession, RepositoryGraph
from token_sast.repository import RepositoryMap
from token_sast.statistics import RunStatistics


class ScriptedTurnBackend:
    name = "scripted-turn"
    model = "scripted-v1"
    mocked = True
    max_output_tokens = 256

    def __init__(self, seed_id):
        self.seed_id = seed_id
        self.calls = 0
        self.payloads = []

    @property
    def cache_identity(self):
        return "scripted-turn:v1"

    @property
    def reproducibility_metadata(self):
        return {}

    def call(self, *, role, instructions, payload, output_schema):
        del instructions, output_schema
        self.calls += 1
        self.payloads.append(payload)
        base = {
            "hypothesis": "bounded graph hypothesis",
            "tracked_value": "value",
            "source_control": "external-unproven",
            "sink_reached": False,
            "path_complete": False,
            "barrier_effective": False,
            "confidence": 0.4,
            "security_facts": [],
            "unresolved_edges": [],
            "evidence": [],
        }
        output = (
            base
            | {
                "action": "query",
                "tool": "get_callees",
                "function_id": self.seed_id,
                "stop_reason": None,
            }
            if self.calls == 1
            else base
            | {
                "action": "final",
                "tool": None,
                "function_id": None,
                "stop_reason": "no_new_security_facts",
            }
        )
        return AgentCallResult(
            output=output,
            usage=AgentUsage(10, 10, 20),
            backend=self.name,
            model=self.model,
            response_id=str(self.calls),
            duration_seconds=0.0,
            mocked=True,
        )


class IterativeExplorerTests(unittest.TestCase):
    def test_orchestrator_runs_query_observation_final_loop(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "flow.c").write_text(
                textwrap.dedent("""
                void leaf(char *value) { value[0] = 0; }
                void entry(char *value) { leaf(value); }
                """),
                encoding="utf-8",
            )
            graph = RepositoryGraph.from_repository_map(RepositoryMap.build(root))
            seed = next(item.id for item in graph.functions.values() if item.symbol == "entry")
            backend = ScriptedTurnBackend(seed)
            runtime = CachedAgentRuntime(backend, AgentResponseCache(root / "agent-cache.json"))
            coordinator = MultiAgentCoordinator(runtime, RunStatistics())
            finding = {
                "id": "finding-1",
                "kind": "out-of-bounds-write",
                "title": "candidate",
                "severity": "high",
                "confidence": 0.4,
                "uncertainty": 0.6,
                "location": {"path": "flow.c", "line": 2},
                "source": None,
                "sink": None,
                "path": [],
                "barriers": [],
                "required_conditions": [],
                "origins": ["test"],
                "evidence": [],
                "metadata": {},
            }
            analysis = coordinator.explore_iteratively(
                finding,
                {"function": {"symbol": "entry"}},
                {"sinks": []},
                GraphQuerySession(graph, max_queries=2, max_functions_disclosed=3),
                seed_function_id=seed,
            )
            self.assertEqual(backend.calls, 2)
            self.assertEqual(analysis["graph_exploration"]["queries"], 1)
            self.assertEqual(analysis["graph_exploration"]["stop_reason"], "no_new_security_facts")
            self.assertEqual(
                backend.payloads[0]["graph_session"]["analysis_context_id"],
                graph.analysis_context_id,
            )

    def test_invalid_model_graph_query_degrades_without_crashing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "flow.c").write_text("void entry(void) {}\n", encoding="utf-8")
            graph = RepositoryGraph.from_repository_map(RepositoryMap.build(root))
            seed = next(iter(graph.functions))
            backend = ScriptedTurnBackend("hallucinated-function-id")
            runtime = CachedAgentRuntime(backend, AgentResponseCache(root / "agent-cache.json"))
            coordinator = MultiAgentCoordinator(runtime, RunStatistics())
            finding = {
                "id": "finding-1", "kind": "null-dereference", "title": "candidate",
                "severity": "high", "confidence": 0.4, "uncertainty": 0.6,
                "location": {"path": "flow.c", "line": 1}, "source": None, "sink": None,
                "path": [], "barriers": [], "required_conditions": [], "origins": ["test"],
                "evidence": [], "metadata": {},
            }
            analysis = coordinator.explore_iteratively(
                finding, {"function": {"symbol": "entry"}}, {"sinks": []},
                GraphQuerySession(graph), seed_function_id=seed,
            )
            self.assertFalse(analysis["path_complete"])
            self.assertLessEqual(analysis["confidence"], 0.49)
            self.assertIn("graph_query_rejected", analysis["graph_exploration"]["stop_reason"])


if __name__ == "__main__":
    unittest.main()
