from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from token_sast.agent_backend import AgentCallResult, AgentUsage
from token_sast.agent_cache import AgentResponseCache, CachedAgentRuntime
from token_sast.graph import RepositoryGraph
from token_sast.normalizers import load_candidates
from token_sast.pipeline import PipelineConfig, run_pipeline
from token_sast.repository import RepositoryMap
from token_sast.schema import merge_findings


PROJECT_ROOT = Path(__file__).resolve().parents[2]
EXPERIMENT = PROJECT_ROOT / "experiments" / "sast-tools"


class _RecordingBackend:
    name = "recording-test"
    model = "recording-v1"
    mocked = True
    max_output_tokens = 128

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    @property
    def cache_identity(self) -> str:
        return "recording-test:v1"

    @property
    def reproducibility_metadata(self) -> dict[str, Any]:
        return {
            "model_reference": self.model,
            "model_reference_type": "test",
            "persistent_cache_policy": "test",
            "warning": None,
            "response_settings": {},
            "cache_identity_sha256": "test",
        }

    def call(
        self,
        *,
        role: str,
        instructions: str,
        payload: dict[str, Any],
        output_schema: dict[str, Any],
    ) -> AgentCallResult:
        del instructions, output_schema
        self.calls.append({"role": role, "payload": json.loads(json.dumps(payload))})
        finding = payload.get("finding") or {}
        if role == "repository_specification":
            output = {
                "model_version": "recording-v1",
                "focus_kinds": ["out-of-bounds-write"],
                "sources": [],
                "sinks": [],
                "barriers": [],
                "wrapper_sinks": [],
                "variant_queries": [],
                "notes": ["bounded test scope"],
            }
        elif role == "candidate_explorer":
            output = {
                "hypothesis": "The selected sink is reachable.",
                "tracked_value": None,
                "source_control": "not-external",
                "sink_reached": True,
                "path_complete": True,
                "barrier_effective": False,
                "confidence": 0.95,
                "security_facts": ["selected batch only"],
                "unresolved_edges": [],
                "evidence": ["bounded function summary"],
            }
        elif role == "path_validator":
            output = {
                "verdict": "confirmed",
                "confidence": 0.95,
                "rationale": "The bounded fixture condition is satisfied.",
                "source_control": "not-external",
                "sink_reachable": True,
                "barrier_effective": False,
                "path_complete": True,
                "required_conditions": [
                    {
                        "condition": condition,
                        "state": "satisfied",
                        "evidence": "bounded fixture evidence",
                    }
                    for condition in finding.get("required_conditions", [])
                ],
                "assumptions": [],
            }
        elif role == "judge_reporter":
            output = {
                "decisions": [
                    {
                        "finding_id": item["id"],
                        "disposition": "report",
                        "severity": item["severity"],
                        "confidence": item["confidence"],
                        "summary": item["title"],
                        "rationale": "The selected batch evidence is internally consistent.",
                    }
                    for item in payload["findings"]
                ],
                "run_summary": "One selected finding was reviewed.",
                "unresolved_risks": [],
            }
        else:
            raise AssertionError(f"unexpected role: {role}")
        return AgentCallResult(
            output=output,
            usage=AgentUsage(input_tokens=10, output_tokens=5, total_tokens=15),
            backend=self.name,
            model=self.model,
            response_id=f"recording:{role}",
            duration_seconds=0.0,
            mocked=True,
        )


class SelectedBatchScopeTests(unittest.TestCase):
    def _selection(self, directory: Path) -> tuple[Path, str, str]:
        repository_map = RepositoryMap.build(EXPERIMENT)
        graph = RepositoryGraph.from_repository_map(repository_map)
        raw, _ = load_candidates(
            EXPERIMENT / "results" / "raw-results.json",
            EXPERIMENT / "results" / "semgrep-results.json",
            EXPERIMENT / "ai-candidates.json",
            EXPERIMENT,
        )
        findings, _ = merge_findings(repository_map.attach_functions(raw))
        finding = next(item for item in findings if item["kind"] == "out-of-bounds-write")
        node = graph.function_by_location(
            finding["location"]["path"], finding["location"]["line"]
        )
        self.assertIsNotNone(node)
        batch_id = "batch-selected-test"
        selection = {
            "selection_deferred": False,
            "selection_policy_version": "test-policy-v1",
            "repository": {"repository_id": repository_map.repository_id},
            "selected_batches": [
                {
                    "batch_id": batch_id,
                    "property": finding["kind"],
                    "entry_point": {
                        "symbol": node.symbol,
                        "path": node.path,
                        "line": node.start_line,
                    },
                    "function_ids": [node.id],
                    "functions": [node.to_dict()],
                    "tool_finding_ids": [finding["id"]],
                }
            ],
        }
        path = directory / "selection.json"
        path.write_text(json.dumps(selection), encoding="utf-8")
        return path, batch_id, finding["id"]

    def test_selected_batch_scopes_all_agent_payloads_and_warm_cache(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            selection_path, batch_id, finding_id = self._selection(directory)
            backend = _RecordingBackend()
            runtime = CachedAgentRuntime(
                backend, AgentResponseCache(directory / "agent-cache.json")
            )
            base = PipelineConfig(
                analysis_root=EXPERIMENT,
                raw_results=EXPERIMENT / "results" / "raw-results.json",
                semgrep_results=EXPERIMENT / "results" / "semgrep-results.json",
                ai_candidates=EXPERIMENT / "ai-candidates.json",
                cache_path=directory / "function-cache.json",
                output_path=directory / "cold.json",
                batch_selection_path=selection_path,
                selected_batch_ids=(batch_id,),
                judge_routing_mode="always",
            )
            cold = run_pipeline(base, runtime)
            self.assertEqual([item["id"] for item in cold["findings"]], [finding_id])
            self.assertEqual(cold["batch_scope"]["candidates_after_scope"], 1)
            self.assertEqual(cold["semantic_batch_plan"]["selected_batch_ids"], [batch_id])
            self.assertFalse(cold["semantic_batch_plan"]["selection_deferred"])
            self.assertEqual(
                [call["role"] for call in backend.calls],
                [
                    "repository_specification",
                    "candidate_explorer",
                    "path_validator",
                    "judge_reporter",
                ],
            )
            specification_payload = backend.calls[0]["payload"]
            self.assertEqual(specification_payload["repository"]["function_count"], 1)
            self.assertEqual(len(specification_payload["candidate_seeds"]), 1)
            self.assertEqual(
                specification_payload["candidate_seeds"][0]["location"]["path"],
                specification_payload["repository"]["functions"][0]["path"],
            )
            self.assertEqual(
                specification_payload["selected_batch_scope"]["batch_ids"], [batch_id]
            )
            for call in backend.calls[1:]:
                findings = (
                    call["payload"]["findings"]
                    if call["role"] == "judge_reporter"
                    else [call["payload"]["finding"]]
                )
                self.assertTrue(
                    all(item["selected_batch_refs"] == [batch_id] for item in findings)
                )
            self.assertEqual(
                cold["multi_agent"]["deterministic_collection"]["search_scope"],
                {
                    "mode": "selected-paths",
                    "paths": [specification_payload["repository"]["functions"][0]["path"]],
                },
            )

            warm_config = PipelineConfig(**{**base.__dict__, "output_path": directory / "warm.json"})
            warm = run_pipeline(warm_config, runtime)
            self.assertEqual(len(backend.calls), 4)
            self.assertEqual(warm["statistics"]["totals"]["agent_calls"], 0)
            self.assertEqual(warm["statistics"]["agent_cache"]["hits"], 4)
            self.assertEqual(warm["statistics"]["cache"]["hits"], 1)

    def test_selection_repository_identity_must_match(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            selection_path, _, _ = self._selection(directory)
            payload = json.loads(selection_path.read_text(encoding="utf-8"))
            payload["repository"]["repository_id"] = "wrong-repository"
            selection_path.write_text(json.dumps(payload), encoding="utf-8")
            config = PipelineConfig(
                analysis_root=EXPERIMENT,
                raw_results=EXPERIMENT / "results" / "raw-results.json",
                semgrep_results=EXPERIMENT / "results" / "semgrep-results.json",
                ai_candidates=EXPERIMENT / "ai-candidates.json",
                cache_path=directory / "cache.json",
                batch_selection_path=selection_path,
            )
            with self.assertRaisesRegex(ValueError, "repository_id"):
                run_pipeline(config)

    def test_full_function_ablation_discloses_body_without_changing_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            selection_path, batch_id, _ = self._selection(directory)
            backend = _RecordingBackend()
            result = run_pipeline(
                PipelineConfig(
                    analysis_root=EXPERIMENT,
                    raw_results=EXPERIMENT / "results" / "raw-results.json",
                    semgrep_results=EXPERIMENT / "results" / "semgrep-results.json",
                    ai_candidates=EXPERIMENT / "ai-candidates.json",
                    cache_path=directory / "function-cache.json",
                    batch_selection_path=selection_path,
                    selected_batch_ids=(batch_id,),
                    judge_routing_mode="always",
                    code_disclosure_mode="full-function",
                    reuse_function_summaries=False,
                ),
                CachedAgentRuntime(
                    backend, AgentResponseCache(directory / "agent-cache.json")
                ),
            )
            explorer = next(
                call for call in backend.calls if call["role"] == "candidate_explorer"
            )
            disclosed = explorer["payload"]["function_summary"][
                "ablation_full_function"
            ]
            self.assertIn("body", disclosed)
            self.assertEqual(disclosed["purpose"], "naive-cold-ablation-only")
            self.assertEqual(result["policy"]["progressive_disclosure"], "full-function")
            self.assertFalse(result["policy"]["reuse_function_summaries"])

    def test_invalid_disclosure_mode_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            config = PipelineConfig(
                analysis_root=EXPERIMENT,
                raw_results=EXPERIMENT / "results" / "raw-results.json",
                semgrep_results=EXPERIMENT / "results" / "semgrep-results.json",
                ai_candidates=EXPERIMENT / "ai-candidates.json",
                cache_path=directory / "cache.json",
                code_disclosure_mode="whole-repository",
            )
            with self.assertRaisesRegex(ValueError, "code_disclosure_mode"):
                run_pipeline(config)


if __name__ == "__main__":
    unittest.main()
