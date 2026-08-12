from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from token_sast.agent_backend import (
    AgentCallResult,
    AgentUsage,
    OpenAIResponsesBackend,
    ReplayAgentBackend,
)
from token_sast.agent_cache import AgentResponseCache, CachedAgentRuntime
from token_sast.agent_roles import MultiAgentCoordinator
from token_sast.pipeline import PipelineConfig, run_pipeline
from token_sast.schema import finalize_finding
from token_sast.statistics import RunStatistics


PROJECT_ROOT = Path(__file__).resolve().parents[2]
EXPERIMENT = PROJECT_ROOT / "experiments" / "sast-tools"


class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, object]) -> None:
        self.payload = payload

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self) -> bytes:
        return json.dumps(self.payload).encode("utf-8")


class MultiAgentTests(unittest.TestCase):
    def config(self, directory: Path, output: str) -> PipelineConfig:
        return PipelineConfig(
            analysis_root=EXPERIMENT,
            raw_results=EXPERIMENT / "results" / "raw-results.json",
            semgrep_results=EXPERIMENT / "results" / "semgrep-results.json",
            ai_candidates=EXPERIMENT / "ai-candidates.json",
            cache_path=directory / "function-cache.json",
            output_path=directory / output,
        )

    def runtime(self, directory: Path) -> CachedAgentRuntime:
        return CachedAgentRuntime(
            ReplayAgentBackend(EXPERIMENT / "agent-replay.json"),
            AgentResponseCache(directory / "agent-cache.json"),
        )

    def test_replay_executes_four_roles_and_warm_cache_avoids_agent_calls(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            first = run_pipeline(self.config(directory, "cold.json"), self.runtime(directory))
            self.assertTrue(first["multi_agent"]["enabled"])
            self.assertTrue(first["multi_agent"]["mocked"])
            self.assertEqual(first["statistics"]["totals"]["agent_calls"], 14)
            self.assertEqual(first["statistics"]["agent_cache"]["misses"], 14)
            self.assertEqual(len(first["findings"]), 6)
            self.assertEqual(
                len(first["statistics"]["specification_collection"]["sink_patterns"]), 4
            )
            self.assertEqual(
                len(
                    first["statistics"]["specification_collection"][
                        "skipped_covered_sink_patterns"
                    ]
                ),
                0,
            )
            self.assertGreater(
                first["statistics"]["specification_collection"]["attached_evidence"], 0
            )
            self.assertTrue(
                all(
                    "ai-specification" in finding["origins"]
                    for finding in first["findings"]
                    if finding["kind"]
                    in {
                        "double-free",
                        "unbounded-copy",
                        "uncontrolled-format-string",
                        "shell-command-injection",
                    }
                )
            )
            self.assertTrue(
                all("candidate_explorer" in finding["metadata"] for finding in first["findings"])
            )
            self.assertTrue(
                all(finding["metadata"]["judge_reporter"]["decision"]["disposition"] == "report" for finding in first["findings"])
            )
            self.assertEqual(first["statistics"]["judge_routing"]["ai_candidates"], 3)
            self.assertEqual(first["statistics"]["judge_routing"]["deterministic_candidates"], 3)
            self.assertEqual(
                first["statistics"]["roles"]["judge_reporter"]["candidates_in"], 3
            )

            second = run_pipeline(self.config(directory, "warm.json"), self.runtime(directory))
            self.assertEqual(second["statistics"]["totals"]["agent_calls"], 0)
            self.assertEqual(second["statistics"]["agent_cache"]["hits"], 14)
            self.assertEqual(second["statistics"]["cache"]["hits"], 6)
            self.assertTrue(second["multi_agent"]["judge_reporter"]["cached"])
            self.assertGreater(second["statistics"]["agent_cache"]["saved_tokens"], 0)

    def test_openai_backend_sends_strict_non_stored_responses_request(self) -> None:
        response_output = {
            "value": "ok",
        }
        fake_response = {
            "id": "resp_test",
            "status": "completed",
            "model": "gpt-test",
            "output": [
                {
                    "type": "message",
                    "content": [{"type": "output_text", "text": json.dumps(response_output)}],
                }
            ],
            "usage": {"input_tokens": 10, "output_tokens": 4, "total_tokens": 14},
        }
        captured: dict[str, object] = {}

        def fake_urlopen(request: object, timeout: float) -> _FakeHTTPResponse:
            captured["request"] = request
            captured["timeout"] = timeout
            return _FakeHTTPResponse(fake_response)

        backend = OpenAIResponsesBackend(api_key="test-secret", model="gpt-test", timeout_seconds=7)
        schema = {
            "type": "object",
            "additionalProperties": False,
            "properties": {"value": {"type": "string"}},
            "required": ["value"],
        }
        with patch("urllib.request.urlopen", fake_urlopen):
            result = backend.call(
                role="test_role",
                instructions="Return the schema.",
                payload={"input": "bounded"},
                output_schema=schema,
            )
        request = captured["request"]
        request_payload = json.loads(request.data.decode("utf-8"))
        self.assertFalse(request_payload["store"])
        self.assertTrue(request_payload["text"]["format"]["strict"])
        self.assertEqual(request_payload["text"]["format"]["type"], "json_schema")
        self.assertEqual(result.output, response_output)
        self.assertEqual(result.usage.total_tokens, 14)
        self.assertFalse(result.mocked)

    def test_openai_cache_identity_includes_response_affecting_settings(self) -> None:
        short = OpenAIResponsesBackend(
            api_key="test-secret", model="gpt-5.6-2026-08-01", max_output_tokens=32
        )
        long = OpenAIResponsesBackend(
            api_key="test-secret", model="gpt-5.6-2026-08-01", max_output_tokens=2_048
        )
        self.assertNotEqual(short.cache_identity, long.cache_identity)
        self.assertNotEqual(
            short.reproducibility_metadata["response_settings"],
            long.reproducibility_metadata["response_settings"],
        )
        self.assertNotEqual(
            short.reproducibility_metadata["cache_identity_sha256"],
            long.reproducibility_metadata["cache_identity_sha256"],
        )
        self.assertNotIn("test-secret", short.cache_identity)
        self.assertIn('"store":false', short.cache_identity)

    def test_openai_reproducibility_metadata_distinguishes_alias_and_snapshot(self) -> None:
        alias = OpenAIResponsesBackend(api_key="test-secret", model="gpt-5.6")
        snapshot = OpenAIResponsesBackend(
            api_key="test-secret", model="gpt-5.6-2026-08-01"
        )
        self.assertEqual(
            alias.reproducibility_metadata["model_reference_type"], "alias-or-unversioned"
        )
        self.assertIsNotNone(alias.reproducibility_metadata["warning"])
        self.assertEqual(
            snapshot.reproducibility_metadata["model_reference_type"], "dated-snapshot"
        )
        self.assertIsNone(snapshot.reproducibility_metadata["warning"])

    def test_pipeline_exposes_replay_reproducibility_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            output = run_pipeline(self.config(directory, "result.json"), self.runtime(directory))
            metadata = output["multi_agent"]["reproducibility"]
            self.assertEqual(metadata["model_reference_type"], "content-addressed-replay")
            self.assertIsNone(metadata["warning"])
            self.assertIn("replay_fixture_sha256", metadata["response_settings"])

    def test_low_risk_candidate_skips_explorer_and_validator_agents(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            experiment = directory / "experiment"
            fixtures = experiment / "fixtures"
            results = experiment / "results"
            fixtures.mkdir(parents=True)
            results.mkdir()
            (fixtures / "safe.c").write_text(
                "void safe_log(const char *input) { (void)input; }\n", encoding="utf-8"
            )
            (results / "raw-results.json").write_text(
                json.dumps({"results": []}), encoding="utf-8"
            )
            (results / "semgrep-results.json").write_text(
                json.dumps({"results": []}), encoding="utf-8"
            )
            (experiment / "ai-candidates.json").write_text(
                json.dumps(
                    {
                        "findings": [
                            {
                                "kind": "shell-command-injection",
                                "severity": "low",
                                "confidence": 0.8,
                                "uncertainty": 0.2,
                                "location": {"path": "fixtures/safe.c", "line": 1},
                                "sink": {
                                    "symbol": "project_log",
                                    "reached": False,
                                    "location": {"path": "fixtures/safe.c", "line": 1},
                                },
                                "origins": ["ai-candidate"],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            config = PipelineConfig(
                analysis_root=experiment,
                raw_results=results / "raw-results.json",
                semgrep_results=results / "semgrep-results.json",
                ai_candidates=experiment / "ai-candidates.json",
                cache_path=results / "function-cache.json",
            )
            runtime = CachedAgentRuntime(
                ReplayAgentBackend(EXPERIMENT / "agent-replay.json"),
                AgentResponseCache(results / "agent-cache.json"),
            )
            output = run_pipeline(config, runtime)
            self.assertEqual(len(output["skipped_candidates"]), 1)
            self.assertEqual(output["statistics"]["totals"]["agent_calls"], 1)
            self.assertEqual(output["statistics"]["roles"]["repository_specification"]["agent_calls"], 1)
            self.assertEqual(output["statistics"]["roles"]["candidate_explorer"]["agent_requests"], 0)
            self.assertEqual(output["statistics"]["roles"]["path_validator"]["agent_requests"], 0)

    def test_zero_token_budget_denies_specification_before_backend_call(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            config = self.config(directory, "budget-zero.json")
            config = PipelineConfig(
                **{**config.__dict__, "max_estimated_tokens": 0}
            )
            output = run_pipeline(config, self.runtime(directory))
            self.assertEqual(output["statistics"]["totals"]["agent_calls"], 0)
            self.assertEqual(output["statistics"]["agent_budget"]["denied_calls"], 1)
            self.assertEqual(len(output["unprocessed_candidates"]), 6)
            self.assertEqual(output["findings"], [])
            self.assertEqual(
                output["statistics"]["exploration"]["stop_reason"],
                "agent_budget_exhausted_before_repository_specification",
            )

    def test_judge_budget_exhaustion_defers_validated_findings(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            config = self.config(directory, "judge-budget.json")
            config = PipelineConfig(**{**config.__dict__, "max_agent_calls": 13})
            output = run_pipeline(config, self.runtime(directory))
            self.assertEqual(output["statistics"]["totals"]["agent_calls"], 13)
            self.assertEqual(len(output["findings"]), 3)
            self.assertEqual(len(output["deferred_findings"]), 3)
            self.assertTrue(
                all(
                    finding["metadata"]["judge_reporter"]["backend"]
                    == "deterministic-conditional-reporter"
                    for finding in output["findings"]
                )
            )
            self.assertEqual(output["multi_agent"]["budget_error"]["role"], "judge_reporter")


class _RoleRuntime:
    def __init__(self, output: dict[str, object]) -> None:
        self.output = output

    def call(self, role: str, payload: dict[str, object]) -> AgentCallResult:
        del role, payload
        return AgentCallResult(
            output=self.output,
            usage=AgentUsage(10, 5, 15),
            backend="unit",
            model="unit-v1",
            response_id="unit-response",
            duration_seconds=0.0,
            mocked=True,
        )


class AgentSemanticGateTests(unittest.TestCase):
    def finding(self) -> dict[str, object]:
        return finalize_finding(
            {
                "kind": "shell-command-injection",
                "severity": "high",
                "confidence": 0.7,
                "location": {"path": "fixture.c", "line": 10},
                "required_conditions": ["external input reaches the shell"],
            }
        )

    def test_contradictory_confirmed_validator_output_is_downgraded(self) -> None:
        output = {
            "verdict": "confirmed",
            "confidence": 0.99,
            "rationale": "Contradictory model output.",
            "source_control": "not-external",
            "sink_reachable": False,
            "barrier_effective": True,
            "path_complete": False,
            "required_conditions": [
                {"condition": "external input reaches the shell", "state": "unsatisfied", "evidence": "none"}
            ],
            "assumptions": [],
        }
        coordinator = MultiAgentCoordinator(_RoleRuntime(output), RunStatistics())
        finding = self.finding()
        finding["validation"].update({"route": True, "reasons": ["test"]})
        validated = coordinator.validate(finding, {}, {}, {})
        self.assertEqual(validated["status"], "needs-review")
        self.assertLessEqual(validated["confidence"], 0.49)
        self.assertFalse(validated["validation"]["semantic_gate"]["passed"])
        self.assertEqual(validated["validation"]["model_verdict"], "confirmed")

    def test_omitted_required_condition_cannot_be_confirmed(self) -> None:
        output = {
            "verdict": "confirmed",
            "confidence": 0.99,
            "rationale": "The model omitted condition coverage.",
            "source_control": "attacker-controlled",
            "sink_reachable": True,
            "barrier_effective": False,
            "path_complete": True,
            "required_conditions": [],
            "assumptions": [],
        }
        coordinator = MultiAgentCoordinator(_RoleRuntime(output), RunStatistics())
        finding = self.finding()
        finding["validation"].update({"route": True, "reasons": ["test"]})
        validated = coordinator.validate(finding, {}, {}, {})
        self.assertEqual(validated["status"], "needs-review")
        self.assertIn(
            "required_condition_coverage_incomplete",
            validated["validation"]["semantic_gate"]["reasons"],
        )

    def test_judge_recalibration_updates_top_level_finding(self) -> None:
        finding = self.finding()
        output = {
            "decisions": [
                {
                    "finding_id": finding["id"],
                    "disposition": "defer",
                    "severity": "medium",
                    "confidence": 0.42,
                    "summary": "Recalibrated",
                    "rationale": "Evidence is conditional.",
                }
            ],
            "run_summary": "One finding recalibrated.",
            "unresolved_risks": [],
        }
        coordinator = MultiAgentCoordinator(_RoleRuntime(output), RunStatistics())
        judged, _ = coordinator.judge([finding])
        self.assertEqual(judged[0]["severity"], "medium")
        self.assertEqual(judged[0]["confidence"], 0.42)
        self.assertEqual(judged[0]["uncertainty"], 0.58)


if __name__ == "__main__":
    unittest.main()
