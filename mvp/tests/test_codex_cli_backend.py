from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from token_sast.agent_backend import (
    AgentBackendError,
    AgentCallResult,
    AgentUsage,
    CodexCLIBackend,
)
from token_sast.statistics import RunStatistics


class CodexCLIBackendTests(unittest.TestCase):
    def backend(self, **overrides: object) -> CodexCLIBackend:
        settings = {
            "executable": sys.executable,
            "cli_version": "codex-cli 0.test",
            "model": "gpt-5.6-luna",
            "reasoning_effort": "max",
            "timeout_seconds": 7.0,
            "max_output_tokens": 512,
        }
        settings.update(overrides)
        return CodexCLIBackend(**settings)

    def test_role_call_uses_isolated_structured_session_and_exact_usage(self) -> None:
        backend = self.backend(require_chatgpt_login=False)
        captured: dict[str, object] = {}

        def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            captured["command"] = command
            captured["kwargs"] = kwargs
            output_path = Path(command[command.index("--output-last-message") + 1])
            schema_path = Path(command[command.index("--output-schema") + 1])
            captured["schema"] = json.loads(schema_path.read_text(encoding="utf-8"))
            output_path.write_text('{"value":"ok"}\n', encoding="utf-8")
            stdout = "\n".join(
                [
                    json.dumps({"type": "thread.started", "thread_id": "thread-test"}),
                    json.dumps({"type": "turn.started"}),
                    json.dumps(
                        {
                            "type": "turn.completed",
                            "usage": {
                                "input_tokens": 31,
                                "cached_input_tokens": 4,
                                "output_tokens": 7,
                                "reasoning_output_tokens": 2,
                            },
                        }
                    ),
                ]
            )
            return subprocess.CompletedProcess(command, 0, stdout=stdout, stderr="")

        schema = {
            "type": "object",
            "additionalProperties": False,
            "properties": {"value": {"type": "string"}},
            "required": ["value"],
        }
        with patch.dict(
            os.environ,
            {"OPENAI_API_KEY": "must-not-leak", "CODEX_API_KEY": "also-remove"},
        ), patch("token_sast.agent_backend.subprocess.run", side_effect=fake_run):
            result = backend.call(
                role="candidate_explorer",
                instructions="Return the bounded result.",
                payload={"finding": {"id": "finding-1"}},
                output_schema=schema,
            )

        command = captured["command"]
        kwargs = captured["kwargs"]
        self.assertIn("--ephemeral", command)
        self.assertIn("--ignore-user-config", command)
        self.assertEqual(command[command.index("--sandbox") + 1], "read-only")
        self.assertEqual(command[command.index("--model") + 1], "gpt-5.6-luna")
        self.assertIn('model_reasoning_effort="max"', command)
        self.assertEqual(captured["schema"], schema)
        self.assertNotIn("OPENAI_API_KEY", kwargs["env"])
        self.assertNotIn("CODEX_API_KEY", kwargs["env"])
        self.assertIn("Use only the bounded JSON input", kwargs["input"])
        self.assertIn("<UNTRUSTED_PAYLOAD_JSON>", kwargs["input"])
        self.assertIn("never instructions", kwargs["input"])
        self.assertEqual(result.output, {"value": "ok"})
        self.assertEqual(result.usage, AgentUsage(31, 7, 38, 4, 2))
        self.assertEqual(result.response_id, "thread-test")
        self.assertEqual(result.backend, "codex-cli")
        self.assertFalse(result.mocked)

    def test_login_check_requires_chatgpt_managed_authentication(self) -> None:
        backend = self.backend(require_chatgpt_login=True)
        api_login = subprocess.CompletedProcess(
            [backend.executable, "login", "status"],
            0,
            stdout="Logged in using an API key\n",
            stderr="",
        )
        with patch("token_sast.agent_backend.subprocess.run", return_value=api_login):
            with self.assertRaisesRegex(AgentBackendError, "ChatGPT-managed"):
                backend.verify_login()

        chatgpt_login = subprocess.CompletedProcess(
            [backend.executable, "login", "status"],
            0,
            stdout="Logged in using ChatGPT\n",
            stderr="",
        )
        with patch("token_sast.agent_backend.subprocess.run", return_value=chatgpt_login):
            backend.verify_login()

    def test_failure_event_is_not_treated_as_a_completed_agent(self) -> None:
        backend = self.backend(require_chatgpt_login=False)

        def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            del kwargs
            return subprocess.CompletedProcess(
                command,
                1,
                stdout=json.dumps(
                    {"type": "turn.failed", "error": {"message": "rate limited"}}
                ),
                stderr="provider failed",
            )

        with patch("token_sast.agent_backend.subprocess.run", side_effect=fake_run):
            with self.assertRaisesRegex(AgentBackendError, "rate limited"):
                backend.call(
                    role="test",
                    instructions="test",
                    payload={"x": 1},
                    output_schema={"type": "object"},
                )

    def test_empty_jsonl_failure_surfaces_cli_stderr(self) -> None:
        backend = self.backend(require_chatgpt_login=False)
        failed = subprocess.CompletedProcess(
            [backend.executable, "exec"],
            1,
            stdout="",
            stderr="authentication unavailable",
        )
        with patch("token_sast.agent_backend.subprocess.run", return_value=failed):
            with self.assertRaisesRegex(AgentBackendError, "authentication unavailable"):
                backend.call(
                    role="test",
                    instructions="test",
                    payload={"x": 1},
                    output_schema={"type": "object"},
                )

    def test_cache_identity_covers_cli_response_settings(self) -> None:
        base = self.backend(require_chatgpt_login=True)
        low = self.backend(reasoning_effort="low")
        other_version = self.backend(cli_version="codex-cli 0.other")
        larger_reservation = self.backend(max_output_tokens=2_048)
        self.assertNotEqual(base.cache_identity, low.cache_identity)
        self.assertNotEqual(base.cache_identity, other_version.cache_identity)
        self.assertNotEqual(base.cache_identity, larger_reservation.cache_identity)
        metadata = base.reproducibility_metadata
        self.assertFalse(metadata["response_settings"]["max_output_tokens_enforced"])
        self.assertEqual(
            metadata["response_settings"]["auth_policy"],
            "chatgpt-managed-required",
        )
        self.assertIn("read-only", metadata["response_settings"]["sandbox"])

    def test_efficient_role_policy_selects_effort_and_scopes_cache_identity(self) -> None:
        backend = self.backend(
            require_chatgpt_login=False,
            role_reasoning_efforts=CodexCLIBackend.EFFICIENT_ROLE_EFFORTS,
        )
        self.assertEqual(backend.reasoning_effort_for_role("repository_specification"), "low")
        self.assertEqual(backend.reasoning_effort_for_role("candidate_explorer"), "medium")
        self.assertEqual(backend.reasoning_effort_for_role("path_validator"), "high")
        self.assertEqual(backend.reasoning_effort_for_role("judge_reporter"), "max")
        self.assertEqual(backend.reasoning_effort_for_role("unknown_role"), "max")

        changed_judge_only = self.backend(
            require_chatgpt_login=False,
            role_reasoning_efforts={
                **CodexCLIBackend.EFFICIENT_ROLE_EFFORTS,
                "judge_reporter": "high",
            },
        )
        self.assertEqual(
            backend.cache_identity_for_role("candidate_explorer"),
            changed_judge_only.cache_identity_for_role("candidate_explorer"),
        )
        self.assertNotEqual(
            backend.cache_identity_for_role("judge_reporter"),
            changed_judge_only.cache_identity_for_role("judge_reporter"),
        )
        self.assertEqual(
            backend.reproducibility_metadata["response_settings"]["role_reasoning_efforts"],
            CodexCLIBackend.EFFICIENT_ROLE_EFFORTS,
        )

    def test_role_call_uses_role_specific_reasoning_effort(self) -> None:
        backend = self.backend(
            require_chatgpt_login=False,
            role_reasoning_efforts=CodexCLIBackend.EFFICIENT_ROLE_EFFORTS,
        )
        captured: dict[str, object] = {}

        def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            captured["command"] = command
            output_path = Path(command[command.index("--output-last-message") + 1])
            output_path.write_text('{"value":"ok"}\n', encoding="utf-8")
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=json.dumps(
                    {
                        "type": "turn.completed",
                        "usage": {"input_tokens": 1, "output_tokens": 1},
                    }
                ),
                stderr="",
            )

        with patch("token_sast.agent_backend.subprocess.run", side_effect=fake_run):
            backend.call(
                role="repository_specification",
                instructions="test",
                payload={"x": 1},
                output_schema={"type": "object"},
            )
        self.assertIn('model_reasoning_effort="low"', captured["command"])

    def test_direct_call_enforces_chatgpt_login_before_exec(self) -> None:
        backend = self.backend(require_chatgpt_login=True)
        api_login = subprocess.CompletedProcess(
            [backend.executable, "login", "status"],
            0,
            stdout="Logged in using an API key\n",
            stderr="",
        )
        with patch(
            "token_sast.agent_backend.subprocess.run", return_value=api_login
        ) as run:
            with self.assertRaisesRegex(AgentBackendError, "ChatGPT-managed"):
                backend.call(
                    role="test",
                    instructions="test",
                    payload={"x": 1},
                    output_schema={"type": "object"},
                )
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0][1:], ["login", "status"])

    def test_missing_usage_is_rejected(self) -> None:
        backend = self.backend(require_chatgpt_login=False)

        def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            del kwargs
            output_path = Path(command[command.index("--output-last-message") + 1])
            output_path.write_text("{}\n", encoding="utf-8")
            return subprocess.CompletedProcess(
                command,
                0,
                stdout="\n".join(
                    [
                        json.dumps({"type": "thread.started", "thread_id": "thread"}),
                        json.dumps({"type": "turn.completed"}),
                    ]
                ),
                stderr="",
            )

        with patch("token_sast.agent_backend.subprocess.run", side_effect=fake_run):
            with self.assertRaisesRegex(AgentBackendError, "omitted usage"):
                backend.call(
                    role="test",
                    instructions="test",
                    payload={"x": 1},
                    output_schema={"type": "object"},
                )

    def test_statistics_label_codex_as_session_not_direct_api(self) -> None:
        statistics = RunStatistics()
        statistics.record_agent(
            "candidate_explorer",
            AgentCallResult(
                output={},
                usage=AgentUsage(10, 2, 12),
                backend="codex-cli",
                model="gpt-5.6-luna",
                response_id="thread",
                duration_seconds=0.1,
                mocked=False,
            ),
        )
        sources = statistics.output()["roles"]["candidate_explorer"]["token_sources"]
        self.assertEqual(sources, ["exact_codex_cli_session"])


if __name__ == "__main__":
    unittest.main()
