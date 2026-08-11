from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from token_sast.agent_backend import AgentCallResult, AgentUsage, ReplayAgentBackend
from token_sast.agent_cache import (
    AgentBudgetExceeded,
    AgentCallBudget,
    AgentCallPreview,
    AgentResponseCache,
    CachedAgentRuntime,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REPLAY = PROJECT_ROOT / "experiments" / "sast-tools" / "agent-replay.json"


class _CountingReplayBackend(ReplayAgentBackend):
    def __init__(self) -> None:
        super().__init__(REPLAY)
        self.calls = 0

    def call(
        self,
        *,
        role: str,
        instructions: str,
        payload: dict[str, Any],
        output_schema: dict[str, Any],
    ) -> AgentCallResult:
        self.calls += 1
        return super().call(
            role=role,
            instructions=instructions,
            payload=payload,
            output_schema=output_schema,
        )


class _FailingReplayBackend(_CountingReplayBackend):
    def call(self, **kwargs: Any) -> AgentCallResult:
        del kwargs
        self.calls += 1
        raise TimeoutError("after dispatch")


class AgentCallBudgetTests(unittest.TestCase):
    def test_actual_usage_over_estimate_is_reported(self) -> None:
        budget = AgentCallBudget(max_calls=1, max_tokens=20, default_max_output_tokens=1)
        preview = AgentCallPreview(
            role="candidate_explorer", estimated_input_tokens=1, reserved_output_tokens=1
        )
        reservation = budget.admit(preview)
        budget.settle(reservation, AgentUsage(25, 1, 26))
        self.assertEqual(budget.stats()["actual_token_overrun"], 6)

    def test_call_limit_denies_cache_miss_before_backend(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            backend = _CountingReplayBackend()
            budget = AgentCallBudget(max_calls=0, max_tokens=100_000)
            runtime = CachedAgentRuntime(
                backend,
                AgentResponseCache(Path(directory_name) / "cache.json"),
                budget,
            )

            with self.assertRaises(AgentBudgetExceeded) as raised:
                runtime.call("repository_specification", {"run": 1})

            self.assertEqual(raised.exception.reason, "calls")
            self.assertEqual(backend.calls, 0)
            self.assertEqual(budget.stats()["denied_calls"], 1)
            self.assertEqual(budget.stats()["consumed_calls"], 0)

    def test_cached_response_bypasses_exhausted_budget(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            cache_path = Path(directory_name) / "cache.json"
            first_backend = _CountingReplayBackend()
            first_runtime = CachedAgentRuntime(
                first_backend,
                AgentResponseCache(cache_path),
            )
            first_runtime.call("repository_specification", {"run": 1})
            self.assertEqual(first_backend.calls, 1)

            second_backend = _CountingReplayBackend()
            exhausted = AgentCallBudget(max_calls=0, max_tokens=0)
            second_runtime = CachedAgentRuntime(
                second_backend,
                AgentResponseCache(cache_path),
                exhausted,
            )
            result = second_runtime.call("repository_specification", {"run": 1})

            self.assertTrue(result.cached)
            self.assertEqual(second_backend.calls, 0)
            self.assertEqual(exhausted.stats()["consumed_calls"], 0)
            self.assertEqual(exhausted.stats()["denied_calls"], 0)

    def test_success_uses_exact_usage_and_next_uncached_call_is_denied(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            backend = _CountingReplayBackend()
            budget = AgentCallBudget(max_calls=1, max_tokens=100_000)
            runtime = CachedAgentRuntime(
                backend,
                AgentResponseCache(Path(directory_name) / "cache.json"),
                budget,
            )

            result = runtime.call("repository_specification", {"run": 1})
            self.assertEqual(budget.stats()["consumed_calls"], 1)
            self.assertEqual(
                budget.stats()["consumed_tokens"], result.usage.total_tokens
            )

            with self.assertRaises(AgentBudgetExceeded):
                runtime.call("repository_specification", {"run": 2})
            self.assertEqual(backend.calls, 1)

    def test_token_limit_denies_using_pre_call_reservation(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            backend = _CountingReplayBackend()
            budget = AgentCallBudget(
                max_tokens=1,
                default_max_output_tokens=0,
            )
            runtime = CachedAgentRuntime(
                backend,
                AgentResponseCache(Path(directory_name) / "cache.json"),
                budget,
            )

            with self.assertRaises(AgentBudgetExceeded) as raised:
                runtime.call("repository_specification", {"run": 1})

            self.assertEqual(raised.exception.reason, "estimated_tokens")
            self.assertEqual(backend.calls, 0)

    def test_failed_dispatched_call_consumes_call_and_reserved_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            backend = _FailingReplayBackend()
            budget = AgentCallBudget(max_calls=1, max_tokens=100_000)
            runtime = CachedAgentRuntime(
                backend,
                AgentResponseCache(Path(directory_name) / "cache.json"),
                budget,
            )
            with self.assertRaises(TimeoutError):
                runtime.call("repository_specification", {"run": 1})
            with self.assertRaises(AgentBudgetExceeded):
                runtime.call("repository_specification", {"run": 2})
            self.assertEqual(backend.calls, 1)
            self.assertEqual(budget.stats()["consumed_calls"], 1)
            self.assertEqual(budget.stats()["failed_calls"], 1)
            self.assertGreater(budget.stats()["unknown_usage_tokens"], 0)


if __name__ == "__main__":
    unittest.main()
