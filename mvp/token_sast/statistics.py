"""Logical-role call and token accounting."""

from __future__ import annotations

import json
from typing import Any

from .agent_backend import AgentCallResult


def estimated_tokens(value: Any) -> int:
    if not isinstance(value, str):
        value = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return max(1, (len(value) + 3) // 4)


class RunStatistics:
    ROLES = (
        "orchestrator",
        "repository_mapper",
        "repository_graph",
        "batch_builder",
        "repository_specification",
        "candidate_explorer",
        "path_validator",
        "clang_analyzer",
        "judge_reporter",
    )

    def __init__(self) -> None:
        self.roles = {
            role: {
                "calls": 0,
                "requests": 0,
                "agent_calls": 0,
                "agent_requests": 0,
                "agent_cache_hits": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "reasoning_output_tokens": 0,
                "saved_tokens": 0,
                "candidates_in": 0,
                "candidates_out": 0,
                "functions_disclosed": 0,
                "graph_queries": 0,
                "graph_functions_disclosed": 0,
                "token_sources": [],
                "backends": [],
                "models": [],
            }
            for role in self.ROLES
        }

    def record(
        self,
        role: str,
        *,
        input_value: Any,
        output_value: Any,
        candidates_in: int = 0,
        candidates_out: int = 0,
        functions_disclosed: int = 0,
        count_tokens: bool = True,
    ) -> None:
        stats = self.roles[role]
        stats["requests"] += 1
        stats["calls"] += 1
        if count_tokens:
            stats["input_tokens"] += estimated_tokens(input_value)
            stats["output_tokens"] += estimated_tokens(output_value)
            if "estimated_chars_div_4" not in stats["token_sources"]:
                stats["token_sources"].append("estimated_chars_div_4")
        stats["candidates_in"] += candidates_in
        stats["candidates_out"] += candidates_out
        stats["functions_disclosed"] += functions_disclosed

    def record_graph_exploration(
        self, role: str, *, queries: int, functions_disclosed: int, candidates_out: int
    ) -> None:
        stats = self.roles[role]
        stats["graph_queries"] += queries
        stats["graph_functions_disclosed"] += functions_disclosed
        stats["candidates_out"] += candidates_out

    def record_agent(
        self,
        role: str,
        result: AgentCallResult,
        *,
        candidates_in: int = 0,
        candidates_out: int = 0,
    ) -> None:
        stats = self.roles[role]
        stats["requests"] += 1
        stats["agent_requests"] += 1
        if result.cached:
            stats["agent_cache_hits"] += 1
            if result.saved_usage is not None:
                stats["saved_tokens"] += result.saved_usage.total_tokens
        else:
            stats["calls"] += 1
            stats["agent_calls"] += 1
            stats["input_tokens"] += result.usage.input_tokens
            stats["output_tokens"] += result.usage.output_tokens
            stats["reasoning_output_tokens"] += result.usage.reasoning_output_tokens
        if result.mocked:
            source = "replay_fixture"
        elif result.backend == "codex-cli":
            source = "exact_codex_cli_session"
        else:
            source = f"exact_{result.backend.replace('-', '_')}_api"
        if source not in stats["token_sources"]:
            stats["token_sources"].append(source)
        if result.backend not in stats["backends"]:
            stats["backends"].append(result.backend)
        if result.model not in stats["models"]:
            stats["models"].append(result.model)
        stats["candidates_in"] += candidates_in
        stats["candidates_out"] += candidates_out

    def output(self) -> dict[str, Any]:
        total_input = sum(role["input_tokens"] for role in self.roles.values())
        total_output = sum(role["output_tokens"] for role in self.roles.values())
        total_reasoning_output = sum(
            role["reasoning_output_tokens"] for role in self.roles.values()
        )
        return {
            "token_counting_method": "per-role exact provider/session usage, replay fixture, or estimated chars/4",
            "roles": self.roles,
            "totals": {
                "calls": sum(role["calls"] for role in self.roles.values()),
                "requests": sum(role["requests"] for role in self.roles.values()),
                "agent_calls": sum(role["agent_calls"] for role in self.roles.values()),
                "agent_requests": sum(role["agent_requests"] for role in self.roles.values()),
                "agent_cache_hits": sum(role["agent_cache_hits"] for role in self.roles.values()),
                "input_tokens": total_input,
                "output_tokens": total_output,
                "reasoning_output_tokens": total_reasoning_output,
                "tokens": total_input + total_output,
                "saved_tokens": sum(role["saved_tokens"] for role in self.roles.values()),
            },
        }
