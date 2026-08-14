#!/usr/bin/env python3
"""Run the executable token-efficient SAST MVP over a repository experiment."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


MVP_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = MVP_ROOT.parent
sys.path.insert(0, str(MVP_ROOT))

from token_sast import PipelineConfig, run_pipeline  # noqa: E402
from token_sast.agent_backend import (  # noqa: E402
    AgentBackendError,
    CodexCLIBackend,
    GeminiGenerateContentBackend,
    OpenAIResponsesBackend,
    ReplayAgentBackend,
)
from token_sast.agent_cache import AgentResponseCache, CachedAgentRuntime  # noqa: E402
from token_sast.clang_analyzer import ClangAnalyzerConfig  # noqa: E402


def parse_args() -> argparse.Namespace:
    default_experiment = PROJECT_ROOT / "experiments" / "sast-tools"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment-root", type=Path, default=default_experiment)
    parser.add_argument("--raw-results", type=Path)
    parser.add_argument("--semgrep-results", type=Path)
    parser.add_argument("--ai-candidates", type=Path)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--uncertainty-threshold", type=float, default=0.65)
    parser.add_argument("--max-candidates", type=int, default=100)
    parser.add_argument("--max-functions", type=int, default=100)
    parser.add_argument("--max-agent-calls", type=int, default=50)
    parser.add_argument("--max-estimated-tokens", type=int, default=100_000)
    parser.add_argument(
        "--agent-backend",
        choices=("deterministic", "replay", "openai", "gemini", "codex-cli"),
        default="deterministic",
        help=(
            "Use deterministic/replay logic, direct OpenAI or Gemini APIs, "
            "or ChatGPT-authenticated Codex CLI role sessions."
        ),
    )
    parser.add_argument("--agent-cache", type=Path)
    parser.add_argument("--agent-replay", type=Path)
    parser.add_argument(
        "--repository-specification",
        type=Path,
        help=(
            "Use a precomputed repository specification and skip the Repository "
            "Specification Agent. Hybrid runs use a verified Security Model adapter here."
        ),
    )
    parser.add_argument("--model")
    parser.add_argument("--api-timeout", type=float, default=120.0)
    parser.add_argument("--agent-max-output-tokens", type=int, default=2_048)
    parser.add_argument("--gemini-temperature", type=float, default=0.0)
    parser.add_argument("--gemini-seed", type=int)
    parser.add_argument(
        "--codex-reasoning-effort",
        choices=("low", "medium", "high", "xhigh", "max"),
        default="max",
        help="Fallback effort, and the effort for every role when --codex-role-policy=uniform.",
    )
    parser.add_argument(
        "--codex-role-policy",
        choices=("efficient", "uniform"),
        default="efficient",
        help=(
            "efficient uses low/medium/high/max by role; uniform uses "
            "--codex-reasoning-effort for every role."
        ),
    )
    parser.add_argument("--codex-executable", default="codex")
    parser.add_argument(
        "--smoke",
        action="store_true",
        help=(
            "Run a fresh-cache live-provider smoke (1 candidate, up to 5 selected-batch "
            "functions, 4 calls; "
            "6k direct-API or 100k Codex-session token budget)."
        ),
    )
    parser.add_argument("--mapper", choices=("regex", "clang"), default="regex")
    parser.add_argument("--require-clang-ast", action="store_true")
    parser.add_argument("--semantic-batch-mode", choices=("off", "plan-only"), default="plan-only")
    parser.add_argument(
        "--batch-selection",
        type=Path,
        help="Finalized batch-selection JSON used to restrict candidates and disclosed functions.",
    )
    parser.add_argument(
        "--selected-batch-id",
        action="append",
        default=[],
        help="Execute only this selected batch ID; repeat for multiple batches.",
    )
    parser.add_argument(
        "--candidate-id",
        action="append",
        default=[],
        help="Revalidate only this normalized finding ID; repeat for multiple findings.",
    )
    parser.add_argument(
        "--candidate-family-mode",
        choices=("coalesce", "site"),
        default="coalesce",
        help="Coalesce repeated root-cause sites, or keep site-level candidates for ablation.",
    )
    parser.add_argument(
        "--code-disclosure",
        choices=("progressive-summary", "full-function"),
        default="progressive-summary",
        help="Use bounded summaries, or disclose each primary function body for ablation.",
    )
    parser.add_argument(
        "--disable-function-summary-reuse",
        action="store_true",
        help="Regenerate primary summaries for repeated sites; intended only for cold ablation.",
    )
    parser.add_argument("--shard-max-functions", type=int, default=25)
    parser.add_argument("--shard-max-lines", type=int, default=2_000)
    parser.add_argument("--shard-max-estimated-tokens", type=int, default=24_000)
    parser.add_argument("--iterative-explorer", action="store_true")
    parser.add_argument("--max-graph-queries", type=int, default=3)
    parser.add_argument("--max-graph-functions", type=int, default=5)
    parser.add_argument("--max-caller-depth", type=int, default=4)
    parser.add_argument(
        "--judge-routing",
        choices=("risk-only", "conditional", "always"),
        default="conditional",
        help=(
            "risk-only escalates conflicts and high-risk uncertainty; conditional also "
            "escalates every needs-review finding; always sends every validated finding."
        ),
    )
    parser.add_argument("--judge-high-uncertainty-threshold", type=float, default=0.35)
    parser.add_argument("--enable-clang-deep-validation", action="store_true")
    parser.add_argument("--clang-require-compile-commands", action="store_true")
    parser.add_argument("--clang-timeout", type=float, default=60.0)
    parser.add_argument(
        "--clang-arg",
        action="append",
        default=[],
        help="Additional trusted Clang Analyzer compile argument; repeat as needed.",
    )
    parser.add_argument("--lease-queue", type=Path)
    parser.add_argument("--lease-seconds", type=float, default=120.0)
    parser.add_argument("--worker-id", default=f"pipeline-{os.getpid()}")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.smoke and args.agent_backend not in {"openai", "gemini", "codex-cli"}:
        raise SystemExit("--smoke requires --agent-backend openai, gemini, or codex-cli")
    if args.smoke and args.iterative_explorer:
        raise SystemExit("--smoke uses the four-call single-turn role path; run iterative Explorer separately")
    if args.selected_batch_id and args.batch_selection is None:
        raise SystemExit("--selected-batch-id requires --batch-selection")
    if args.agent_backend == "replay" and args.iterative_explorer:
        raise SystemExit("the current replay fixture does not contain candidate_explorer_turn responses")
    if args.smoke:
        # Smoke verifies that all four logical model contracts can execute. The
        # normal full-run default remains conditional Judge routing.
        args.judge_routing = "always"
        args.max_candidates = min(args.max_candidates, 1)
        args.max_functions = min(args.max_functions, 5 if args.batch_selection else 3)
        args.max_agent_calls = min(args.max_agent_calls, 4)
        args.max_estimated_tokens = min(
            args.max_estimated_tokens,
            100_000 if args.agent_backend == "codex-cli" else 6_000,
        )
        args.agent_max_output_tokens = min(args.agent_max_output_tokens, 512)
    experiment = args.experiment_root.resolve()
    results = experiment / "results"
    if args.smoke:
        smoke_prefix = Path("/private/tmp") / f"token-sast-{args.agent_backend}-smoke-{os.getpid()}"
        function_cache_path = (args.cache or Path(f"{smoke_prefix}-function-cache.json")).resolve()
        output_path = (args.output or Path(f"{smoke_prefix}-result.json")).resolve()
        agent_cache_path = (args.agent_cache or Path(f"{smoke_prefix}-agent-cache.json")).resolve()
        for label, path in (
            ("function cache", function_cache_path),
            ("agent cache", agent_cache_path),
            ("output", output_path),
        ):
            if path.exists():
                raise SystemExit(f"live smoke requires a fresh {label} path: {path}")
    else:
        function_cache_path = (args.cache or results / "mvp-function-cache.json").resolve()
        output_path = (args.output or results / "mvp-results.json").resolve()
        agent_cache_path = (
            args.agent_cache
            or results
            / (
                "mvp-gemini-agent-cache.json"
                if args.agent_backend == "gemini"
                else "mvp-codex-cli-agent-cache.json"
                if args.agent_backend == "codex-cli"
                else "mvp-agent-cache.json"
            )
        ).resolve()
    config = PipelineConfig(
        analysis_root=experiment,
        raw_results=(args.raw_results or results / "raw-results.json").resolve(),
        semgrep_results=(args.semgrep_results or results / "semgrep-results.json").resolve(),
        ai_candidates=(args.ai_candidates or experiment / "ai-candidates.json").resolve(),
        cache_path=function_cache_path,
        output_path=output_path,
        high_uncertainty_threshold=args.uncertainty_threshold,
        max_candidates=args.max_candidates,
        max_functions=args.max_functions,
        max_agent_calls=args.max_agent_calls,
        max_estimated_tokens=args.max_estimated_tokens,
        mapper_backend=args.mapper,
        require_clang_ast=args.require_clang_ast,
        semantic_batch_mode=args.semantic_batch_mode,
        shard_max_functions=args.shard_max_functions,
        shard_max_lines=args.shard_max_lines,
        shard_max_estimated_tokens=args.shard_max_estimated_tokens,
        iterative_explorer=args.iterative_explorer,
        max_graph_queries_per_candidate=args.max_graph_queries,
        max_graph_functions_per_candidate=args.max_graph_functions,
        max_caller_depth_per_candidate=args.max_caller_depth,
        judge_routing_mode=args.judge_routing,
        judge_high_uncertainty_threshold=args.judge_high_uncertainty_threshold,
        clang_analyzer=ClangAnalyzerConfig(
            enabled=args.enable_clang_deep_validation,
            timeout_seconds=args.clang_timeout,
            compile_args=tuple(args.clang_arg),
            require_compile_commands=args.clang_require_compile_commands,
        ),
        lease_queue_path=args.lease_queue.resolve() if args.lease_queue else None,
        lease_seconds=args.lease_seconds,
        worker_id=args.worker_id,
        batch_selection_path=(
            args.batch_selection.resolve() if args.batch_selection is not None else None
        ),
        selected_batch_ids=tuple(args.selected_batch_id),
        selected_candidate_ids=tuple(args.candidate_id),
        coalesce_candidate_families=args.candidate_family_mode == "coalesce",
        code_disclosure_mode=args.code_disclosure,
        reuse_function_summaries=not args.disable_function_summary_reuse,
        precomputed_repository_specification=(
            json.loads(args.repository_specification.read_text(encoding="utf-8"))
            if args.repository_specification is not None
            else None
        ),
    )
    agent_runtime = None
    if args.agent_backend == "replay":
        backend = ReplayAgentBackend(
            (args.agent_replay or experiment / "agent-replay.json").resolve()
        )
        agent_runtime = CachedAgentRuntime(
            backend,
            AgentResponseCache(agent_cache_path),
        )
    elif args.agent_backend == "openai":
        api_key = os.environ.get("OPENAI_API_KEY")
        if not api_key:
            raise SystemExit(
                "OPENAI_API_KEY is required for --agent-backend openai; no API request was sent."
            )
        backend = OpenAIResponsesBackend(
            api_key=api_key,
            model=args.model or os.environ.get("OPENAI_MODEL", "gpt-5.6-sol"),
            timeout_seconds=args.api_timeout,
            max_output_tokens=args.agent_max_output_tokens,
        )
        warning = backend.reproducibility_metadata["warning"]
        if warning is not None:
            print(f"warning: {warning}", file=sys.stderr)
        agent_runtime = CachedAgentRuntime(
            backend,
            AgentResponseCache(agent_cache_path),
        )
    elif args.agent_backend == "gemini":
        api_key = os.environ.get("GEMINI_API_KEY")
        if not api_key:
            raise SystemExit(
                "GEMINI_API_KEY is required for --agent-backend gemini; no API request was sent."
            )
        backend = GeminiGenerateContentBackend(
            api_key=api_key,
            model=args.model or os.environ.get("GEMINI_MODEL", "gemini-3.6-flash"),
            timeout_seconds=args.api_timeout,
            max_output_tokens=args.agent_max_output_tokens,
            temperature=args.gemini_temperature,
            seed=args.gemini_seed,
        )
        warning = backend.reproducibility_metadata["warning"]
        if warning is not None:
            print(f"warning: {warning}", file=sys.stderr)
        agent_runtime = CachedAgentRuntime(
            backend,
            AgentResponseCache(agent_cache_path),
        )
    elif args.agent_backend == "codex-cli":
        try:
            backend = CodexCLIBackend(
                model=args.model or "gpt-5.6-luna",
                reasoning_effort=args.codex_reasoning_effort,
                timeout_seconds=args.api_timeout,
                max_output_tokens=args.agent_max_output_tokens,
                executable=args.codex_executable,
                role_reasoning_efforts=(
                    CodexCLIBackend.EFFICIENT_ROLE_EFFORTS
                    if args.codex_role_policy == "efficient"
                    else None
                ),
            )
            backend.verify_login()
        except (ValueError, AgentBackendError) as error:
            raise SystemExit(f"{error}; no Codex role session was sent") from error
        warning = backend.reproducibility_metadata["warning"]
        if warning is not None:
            print(f"warning: {warning}", file=sys.stderr)
        agent_runtime = CachedAgentRuntime(
            backend,
            AgentResponseCache(agent_cache_path),
        )
    result = run_pipeline(config, agent_runtime=agent_runtime)
    summary = {
        "output": str(config.output_path),
        "mode": "smoke" if args.smoke else "full",
        "findings": len(result["findings"]),
        "duplicates_removed": result["statistics"]["candidates"]["duplicates_removed"],
        "validator_calls": result["statistics"]["candidates"]["validator_calls"],
        "multi_agent": result["multi_agent"],
        "agent_calls": result["statistics"]["totals"]["agent_calls"],
        "agent_cache": result["statistics"]["agent_cache"],
        "cache": result["statistics"]["cache"],
        "stop_reason": result["statistics"]["exploration"]["stop_reason"],
        "selected_batch_ids": result["semantic_batch_plan"]["selected_batch_ids"],
        "live_smoke": (
            result["statistics"]["totals"]["agent_calls"] == 4
            and (result["statistics"].get("agent_budget") or {}).get("actual_token_overrun", 0) == 0
        ) if args.smoke else None,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    if args.smoke and not summary["live_smoke"]:
        print(
            "smoke failed: all four live role sessions did not complete or actual token usage exceeded the admission budget",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
