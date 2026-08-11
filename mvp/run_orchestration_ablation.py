#!/usr/bin/env python3
"""Reproduce token-saving orchestration ablations on the synthetic fixture."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any


MVP_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = MVP_ROOT.parent
sys.path.insert(0, str(MVP_ROOT))

from token_sast.agent_backend import CodexCLIBackend, ReplayAgentBackend  # noqa: E402
from token_sast.agent_cache import AgentResponseCache, CachedAgentRuntime  # noqa: E402
from token_sast.pipeline import PipelineConfig, run_pipeline  # noqa: E402


def _config(
    experiment: Path,
    cache_path: Path,
    *,
    judge_routing_mode: str,
) -> PipelineConfig:
    results = experiment / "results"
    return PipelineConfig(
        analysis_root=experiment,
        raw_results=results / "raw-results.json",
        semgrep_results=results / "semgrep-results.json",
        ai_candidates=experiment / "ai-candidates.json",
        cache_path=cache_path,
        judge_routing_mode=judge_routing_mode,
    )


def _runtime(experiment: Path, cache_path: Path) -> CachedAgentRuntime:
    return CachedAgentRuntime(
        ReplayAgentBackend(experiment / "agent-replay.json"),
        AgentResponseCache(cache_path),
    )


def _agent_tokens(result: dict[str, Any]) -> int:
    budget = result["statistics"].get("agent_budget") or {}
    return int(budget.get("consumed_tokens", 0))


def _run_metrics(result: dict[str, Any]) -> dict[str, Any]:
    statistics = result["statistics"]
    return {
        "reported_findings": len(result["findings"]),
        "agent_calls": statistics["totals"]["agent_calls"],
        "agent_requests": statistics["totals"]["agent_requests"],
        "agent_tokens": _agent_tokens(result),
        "pipeline_tokens": statistics["totals"]["tokens"],
        "judge_ai_candidates": statistics["judge_routing"]["ai_candidates"],
        "judge_deterministic_candidates": statistics["judge_routing"][
            "deterministic_candidates"
        ],
        "function_cache_hits": statistics["cache"]["hits"],
        "agent_cache_hits": statistics["agent_cache"]["hits"],
        "agent_cache_saved_tokens": statistics["agent_cache"]["saved_tokens"],
        "stop_reason": statistics["exploration"]["stop_reason"],
    }


def _markdown(report: dict[str, Any]) -> str:
    runs = report["observed_runs"]
    baseline = runs["always_judge_cold"]
    optimized = runs["conditional_judge_cold"]
    warm = runs["conditional_judge_warm"]
    projected = report["projected_naive_counterfactual"]
    integrity = report["integrity"]
    lines = [
        "# 오케스트레이션 토큰 절감 실험",
        "",
        "## 목적",
        "",
        "합성 SAST 입력에서 조건부 Judge, 후보 중복 제거, 함수·에이전트 캐시의 효과를 재현한다.",
        "",
        "## 관측 결과",
        "",
        "| 실행 | AI 호출 | AI 토큰 | Judge AI 입력 | 결정적 Judge 처리 | Agent 캐시 적중 |",
        "|---|---:|---:|---:|---:|---:|",
        f"| always-Judge cold | {baseline['agent_calls']} | {baseline['agent_tokens']} | {baseline['judge_ai_candidates']} | {baseline['judge_deterministic_candidates']} | {baseline['agent_cache_hits']} |",
        f"| conditional-Judge cold | {optimized['agent_calls']} | {optimized['agent_tokens']} | {optimized['judge_ai_candidates']} | {optimized['judge_deterministic_candidates']} | {optimized['agent_cache_hits']} |",
        f"| conditional-Judge warm | {warm['agent_calls']} | {warm['agent_tokens']} | {warm['judge_ai_candidates']} | {warm['judge_deterministic_candidates']} | {warm['agent_cache_hits']} |",
        "",
        f"- 중복 제거 전 후보 {projected['candidates_before_dedup']}개에서 고유 후보 {projected['unique_candidates']}개로 축소했다.",
        f"- 모든 중복 후보에 Explorer와 Validator를 호출하는 단순 기준선은 AI 호출 {projected['projected_agent_calls']}회로 추정된다. 현재 cold 실행은 {optimized['agent_calls']}회다.",
        f"- 조건부 Judge는 Judge 입력 후보를 {baseline['judge_ai_candidates']}개에서 {optimized['judge_ai_candidates']}개로 줄였다.",
        f"- warm 실행은 실제 AI 호출 {warm['agent_calls']}회이며 캐시가 {warm['agent_cache_saved_tokens']} 토큰을 재사용했다.",
        f"- reported finding ID 보존: {str(integrity['same_reported_finding_ids']).lower()}.",
        "",
        "## 해석 주의",
        "",
        "- replay fixture의 토큰 사용량은 고정되어 있어 Judge 입력 축소와 역할별 reasoning effort의 실제 토큰 차이를 반영하지 않는다.",
        "- `projected_naive_counterfactual`은 실행값이 아니라 중복 제거 전 모든 후보에 두 역할을 호출한다고 가정한 명시적 추정치다.",
        "- Luna 역할별 정책의 실제 절감률은 같은 저장소와 후보를 fresh cache로 Codex CLI cold 실행한 뒤 확정한다.",
        "",
        "## 재현",
        "",
        "```bash",
        "python3 mvp/run_orchestration_ablation.py",
        "```",
        "",
    ]
    return "\n".join(lines)


def run_ablation(experiment_root: Path, output_dir: Path) -> dict[str, Any]:
    experiment = experiment_root.resolve()
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="token-sast-ablation-") as directory_name:
        temporary = Path(directory_name)

        baseline = run_pipeline(
            _config(experiment, temporary / "baseline-functions.json", judge_routing_mode="always"),
            _runtime(experiment, temporary / "baseline-agents.json"),
        )
        optimized_runtime = _runtime(experiment, temporary / "optimized-agents.json")
        optimized_config = _config(
            experiment,
            temporary / "optimized-functions.json",
            judge_routing_mode="conditional",
        )
        optimized = run_pipeline(optimized_config, optimized_runtime)
        warm = run_pipeline(
            optimized_config,
            _runtime(experiment, temporary / "optimized-agents.json"),
        )

    candidates_before_dedup = (
        optimized["statistics"]["candidates"]["unique_candidates"]
        + optimized["statistics"]["candidates"]["duplicates_removed"]
    )
    unique_candidates = optimized["statistics"]["candidates"]["unique_candidates"]
    projected_agent_calls = 1 + (2 * candidates_before_dedup) + 1
    baseline_ids = sorted(finding["id"] for finding in baseline["findings"])
    optimized_ids = sorted(finding["id"] for finding in optimized["findings"])
    warm_ids = sorted(finding["id"] for finding in warm["findings"])
    report = {
        "schema_version": "1.0.0",
        "experiment": "synthetic-orchestration-ablation",
        "backend": "content-addressed-replay",
        "observed_runs": {
            "always_judge_cold": _run_metrics(baseline),
            "conditional_judge_cold": _run_metrics(optimized),
            "conditional_judge_warm": _run_metrics(warm),
        },
        "projected_naive_counterfactual": {
            "measurement_type": "projected-not-executed",
            "assumption": "one specification call, Explorer and Validator for every pre-dedup candidate, one batched Judge call",
            "candidates_before_dedup": candidates_before_dedup,
            "unique_candidates": unique_candidates,
            "duplicates_removed": candidates_before_dedup - unique_candidates,
            "projected_agent_calls": projected_agent_calls,
            "optimized_observed_agent_calls": _run_metrics(optimized)["agent_calls"],
            "projected_calls_avoided": projected_agent_calls
            - _run_metrics(optimized)["agent_calls"],
        },
        "recommended_live_role_policy": {
            "model": "gpt-5.6-luna",
            "fallback_reasoning_effort": "max",
            "role_reasoning_efforts": CodexCLIBackend.EFFICIENT_ROLE_EFFORTS,
        },
        "integrity": {
            "same_reported_finding_ids": baseline_ids == optimized_ids == warm_ids,
            "reported_finding_ids": optimized_ids,
        },
        "limitations": [
            "Replay usage is fixed and cannot measure effort-dependent provider token savings.",
            "The naive pre-dedup call count is an explicit counterfactual projection, not an executed model run.",
        ],
    }
    (output_dir / "orchestration-ablation.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output_dir / "orchestration-ablation.md").write_text(
        _markdown(report), encoding="utf-8"
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--experiment-root",
        type=Path,
        default=PROJECT_ROOT / "experiments" / "sast-tools",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=PROJECT_ROOT / "experiments" / "sast-tools" / "results" / "orchestration-ablation",
    )
    args = parser.parse_args()
    report = run_ablation(args.experiment_root, args.output_dir)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
