#!/usr/bin/env python3
"""Run a fresh-cache Codex CLI cold ablation on one selected Userland batch."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any


MVP_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = MVP_ROOT.parent
sys.path.insert(0, str(MVP_ROOT))

from token_sast.agent_backend import AgentBackendError, CodexCLIBackend  # noqa: E402
from token_sast.agent_cache import AgentResponseCache, CachedAgentRuntime  # noqa: E402
from token_sast.pipeline import PipelineConfig, run_pipeline  # noqa: E402


DEFAULT_BATCH_ID = "batch-820562ea1ac71695"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--experiment-root", type=Path, default=PROJECT_ROOT / "userland-master"
    )
    parser.add_argument(
        "--results-root",
        type=Path,
        default=PROJECT_ROOT / "experiments" / "userland" / "results",
    )
    parser.add_argument("--batch-id", default=DEFAULT_BATCH_ID)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=(
            PROJECT_ROOT
            / "experiments"
            / "userland"
            / "results"
            / "live-cold-ablation-null-v1"
        ),
    )
    parser.add_argument("--model", default="gpt-5.6-luna")
    parser.add_argument("--codex-executable", default="codex")
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument("--agent-max-output-tokens", type=int, default=2_048)
    parser.add_argument(
        "--plan-only",
        action="store_true",
        help="Print the two cold profiles without creating files or calling Codex.",
    )
    parser.add_argument(
        "--summarize-existing",
        action="store_true",
        help="Rebuild comparison.json/.md from existing profile artifacts without model calls.",
    )
    return parser.parse_args()


def _profile_config(
    *,
    profile: str,
    experiment_root: Path,
    results_root: Path,
    output_dir: Path,
    batch_id: str,
) -> PipelineConfig:
    if profile not in {"site-baseline", "optimized"}:
        raise ValueError(f"unknown ablation profile: {profile}")
    baseline = profile == "site-baseline"
    return PipelineConfig(
        analysis_root=experiment_root,
        raw_results=results_root / "raw-results.json",
        semgrep_results=results_root / "semgrep-results.json",
        ai_candidates=None,
        cache_path=output_dir / profile / "function-cache.json",
        output_path=output_dir / f"{profile}.json",
        max_candidates=12 if baseline else 3,
        max_functions=64 if baseline else 5,
        max_agent_calls=24 if baseline else 8,
        max_estimated_tokens=800_000 if baseline else 300_000,
        semantic_batch_mode="off",
        batch_selection_path=results_root / "batch-selection.json",
        selected_batch_ids=(batch_id,),
        judge_routing_mode="always" if baseline else "risk-only",
        coalesce_candidate_families=not baseline,
        code_disclosure_mode=(
            "full-function" if baseline else "progressive-summary"
        ),
        reuse_function_summaries=not baseline,
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _all_decided_findings(result: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        finding
        for bucket in ("findings", "deferred_findings", "dropped_findings")
        for finding in result.get(bucket, [])
    ]


def _metrics(result: dict[str, Any], *, elapsed_seconds: float, artifact: Path) -> dict[str, Any]:
    statistics = result["statistics"]
    findings = _all_decided_findings(result)
    dispositions = Counter(
        finding.get("metadata", {})
        .get("judge_reporter", {})
        .get("decision", {})
        .get("disposition", "report")
        for finding in findings
    )
    statuses = Counter(finding["status"] for finding in findings)
    return {
        "artifact": str(artifact),
        "sha256": _sha256(artifact),
        "elapsed_seconds": round(elapsed_seconds, 4),
        "candidates_after_scope": result["batch_scope"]["candidates_after_scope"],
        "candidates_after_family_coalescing": result["batch_scope"][
            "candidates_after_family_coalescing"
        ],
        "candidates_coalesced": result["batch_scope"]["candidates_coalesced"],
        "processed_candidates": statistics["candidates"]["processed_candidates"],
        "reported_findings": len(result["findings"]),
        "status_counts": dict(sorted(statuses.items())),
        "disposition_counts": dict(sorted(dispositions.items())),
        "agent_calls": statistics["totals"]["agent_calls"],
        "agent_requests": statistics["totals"]["agent_requests"],
        "input_tokens": statistics["totals"]["input_tokens"],
        "output_tokens": statistics["totals"]["output_tokens"],
        "reasoning_output_tokens": statistics["totals"]["reasoning_output_tokens"],
        "recorded_pipeline_tokens": statistics["totals"]["tokens"],
        "exact_agent_session_tokens": statistics["agent_budget"]["consumed_tokens"],
        "functions_disclosed": statistics["roles"]["candidate_explorer"][
            "functions_disclosed"
        ],
        "function_cache": statistics["cache"],
        "agent_cache": statistics["agent_cache"],
        "validator_calls": statistics["candidates"]["validator_calls"],
        "judge_ai_candidates": statistics["judge_routing"]["ai_candidates"],
        "judge_ai_calls": statistics["judge_routing"]["ai_calls"],
        "judge_routing_mode": statistics["judge_routing"]["mode"],
        "stop_reason": statistics["exploration"]["stop_reason"],
        "policy": result["policy"],
        "role_agent_calls": {
            role: values["agent_calls"]
            for role, values in statistics["roles"].items()
            if values["agent_calls"]
        },
    }


def _root_cause_outcomes(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for finding in _all_decided_findings(result):
        location = finding["location"]
        key = f"{finding['kind']}:{location['path']}:{location.get('function', '?')}"
        entry = grouped.setdefault(
            key,
            {"statuses": set(), "dispositions": set(), "finding_ids": []},
        )
        entry["statuses"].add(finding["status"])
        entry["dispositions"].add(
            finding.get("metadata", {})
            .get("judge_reporter", {})
            .get("decision", {})
            .get("disposition", "report")
        )
        entry["finding_ids"].append(finding["id"])
    return {
        key: {
            "statuses": sorted(value["statuses"]),
            "dispositions": sorted(value["dispositions"]),
            "finding_ids": sorted(value["finding_ids"]),
        }
        for key, value in sorted(grouped.items())
    }


def _reduction(baseline: int | float, optimized: int | float) -> dict[str, Any]:
    avoided = baseline - optimized
    return {
        "baseline": baseline,
        "optimized": optimized,
        "avoided": avoided,
        "reduction_percent": round((avoided / baseline) * 100, 2) if baseline else 0.0,
    }


def build_comparison(
    baseline: dict[str, Any],
    optimized: dict[str, Any],
    *,
    baseline_metrics: dict[str, Any],
    optimized_metrics: dict[str, Any],
    batch_id: str,
    model: str,
) -> dict[str, Any]:
    baseline_outcomes = _root_cause_outcomes(baseline)
    optimized_outcomes = _root_cause_outcomes(optimized)
    common_keys = sorted(set(baseline_outcomes) & set(optimized_outcomes))
    retained = len(common_keys)
    baseline_count = len(baseline_outcomes)
    inconsistent_baseline = sorted(
        key for key, value in baseline_outcomes.items() if len(value["statuses"]) > 1
    )
    return {
        "schema_version": "1.0.0",
        "experiment": "userland-live-cold-orchestration-ablation",
        "batch_id": batch_id,
        "model": model,
        "profiles": {
            "site_baseline": baseline_metrics,
            "optimized": optimized_metrics,
        },
        "reductions": {
            "agent_calls": _reduction(
                baseline_metrics["agent_calls"], optimized_metrics["agent_calls"]
            ),
            "exact_agent_session_tokens": _reduction(
                baseline_metrics["exact_agent_session_tokens"],
                optimized_metrics["exact_agent_session_tokens"],
            ),
            "input_tokens": _reduction(
                baseline_metrics["input_tokens"], optimized_metrics["input_tokens"]
            ),
            "processed_candidates": _reduction(
                baseline_metrics["processed_candidates"],
                optimized_metrics["processed_candidates"],
            ),
        },
        "integrity": {
            "baseline_root_causes": baseline_outcomes,
            "optimized_root_causes": optimized_outcomes,
            "same_root_cause_keys": set(baseline_outcomes) == set(optimized_outcomes),
            "root_cause_retention": {
                "baseline": baseline_count,
                "optimized": len(optimized_outcomes),
                "retained": retained,
                "retention_percent": round((retained / baseline_count) * 100, 2)
                if baseline_count
                else 100.0,
            },
            "same_statuses_for_common_root_causes": all(
                baseline_outcomes[key]["statuses"]
                == optimized_outcomes[key]["statuses"]
                for key in common_keys
            ),
            "baseline_within_family_status_inconsistency": inconsistent_baseline,
            "quality_tradeoff_detected": any(
                baseline_outcomes[key]["statuses"]
                != optimized_outcomes[key]["statuses"]
                for key in common_keys
            ),
        },
        "interpretation_limits": [
            "This is one live cold run per profile on one selected semantic batch.",
            "The baseline disables root-cause family coalescing and primary-summary reuse and discloses the primary function body; it is intentionally naive.",
            "The optimized profile uses family coalescing, progressive summaries, shared summaries, and "
            + optimized_metrics.get("judge_routing_mode", "conditional")
            + " Judge routing.",
            "The mutable model alias and model nondeterminism prevent bit-identical reruns.",
            "This experiment measures orchestration efficiency, not repository-wide precision or recall.",
        ],
    }


def _markdown(comparison: dict[str, Any]) -> str:
    baseline = comparison["profiles"]["site_baseline"]
    optimized = comparison["profiles"]["optimized"]
    reductions = comparison["reductions"]
    integrity = comparison["integrity"]
    lines = [
        "# Userland 실제 모델 Cold Ablation",
        "",
        f"- 배치: `{comparison['batch_id']}`",
        f"- 모델: `{comparison['model']}`",
        "- 비교: site-level full-function always-Judge 기준선 vs family-level progressive "
        + optimized.get("judge_routing_mode", "conditional")
        + "-Judge 최적화",
        "",
        "| 항목 | 단순 기준선 | 최적화 | 감소율 |",
        "|---|---:|---:|---:|",
        f"| 처리 후보 | {baseline['processed_candidates']} | {optimized['processed_candidates']} | {reductions['processed_candidates']['reduction_percent']}% |",
        f"| 실제 Agent 호출 | {baseline['agent_calls']} | {optimized['agent_calls']} | {reductions['agent_calls']['reduction_percent']}% |",
        f"| exact Agent session token | {baseline['exact_agent_session_tokens']} | {optimized['exact_agent_session_tokens']} | {reductions['exact_agent_session_tokens']['reduction_percent']}% |",
        f"| input token | {baseline['input_tokens']} | {optimized['input_tokens']} | {reductions['input_tokens']['reduction_percent']}% |",
        f"| Validator 호출 | {baseline['validator_calls']} | {optimized['validator_calls']} | - |",
        f"| Judge AI 입력 후보 | {baseline['judge_ai_candidates']} | {optimized['judge_ai_candidates']} | - |",
        f"| 실행 시간(초) | {baseline['elapsed_seconds']} | {optimized['elapsed_seconds']} | - |",
        "",
        "## 결론 보존",
        "",
        f"- 동일 root-cause key: `{str(integrity['same_root_cause_keys']).lower()}`",
        f"- root-cause 보존율: `{integrity['root_cause_retention']['retention_percent']}%`",
        f"- 공통 root cause의 동일 status: `{str(integrity['same_statuses_for_common_root_causes']).lower()}`",
        f"- 품질 trade-off 관측: `{str(integrity['quality_tradeoff_detected']).lower()}`",
        f"- 기준선 내부 status 불일치 family 수: `{len(integrity['baseline_within_family_status_inconsistency'])}`",
        "",
        "## 해석 제한",
        "",
        *[f"- {item}" for item in comparison["interpretation_limits"]],
        "",
        "## 원본",
        "",
        f"- 기준선: `{baseline['artifact']}` (`{baseline['sha256']}`)",
        f"- 최적화: `{optimized['artifact']}` (`{optimized['sha256']}`)",
        "",
    ]
    return "\n".join(lines)


def _require_fresh(output_dir: Path) -> None:
    if output_dir.exists() and any(output_dir.iterdir()):
        raise SystemExit(
            f"live cold ablation requires a new empty output directory: {output_dir}"
        )


def _write_comparison(output_dir: Path, comparison: dict[str, Any]) -> None:
    (output_dir / "comparison.json").write_text(
        json.dumps(comparison, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output_dir / "comparison.md").write_text(
        _markdown(comparison), encoding="utf-8"
    )


def main() -> int:
    args = parse_args()
    experiment_root = args.experiment_root.resolve()
    results_root = args.results_root.resolve()
    output_dir = args.output_dir.resolve()
    profiles = {
        name: _profile_config(
            profile=name,
            experiment_root=experiment_root,
            results_root=results_root,
            output_dir=output_dir,
            batch_id=args.batch_id,
        )
        for name in ("site-baseline", "optimized")
    }
    if args.plan_only:
        print(
            json.dumps(
                {
                    name: {
                        "batch_id": config.selected_batch_ids[0],
                        "coalesce_candidate_families": config.coalesce_candidate_families,
                        "code_disclosure_mode": config.code_disclosure_mode,
                        "reuse_function_summaries": config.reuse_function_summaries,
                        "judge_routing_mode": config.judge_routing_mode,
                        "max_agent_calls": config.max_agent_calls,
                        "max_estimated_tokens": config.max_estimated_tokens,
                        "output": str(config.output_path),
                    }
                    for name, config in profiles.items()
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    if args.summarize_existing:
        comparison_path = output_dir / "comparison.json"
        if not comparison_path.exists():
            raise SystemExit(f"existing comparison metadata not found: {comparison_path}")
        previous = json.loads(comparison_path.read_text(encoding="utf-8"))
        baseline = json.loads((output_dir / "site-baseline.json").read_text(encoding="utf-8"))
        optimized = json.loads((output_dir / "optimized.json").read_text(encoding="utf-8"))
        comparison = build_comparison(
            baseline,
            optimized,
            baseline_metrics=previous["profiles"]["site_baseline"],
            optimized_metrics=previous["profiles"]["optimized"],
            batch_id=args.batch_id,
            model=args.model,
        )
        _write_comparison(output_dir, comparison)
        print(json.dumps(comparison["integrity"], indent=2, sort_keys=True))
        return 0 if comparison["integrity"]["same_root_cause_keys"] else 2

    _require_fresh(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        backend = CodexCLIBackend(
            model=args.model,
            reasoning_effort="max",
            timeout_seconds=args.timeout,
            max_output_tokens=args.agent_max_output_tokens,
            executable=args.codex_executable,
            role_reasoning_efforts=CodexCLIBackend.EFFICIENT_ROLE_EFFORTS,
        )
        backend.verify_login()
    except (ValueError, AgentBackendError) as error:
        raise SystemExit(f"{error}; no Codex role session was sent") from error

    results: dict[str, dict[str, Any]] = {}
    metrics: dict[str, dict[str, Any]] = {}
    for name in ("site-baseline", "optimized"):
        config = profiles[name]
        cache_path = output_dir / name / "agent-cache.json"
        print(f"starting {name} with fresh caches", flush=True)
        started = time.monotonic()
        result = run_pipeline(
            config,
            agent_runtime=CachedAgentRuntime(
                backend, AgentResponseCache(cache_path)
            ),
        )
        elapsed = time.monotonic() - started
        results[name] = result
        metrics[name] = _metrics(
            result, elapsed_seconds=elapsed, artifact=config.output_path
        )
        print(
            f"completed {name}: calls={metrics[name]['agent_calls']} "
            f"tokens={metrics[name]['exact_agent_session_tokens']}",
            flush=True,
        )

    comparison = build_comparison(
        results["site-baseline"],
        results["optimized"],
        baseline_metrics=metrics["site-baseline"],
        optimized_metrics=metrics["optimized"],
        batch_id=args.batch_id,
        model=args.model,
    )
    _write_comparison(output_dir, comparison)
    print(json.dumps(comparison["reductions"], indent=2, sort_keys=True))
    if not comparison["integrity"]["same_root_cause_keys"]:
        print(
            "ablation integrity check failed: optimized profile lost a root-cause key",
            file=sys.stderr,
        )
        return 2
    if not comparison["integrity"]["same_statuses_for_common_root_causes"]:
        print(
            "warning: root causes were retained but status outcomes changed; report the quality trade-off",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
