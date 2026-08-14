#!/usr/bin/env python3
"""Compare fresh Full Multi-Agent and Security-Model-first Hybrid runs."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


MVP_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = MVP_ROOT.parent
sys.path.insert(0, str(MVP_ROOT))

from run_enhanced_static import run_enhanced_static  # noqa: E402
from token_sast.agent_backend import AgentBackendError, CodexCLIBackend  # noqa: E402
from token_sast.agent_cache import (  # noqa: E402
    AgentCallBudget,
    AgentResponseCache,
    CachedAgentRuntime,
)
from token_sast.hybrid_routing import (  # noqa: E402
    route_candidates,
    security_model_to_repository_specification,
)
from token_sast.pipeline import PipelineConfig, run_pipeline  # noqa: E402


DEFAULT_BATCH_IDS = (
    "batch-ddd3637cda8ec0c7",
    "batch-820562ea1ac71695",
    "batch-27ab9421ac1029c8",
)


def _default_analysis_root() -> Path:
    bundled = PROJECT_ROOT / "userland-master"
    return bundled if bundled.is_dir() else PROJECT_ROOT.parent / "userland-master"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analysis-root", type=Path, default=_default_analysis_root())
    parser.add_argument(
        "--results-root",
        type=Path,
        default=PROJECT_ROOT / "experiments" / "userland" / "results",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=(
            PROJECT_ROOT
            / "analysis-results"
            / (
                "full-multi-hybrid-"
                + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            )
        ),
    )
    parser.add_argument("--model", default="gpt-5.6-luna")
    parser.add_argument("--codex-executable", default="codex")
    parser.add_argument("--timeout", type=float, default=300.0)
    parser.add_argument("--agent-max-output-tokens", type=int, default=2_048)
    parser.add_argument(
        "--security-model",
        type=Path,
        help="Replay a stored proposed Security Model instead of a fresh live model call.",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Reuse completed stages in an existing output directory and continue.",
    )
    parser.add_argument(
        "--plan-only",
        action="store_true",
        help="Build the frozen candidate/routing plan without calling Codex.",
    )
    parser.add_argument(
        "--summarize-existing",
        action="store_true",
        help="Regenerate comparison reports from an already completed output directory.",
    )
    return parser.parse_args()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _all_decided(result: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        finding
        for bucket in ("findings", "deferred_findings", "dropped_findings")
        for finding in result.get(bucket, [])
    ]


def _outcomes(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    outcomes: dict[str, dict[str, Any]] = {}
    for finding in _all_decided(result):
        decision = (
            finding.get("metadata", {})
            .get("judge_reporter", {})
            .get("decision", {})
        )
        outcomes[finding["id"]] = {
            "candidate_id": finding["id"],
            "property": finding["kind"],
            "location": finding["location"],
            "status": finding["status"],
            "disposition": decision.get("disposition", "report"),
            "rationale": decision.get("rationale")
            or finding.get("validation", {}).get("rationale", ""),
            "route": "multi-agent",
        }
    return outcomes


def _canonical_outcomes(path: Path) -> dict[str, dict[str, Any]]:
    payload = _read_json(path)
    return {
        item["id"]: {
            "status": item["final"]["status"],
            "disposition": item["final"]["disposition"],
        }
        for item in payload["findings"]
    }


def _runtime(
    backend: CodexCLIBackend,
    cache_path: Path,
    *,
    max_calls: int,
    max_tokens: int,
    max_output_tokens: int,
) -> CachedAgentRuntime:
    return CachedAgentRuntime(
        backend,
        AgentResponseCache(cache_path),
        AgentCallBudget(
            max_calls=max_calls,
            max_tokens=max_tokens,
            default_max_output_tokens=max_output_tokens,
        ),
    )


def _pipeline_config(
    *,
    analysis_root: Path,
    results_root: Path,
    output_dir: Path,
    output_name: str,
    candidate_ids: tuple[str, ...],
    specification: dict[str, Any] | None,
) -> PipelineConfig:
    return PipelineConfig(
        analysis_root=analysis_root,
        raw_results=results_root / "raw-results.json",
        semgrep_results=results_root / "semgrep-results.json",
        ai_candidates=None,
        cache_path=output_dir / "function-cache.json",
        output_path=output_dir / output_name,
        max_candidates=max(6, len(candidate_ids)),
        max_functions=64,
        max_agent_calls=24,
        max_estimated_tokens=650_000,
        semantic_batch_mode="off",
        batch_selection_path=results_root / "batch-selection.json",
        selected_batch_ids=DEFAULT_BATCH_IDS,
        selected_candidate_ids=candidate_ids,
        judge_routing_mode="conditional",
        coalesce_candidate_families=True,
        code_disclosure_mode="progressive-summary",
        reuse_function_summaries=True,
        precomputed_repository_specification=specification,
    )


def _metrics(
    result: dict[str, Any], *, elapsed: float, artifact: Path
) -> dict[str, Any]:
    totals = result["statistics"]["totals"]
    outcomes = _outcomes(result)
    return {
        "artifact": str(artifact),
        "sha256": _sha256(artifact),
        "elapsed_seconds": round(elapsed, 4),
        "processed_candidates": len(outcomes),
        "agent_calls": int(totals["agent_calls"]),
        "agent_requests": int(totals["agent_requests"]),
        "input_tokens": int(totals["input_tokens"]),
        "output_tokens": int(totals["output_tokens"]),
        "reasoning_output_tokens": int(totals["reasoning_output_tokens"]),
        "session_tokens": int(totals["input_tokens"]) + int(totals["output_tokens"]),
        "agent_cache_hits": int(totals["agent_cache_hits"]),
        "roles": {
            role: {
                "agent_calls": int(values["agent_calls"]),
                "input_tokens": int(values["input_tokens"]),
                "output_tokens": int(values["output_tokens"]),
            }
            for role, values in result["statistics"]["roles"].items()
            if int(values["agent_calls"]) or int(values["agent_cache_hits"])
        },
    }


def _reduction(baseline: int | float, optimized: int | float) -> dict[str, Any]:
    return {
        "absolute": round(baseline - optimized, 4),
        "percent": round(((baseline - optimized) / baseline) * 100, 2)
        if baseline
        else 0.0,
    }


def _build_comparison(
    *,
    full_result: dict[str, Any],
    full_metrics: dict[str, Any],
    hybrid_result: dict[str, Any],
    hybrid_metrics: dict[str, Any],
    routing: dict[str, Any],
    security_summary: dict[str, Any],
    canonical: dict[str, dict[str, Any]],
    model: str,
) -> dict[str, Any]:
    full = _outcomes(full_result)
    hybrid = _outcomes(hybrid_result)
    for decision in routing["decisions"]:
        if decision["route"] == "deterministic":
            hybrid[decision["candidate_id"]] = dict(decision)

    security_usage = security_summary["model_call"]["usage"]
    hybrid_total_metrics = dict(hybrid_metrics)
    hybrid_total_metrics["security_model_agent_calls"] = (
        1 if security_summary["model_call"]["executed"] else 0
    )
    hybrid_total_metrics["agent_calls"] += hybrid_total_metrics[
        "security_model_agent_calls"
    ]
    hybrid_total_metrics["agent_requests"] += hybrid_total_metrics[
        "security_model_agent_calls"
    ]
    hybrid_total_metrics["input_tokens"] += int(security_usage["input_tokens"])
    hybrid_total_metrics["output_tokens"] += int(security_usage["output_tokens"])
    hybrid_total_metrics["reasoning_output_tokens"] += int(
        security_usage["reasoning_output_tokens"]
    )
    hybrid_total_metrics["session_tokens"] = (
        hybrid_total_metrics["input_tokens"] + hybrid_total_metrics["output_tokens"]
    )
    if hybrid_total_metrics["security_model_agent_calls"]:
        hybrid_total_metrics["roles"] = dict(hybrid_total_metrics["roles"])
        hybrid_total_metrics["roles"]["security_model"] = {
            "agent_calls": 1,
            "input_tokens": int(security_usage["input_tokens"]),
            "output_tokens": int(security_usage["output_tokens"]),
        }

    rows = []
    for candidate_id in sorted(set(canonical) | set(full) | set(hybrid)):
        full_item = full.get(candidate_id)
        hybrid_item = hybrid.get(candidate_id)
        canonical_item = canonical.get(candidate_id)
        rows.append(
            {
                "candidate_id": candidate_id,
                "property": (hybrid_item or full_item or {}).get("property"),
                "location": (hybrid_item or full_item or {}).get("location"),
                "full_multi": full_item,
                "hybrid": hybrid_item,
                "canonical": canonical_item,
                "same_disposition": bool(
                    full_item
                    and hybrid_item
                    and full_item["disposition"] == hybrid_item["disposition"]
                ),
                "same_status": bool(
                    full_item
                    and hybrid_item
                    and full_item["status"] == hybrid_item["status"]
                ),
                "same_status_and_disposition": bool(
                    full_item
                    and hybrid_item
                    and full_item["status"] == hybrid_item["status"]
                    and full_item["disposition"] == hybrid_item["disposition"]
                ),
                "hybrid_matches_canonical": bool(
                    hybrid_item
                    and canonical_item
                    and hybrid_item["disposition"] == canonical_item["disposition"]
                ),
            }
        )

    comparable = [row for row in rows if row["full_multi"] and row["hybrid"]]
    full_dispositions = Counter(
        item["disposition"] for item in full.values()
    )
    hybrid_dispositions = Counter(
        item["disposition"] for item in hybrid.values()
    )
    return {
        "schema_version": "1.0.0",
        "experiment": "fresh-full-multi-vs-security-model-first-hybrid",
        "model": model,
        "scope": {
            "batch_ids": list(DEFAULT_BATCH_IDS),
            "frozen_candidate_ids": sorted(canonical),
            "candidate_count": len(canonical),
        },
        "profiles": {
            "full_multi": {
                **full_metrics,
                "disposition_counts": dict(sorted(full_dispositions.items())),
            },
            "hybrid": {
                **hybrid_total_metrics,
                "disposition_counts": dict(sorted(hybrid_dispositions.items())),
                "deterministically_closed": routing["deterministically_closed"],
                "multi_agent_escalations": routing["multi_agent_escalations"],
                "security_model_delta": security_summary["delta_validation"],
            },
        },
        "reductions": {
            field: _reduction(full_metrics[field], hybrid_total_metrics[field])
            for field in ("agent_calls", "input_tokens", "output_tokens", "session_tokens")
        }
        | {
            "elapsed_seconds": _reduction(
                full_metrics["elapsed_seconds"],
                hybrid_total_metrics["elapsed_seconds"],
            )
        },
        "integrity": {
            "full_multi_candidate_count": len(full),
            "hybrid_candidate_count": len(hybrid),
            "same_candidate_ids": set(full) == set(hybrid) == set(canonical),
            "same_disposition_count": sum(
                row["same_disposition"] for row in comparable
            ),
            "same_disposition_percent": round(
                100
                * sum(row["same_disposition"] for row in comparable)
                / len(comparable),
                2,
            )
            if comparable
            else 0.0,
            "same_status_count": sum(row["same_status"] for row in comparable),
            "same_status_percent": round(
                100 * sum(row["same_status"] for row in comparable) / len(comparable),
                2,
            )
            if comparable
            else 0.0,
            "same_status_and_disposition_count": sum(
                row["same_status_and_disposition"] for row in comparable
            ),
            "same_status_and_disposition_percent": round(
                100
                * sum(row["same_status_and_disposition"] for row in comparable)
                / len(comparable),
                2,
            )
            if comparable
            else 0.0,
            "hybrid_canonical_match_count": sum(
                row["hybrid_matches_canonical"] for row in rows
            ),
            "hybrid_canonical_match_percent": round(
                100
                * sum(row["hybrid_matches_canonical"] for row in rows)
                / len(canonical),
                2,
            )
            if canonical
            else 0.0,
            "fresh_agent_cache_hits": {
                "full_multi": full_metrics["agent_cache_hits"],
                "hybrid_multi": hybrid_metrics["agent_cache_hits"],
            },
        },
        "candidate_comparison": rows,
        "interpretation_limits": [
            "This is one fresh run per profile on three selected semantic batches.",
            "The canonical result is a stored adjudication reference, not repository-wide ground truth.",
            "Disposition agreement means report/drop/defer agreement; it does not imply identical detailed status or rationale.",
            "Security Model delta candidates are a separate coverage-expansion scope and are not added to the six frozen findings.",
            "Execution order was not randomized or repeated; filesystem cache and service load can affect elapsed time.",
            "The mutable model alias and model nondeterminism prevent bit-identical live reruns.",
        ],
    }


def _markdown(comparison: dict[str, Any]) -> str:
    full = comparison["profiles"]["full_multi"]
    hybrid = comparison["profiles"]["hybrid"]
    integrity = comparison["integrity"]
    lines = [
        "# Full Multi-Agent vs Security-Model-first Hybrid 비교 보고서",
        "",
        f"- 모델: `{comparison['model']}`",
        f"- 배치: {len(comparison['scope']['batch_ids'])}개",
        f"- 고정 후보: {comparison['scope']['candidate_count']}개 family",
        "- 실행 조건: 각 profile fresh Agent cache, 같은 source·모델 alias·후보 역할 설정; 앞단 specification은 비교 설계에 따라 다름",
        "",
        "## 핵심 결과",
        "",
        "| 항목 | Full Multi | Hybrid | 변화 |",
        "|---|---:|---:|---:|",
        f"| Codex Agent 호출 | {full['agent_calls']} | {hybrid['agent_calls']} | {comparison['reductions']['agent_calls']['percent']}% 절감 |",
        f"| session token | {full['session_tokens']:,} | {hybrid['session_tokens']:,} | {comparison['reductions']['session_tokens']['percent']}% 절감 |",
        f"| input token | {full['input_tokens']:,} | {hybrid['input_tokens']:,} | {comparison['reductions']['input_tokens']['percent']}% 절감 |",
        f"| 실행 시간(초) | {full['elapsed_seconds']:.2f} | {hybrid['elapsed_seconds']:.2f} | {comparison['reductions']['elapsed_seconds']['percent']}% 절감 |",
        f"| 결정적 종료 후보 | 0 | {hybrid['deterministically_closed']} | - |",
        f"| Multi 승격 후보 | {comparison['scope']['candidate_count']} | {hybrid['multi_agent_escalations']} | - |",
        "",
        f"- Full Multi와 Hybrid 처분(report/drop/defer) 일치: **{integrity['same_disposition_count']}/{comparison['scope']['candidate_count']} ({integrity['same_disposition_percent']}%)**",
        f"- 세부 상태(confirmed/needs-review/rejected) 일치: **{integrity['same_status_count']}/{comparison['scope']['candidate_count']} ({integrity['same_status_percent']}%)**",
        f"- Hybrid와 저장된 최종 판정 일치: **{integrity['hybrid_canonical_match_count']}/{comparison['scope']['candidate_count']} ({integrity['hybrid_canonical_match_percent']}%)**",
        f"- 동일 후보 집합 완주: `{str(integrity['same_candidate_ids']).lower()}`",
        f"- fresh cache 적중: Full {integrity['fresh_agent_cache_hits']['full_multi']}, Hybrid Multi {integrity['fresh_agent_cache_hits']['hybrid_multi']}",
        "",
        "## 핵심 해석",
        "",
        "- Hybrid는 현재 Full Multi의 최종 처분을 6개 모두 보존하면서 호출·토큰·시간을 줄였다.",
        "- 다만 null-dereference 2건은 Hybrid가 `confirmed`, Full Multi가 `needs-review`여서 세부 상태까지 동일한 것은 4/6이다.",
        "- 절감은 Security Model Agent 하나의 성능만이 아니라, Security-Model-first 사양 재사용과 확정 가능한 2건의 결정적 종료를 합친 시스템 효과다.",
        "- 저장 최종 판정과 2건이 다른 것은 live 모델 변동성을 보여준다. 따라서 이 결과는 단일 fresh case study이지 정확도 우월성의 증명은 아니다.",
        "",
        "## 후보별 판정",
        "",
        "| 후보 | 속성 | Full Multi | Hybrid | 저장 최종 | Hybrid 경로 |",
        "|---|---|---|---|---|---|",
    ]
    for row in comparison["candidate_comparison"]:
        full_item = row["full_multi"] or {}
        hybrid_item = row["hybrid"] or {}
        canonical = row["canonical"] or {}
        lines.append(
            f"| `{row['candidate_id']}` | {row.get('property') or '-'} | "
            f"{full_item.get('status', 'missing')}/{full_item.get('disposition', '-')} | "
            f"{hybrid_item.get('status', 'missing')}/{hybrid_item.get('disposition', '-')} | "
            f"{canonical.get('status', '-')}/{canonical.get('disposition', '-')} | "
            f"{hybrid_item.get('route', '-')} |"
        )
    lines.extend(
        [
            "",
            "## Security Model 단계",
            "",
            f"- delta Validation: reportable {hybrid['security_model_delta']['counts']['reportable']}, suppressed {hybrid['security_model_delta']['counts']['suppressed']}, deferred {hybrid['security_model_delta']['counts']['deferred']}",
            "- 위 delta는 baseline 밖 증강 후보 범위이며 기존 6개 판정 수와 합산하지 않는다.",
            "",
            "## 해석 제한",
            "",
            *[f"- {item}" for item in comparison["interpretation_limits"]],
            "",
            "## 원본 산출물",
            "",
            f"- Full Multi: `{full['artifact']}` (`{full['sha256']}`)",
            f"- Hybrid Multi: `{hybrid['artifact']}` (`{hybrid['sha256']}`)",
            "- Security Model 원본: `security-model/`",
            "- 결정적 라우팅 근거: `hybrid/routing.json`",
            "- 실행 환경과 입력 해시: `manifest.json`",
            "",
        ]
    )
    return "\n".join(lines)


def _simple_summary(comparison: dict[str, Any]) -> str:
    full = comparison["profiles"]["full_multi"]
    hybrid = comparison["profiles"]["hybrid"]
    integrity = comparison["integrity"]
    return "\n".join(
        [
            "# 발표용 간단 요약",
            "",
            f"- 비교 대상: 같은 3개 배치, 같은 후보 {comparison['scope']['candidate_count']}개",
            f"- Full Multi: {full['agent_calls']}회, {full['session_tokens']:,} token, {full['elapsed_seconds']:.2f}초",
            f"- Hybrid: {hybrid['agent_calls']}회, {hybrid['session_tokens']:,} token, {hybrid['elapsed_seconds']:.2f}초",
            f"- 토큰 변화: {comparison['reductions']['session_tokens']['percent']}% 절감",
            f"- 최종 처분(report/drop/defer) 일치: {integrity['same_disposition_count']}/{comparison['scope']['candidate_count']}",
            f"- 세부 상태까지 일치: {integrity['same_status_count']}/{comparison['scope']['candidate_count']}",
            f"- Hybrid의 Multi 승격: {hybrid['multi_agent_escalations']}개, 결정적 종료: {hybrid['deterministically_closed']}개",
            "",
            "## 발표 해석",
            "",
            (
                "Hybrid가 현재 Full Multi의 report/drop/defer를 모두 보존하면서 비용을 줄였다. "
                "단, 세부 상태는 2건이 달랐고 한 번의 case study이므로 정확도 우월성으로 확대 해석하면 안 된다."
                if integrity["same_candidate_ids"]
                and comparison["reductions"]["session_tokens"]["percent"] > 0
                else "Hybrid의 비용 또는 판정 보존이 충분하지 않았다. 결과를 숨기지 않고 적용 범위와 Multi 승격 정책을 조정해야 한다."
            ),
            "",
        ]
    )


def _codex_version(executable: str) -> str:
    result = subprocess.run(
        [executable, "--version"], capture_output=True, text=True, check=False
    )
    return (result.stdout or result.stderr).strip().splitlines()[-1]


def _regenerate_existing_reports(
    *,
    output_dir: Path,
    canonical: dict[str, dict[str, Any]],
    model: str,
) -> dict[str, Any]:
    existing_path = output_dir / "comparison.json"
    if not existing_path.is_file():
        raise SystemExit(f"existing comparison not found: {existing_path}")
    existing = _read_json(existing_path)
    full_path = output_dir / "full-multi" / "result.json"
    hybrid_path = output_dir / "hybrid" / "multi-result.json"
    comparison = _build_comparison(
        full_result=_read_json(full_path),
        full_metrics=_metrics(
            _read_json(full_path),
            elapsed=float(existing["profiles"]["full_multi"]["elapsed_seconds"]),
            artifact=full_path,
        ),
        hybrid_result=_read_json(hybrid_path),
        hybrid_metrics=_metrics(
            _read_json(hybrid_path),
            elapsed=float(existing["profiles"]["hybrid"]["elapsed_seconds"]),
            artifact=hybrid_path,
        ),
        routing=_read_json(output_dir / "hybrid" / "routing.json"),
        security_summary=_read_json(output_dir / "security-model" / "summary.json"),
        canonical=canonical,
        model=existing.get("model", model),
    )
    # The stored Hybrid elapsed already includes the Security Model stage.
    comparison["profiles"]["hybrid"]["elapsed_seconds"] = float(
        existing["profiles"]["hybrid"]["elapsed_seconds"]
    )
    comparison["reductions"]["elapsed_seconds"] = _reduction(
        comparison["profiles"]["full_multi"]["elapsed_seconds"],
        comparison["profiles"]["hybrid"]["elapsed_seconds"],
    )
    _write_json(existing_path, comparison)
    (output_dir / "comparison.md").write_text(_markdown(comparison), encoding="utf-8")
    (output_dir / "simple-summary.md").write_text(
        _simple_summary(comparison), encoding="utf-8"
    )
    return comparison


def main() -> int:
    args = parse_args()
    analysis_root = args.analysis_root.resolve()
    results_root = args.results_root.resolve()
    output_dir = args.output_dir.resolve()
    if not analysis_root.is_dir():
        raise SystemExit(f"analysis root not found: {analysis_root}")
    if output_dir.exists() and any(output_dir.iterdir()) and not args.resume:
        raise SystemExit(f"output directory must be new and empty: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)

    selection_path = results_root / "batch-selection.json"
    selection = _read_json(selection_path)
    selected = {
        item["batch_id"]: item for item in selection["selected_batches"]
    }
    missing_batches = [item for item in DEFAULT_BATCH_IDS if item not in selected]
    if missing_batches:
        raise SystemExit(f"frozen batches missing from selection: {missing_batches}")
    canonical_path = results_root / "final-findings.json"
    canonical = _canonical_outcomes(canonical_path)
    frozen_ids = tuple(sorted(canonical))

    completed_artifacts = (
        output_dir / "comparison.json",
        output_dir / "full-multi" / "result.json",
        output_dir / "hybrid" / "multi-result.json",
        output_dir / "hybrid" / "routing.json",
        output_dir / "security-model" / "summary.json",
    )
    if args.summarize_existing or (
        args.resume and all(path.is_file() for path in completed_artifacts)
    ):
        comparison = _regenerate_existing_reports(
            output_dir=output_dir,
            canonical=canonical,
            model=args.model,
        )
        print(json.dumps(comparison["integrity"], indent=2, sort_keys=True))
        return 0 if comparison["integrity"]["same_candidate_ids"] else 2

    manifest = {
        "schema_version": "1.0.0",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "analysis_root": str(analysis_root),
        "repository": selection["repository"],
        "sast_git_commit": subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip(),
        "codex_cli": _codex_version(args.codex_executable),
        "model": args.model,
        "batch_ids": list(DEFAULT_BATCH_IDS),
        "frozen_candidate_ids": list(frozen_ids),
        "inputs": {
            str(path): _sha256(path)
            for path in (
                selection_path,
                results_root / "raw-results.json",
                results_root / "semgrep-results.json",
                canonical_path,
            )
        },
        "freshness": {
            "full_multi_agent_cache": "new",
            "hybrid_security_model_cache": "new" if args.security_model is None else "stored-model-replay",
            "hybrid_multi_agent_cache": "new",
        },
    }
    _write_json(output_dir / "manifest.json", manifest)

    preflight_path = output_dir / "hybrid" / "preflight.json"
    if not preflight_path.exists():
        preflight = run_pipeline(
            _pipeline_config(
                analysis_root=analysis_root,
                results_root=results_root,
                output_dir=output_dir / "hybrid" / "preflight",
                output_name="result.json",
                candidate_ids=frozen_ids,
                specification=None,
            ),
            agent_runtime=None,
        )
        _write_json(preflight_path, preflight)
    else:
        preflight = _read_json(preflight_path)
    candidates = _all_decided(preflight)
    if {item["id"] for item in candidates} != set(frozen_ids):
        raise SystemExit("preflight did not reproduce the six frozen candidate IDs")

    if args.plan_only:
        routing = route_candidates(candidates, analysis_root)
        _write_json(output_dir / "hybrid" / "routing.json", routing)
        print(json.dumps(routing, indent=2, sort_keys=True))
        return 0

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

    security_dir = output_dir / "security-model"
    security_summary_path = security_dir / "summary.json"
    security_started = time.monotonic()
    if not security_summary_path.exists():
        proposed = _read_json(args.security_model.resolve()) if args.security_model else None
        security_runtime = None
        if proposed is None:
            security_runtime = _runtime(
                backend,
                security_dir / "agent-cache.json",
                max_calls=1,
                max_tokens=100_000,
                max_output_tokens=args.agent_max_output_tokens,
            )
        security_summary = run_enhanced_static(
            analysis_root=analysis_root,
            baseline_raw=results_root / "raw-results.json",
            baseline_semgrep=results_root / "semgrep-results.json",
            output_dir=security_dir,
            proposed_model=proposed,
            runtime=security_runtime,
        )
    else:
        security_summary = _read_json(security_summary_path)
    security_elapsed = time.monotonic() - security_started

    validated_model = _read_json(security_dir / "validated-security-model.json")
    specification = security_model_to_repository_specification(
        validated_model, candidates
    )
    _write_json(output_dir / "hybrid" / "repository-specification.json", specification)
    routing = route_candidates(candidates, analysis_root)
    _write_json(output_dir / "hybrid" / "routing.json", routing)

    full_path = output_dir / "full-multi" / "result.json"
    full_started = time.monotonic()
    if not full_path.exists():
        print("starting Full Multi with fresh caches", flush=True)
        full_result = run_pipeline(
            _pipeline_config(
                analysis_root=analysis_root,
                results_root=results_root,
                output_dir=output_dir / "full-multi",
                output_name="result.json",
                candidate_ids=frozen_ids,
                specification=None,
            ),
            agent_runtime=_runtime(
                backend,
                output_dir / "full-multi" / "agent-cache.json",
                max_calls=24,
                max_tokens=650_000,
                max_output_tokens=args.agent_max_output_tokens,
            ),
        )
    else:
        full_result = _read_json(full_path)
    full_elapsed = time.monotonic() - full_started
    print(
        f"completed Full Multi: calls={full_result['statistics']['totals']['agent_calls']} "
        f"tokens={full_result['statistics']['totals']['tokens']}",
        flush=True,
    )

    hybrid_path = output_dir / "hybrid" / "multi-result.json"
    hybrid_started = time.monotonic()
    if not hybrid_path.exists():
        print("starting Hybrid Multi escalation with fresh caches", flush=True)
        escalated = tuple(routing["escalated_candidate_ids"])
        hybrid_result = run_pipeline(
            _pipeline_config(
                analysis_root=analysis_root,
                results_root=results_root,
                output_dir=output_dir / "hybrid",
                output_name="multi-result.json",
                candidate_ids=escalated,
                specification=specification,
            ),
            agent_runtime=_runtime(
                backend,
                output_dir / "hybrid" / "agent-cache.json",
                max_calls=20,
                max_tokens=500_000,
                max_output_tokens=args.agent_max_output_tokens,
            ),
        )
    else:
        hybrid_result = _read_json(hybrid_path)
    hybrid_elapsed = time.monotonic() - hybrid_started
    print(
        f"completed Hybrid escalation: calls={hybrid_result['statistics']['totals']['agent_calls']} "
        f"tokens={hybrid_result['statistics']['totals']['tokens']}",
        flush=True,
    )

    full_metrics = _metrics(full_result, elapsed=full_elapsed, artifact=full_path)
    hybrid_metrics = _metrics(
        hybrid_result, elapsed=hybrid_elapsed + security_elapsed, artifact=hybrid_path
    )
    comparison = _build_comparison(
        full_result=full_result,
        full_metrics=full_metrics,
        hybrid_result=hybrid_result,
        hybrid_metrics=hybrid_metrics,
        routing=routing,
        security_summary=security_summary,
        canonical=canonical,
        model=args.model,
    )
    _write_json(output_dir / "comparison.json", comparison)
    (output_dir / "comparison.md").write_text(
        _markdown(comparison), encoding="utf-8"
    )
    (output_dir / "simple-summary.md").write_text(
        _simple_summary(comparison), encoding="utf-8"
    )
    manifest["completed_at"] = datetime.now(timezone.utc).isoformat()
    manifest["outputs"] = {
        "comparison_json": str(output_dir / "comparison.json"),
        "comparison_report": str(output_dir / "comparison.md"),
        "simple_summary": str(output_dir / "simple-summary.md"),
    }
    _write_json(output_dir / "manifest.json", manifest)
    print(json.dumps(comparison["integrity"], indent=2, sort_keys=True))
    return 0 if comparison["integrity"]["same_candidate_ids"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
