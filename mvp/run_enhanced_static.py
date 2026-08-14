#!/usr/bin/env python3
"""Generate a verified project model, compile rules, and rescan statically."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


MVP_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = MVP_ROOT.parent
sys.path.insert(0, str(MVP_ROOT))

from token_sast.agent_backend import AgentBackendError, CodexCLIBackend  # noqa: E402
from token_sast.agent_cache import (  # noqa: E402
    AgentCallBudget,
    AgentResponseCache,
    CachedAgentRuntime,
)
from token_sast.batch_selection import (  # noqa: E402
    expand_selected_functions,
    score_batches,
    select_diverse_batches,
)
from token_sast.delta_validation import validate_delta_candidates  # noqa: E402
from token_sast.enhanced_static import (  # noqa: E402
    compile_semgrep_rules,
    security_model_payload,
    validate_security_model,
    write_json,
)
from token_sast.graph import RepositoryGraph, SemanticBatchBuilder  # noqa: E402
from token_sast.local_tools import run_semgrep  # noqa: E402
from token_sast.normalizers import load_candidates, normalize_semgrep  # noqa: E402
from token_sast.repository import RepositoryMap  # noqa: E402
from token_sast.schema import merge_findings  # noqa: E402


ENHANCED_SELECTION_POLICY = "ai-security-model-static-rescan-v1"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analysis-root", type=Path, required=True)
    parser.add_argument("--baseline-raw", type=Path, required=True)
    parser.add_argument("--baseline-semgrep", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument(
        "--security-model",
        type=Path,
        help="Use a stored proposed model instead of calling an AI role.",
    )
    parser.add_argument("--agent-cache", type=Path)
    parser.add_argument("--model", default="gpt-5.6-luna")
    parser.add_argument("--codex-executable", default="codex")
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument("--max-model-tokens", type=int, default=30000)
    parser.add_argument("--agent-max-output-tokens", type=int, default=1024)
    parser.add_argument(
        "--max-batches",
        type=int,
        default=3,
        help="Maximum number of semantic batches selected from baseline plus delta candidates.",
    )
    return parser.parse_args()


def run_enhanced_static(
    *,
    analysis_root: Path,
    baseline_raw: Path,
    baseline_semgrep: Path,
    output_dir: Path,
    proposed_model: dict[str, Any] | None = None,
    runtime: CachedAgentRuntime | None = None,
    max_batches: int = 3,
) -> dict[str, Any]:
    if max_batches < 1:
        raise ValueError("max_batches must be at least 1")
    root = analysis_root.resolve()
    output = output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    repository_map = RepositoryMap.build(root)
    payload = security_model_payload(repository_map)
    write_json(output / "model-input.json", payload)

    model_call: dict[str, Any]
    if proposed_model is None:
        if runtime is None:
            raise ValueError("runtime is required when no stored security model is supplied")
        call = runtime.call("security_model_generation", payload)
        proposed_model = call.output
        model_call = {
            "executed": not call.cached,
            "cached": call.cached,
            "backend": call.backend,
            "model": call.model,
            "usage": call.usage.to_dict(),
            "saved_usage": call.saved_usage.to_dict() if call.saved_usage else None,
            "response_id": call.response_id,
        }
    else:
        model_call = {
            "executed": False,
            "cached": False,
            "backend": "stored-model-replay",
            "model": None,
            "usage": {
                "input_tokens": 0,
                "output_tokens": 0,
                "total_tokens": 0,
                "cached_input_tokens": 0,
                "reasoning_output_tokens": 0,
            },
            "saved_usage": None,
            "response_id": None,
        }
    write_json(output / "proposed-security-model.json", proposed_model)

    validated_model, rejected = validate_security_model(proposed_model, repository_map)
    write_json(output / "validated-security-model.json", validated_model)
    write_json(output / "rejected-model-items.json", {"items": rejected})
    generated_rules = compile_semgrep_rules(validated_model)
    rules_path = output / "generated-rules.yml"
    write_json(rules_path, generated_rules)

    enhanced_semgrep_path = output / "enhanced-semgrep-results.json"
    if generated_rules["rules"]:
        tool_record, enhanced_payload = run_semgrep(
            root,
            rules_path=rules_path,
            result_path=enhanced_semgrep_path,
            state_dir=output / "semgrep-state",
        )
    else:
        tool_record = {
            "tool": "semgrep-ce",
            "status": "skipped-no-validated-rules",
            "finding_count": 0,
            "error_count": 0,
        }
        enhanced_payload = {
            "version": None,
            "results": [],
            "errors": [],
            "paths": {"scanned": []},
        }
        write_json(enhanced_semgrep_path, enhanced_payload)

    baseline_findings, _ = load_candidates(
        baseline_raw.resolve(),
        baseline_semgrep.resolve(),
        None,
        root,
        include_initial_clang=False,
    )
    baseline_attached = repository_map.attach_functions(baseline_findings)
    baseline_unique, _ = merge_findings(baseline_attached)
    generated_findings, generated_filtered = normalize_semgrep(enhanced_payload, root)
    generated_attached = repository_map.attach_functions(generated_findings)
    generated_unique, generated_duplicates = merge_findings(generated_attached)

    baseline_ids = {finding["id"] for finding in baseline_unique}
    added = [finding for finding in generated_unique if finding["id"] not in baseline_ids]
    combined, combined_duplicates = merge_findings([*baseline_unique, *generated_unique])
    write_json(
        output / "enhanced-findings.json",
        {
            "schema_version": "1.0.0",
            "baseline_finding_ids": sorted(baseline_ids),
            "added_finding_ids": [finding["id"] for finding in added],
            "findings": combined,
        },
    )
    validation = validate_delta_candidates(
        added,
        validated_model,
        repository_map,
        enhanced_payload,
    )
    write_json(output / "validation-results.json", validation)
    write_json(
        output / "validated-delta-findings.json",
        {
            "schema_version": "1.0.0",
            "findings": [
                {
                    "finding": finding,
                    "validation": receipt,
                }
                for finding, receipt in zip(added, validation["receipts"])
            ],
        },
    )
    (output / "validation-summary.md").write_text(
        _validation_markdown(validation), encoding="utf-8"
    )

    graph = RepositoryGraph.from_repository_map(repository_map)
    graph.add_critical_operations_from_findings(combined)
    catalog = SemanticBatchBuilder(graph).build_catalog()
    scored = score_batches(graph, catalog, combined)
    selected = expand_selected_functions(
        graph, select_diverse_batches(scored, count=max_batches)
    )
    selection = {
        "schema_version": "1.0.0",
        "selection_policy_version": ENHANCED_SELECTION_POLICY,
        "selection_deferred": False,
        "selection_count": len(selected),
        "selected_batch_ids": [item["batch_id"] for item in selected],
        "selected_batches": selected,
        "repository": {
            "directory": root.name,
            "repository_id": repository_map.repository_id,
            "file_count": len(repository_map.files),
            "function_count": len(repository_map.records),
        },
        "candidate_sources": {
            "baseline": len(baseline_unique),
            "ai_generated_static_rule": len(generated_unique),
            "combined": len(combined),
        },
    }
    write_json(output / "enhanced-batch-selection.json", selection)

    summary = {
        "schema_version": "1.0.0",
        "mode": "ai-model-augmented-static-analysis",
        "status": "completed" if tool_record.get("status") != "failed" else "failed",
        "repository_id": repository_map.repository_id,
        "model_call": model_call,
        "security_model": {
            "opportunities": len(payload["wrapper_opportunities"]),
            "proposed_wrappers": len(proposed_model.get("wrappers", [])),
            "validated_wrappers": len(validated_model["wrappers"]),
            "rejected_wrappers": len(rejected),
            "compiled_rules": len(generated_rules["rules"]),
            "validated_sources": len(validated_model.get("sources", [])),
            "validated_propagators": len(validated_model.get("propagators", [])),
            "validated_sanitizers": len(validated_model.get("sanitizers", [])),
        },
        "static_scan": {
            "status": tool_record.get("status"),
            "raw_matches": len(enhanced_payload.get("results", [])),
            "parse_errors": len(enhanced_payload.get("errors", [])),
            "filtered_matches": generated_filtered,
            "generated_unique_candidates": len(generated_unique),
            "generated_duplicates_removed": generated_duplicates,
            "taint_matches": len(
                [
                    item
                    for item in enhanced_payload.get("results", [])
                    if item.get("extra", {}).get("metadata", {}).get("rule_mode")
                    == "taint"
                ]
            ),
        },
        "delta": {
            "baseline_unique_candidates": len(baseline_unique),
            "added_unique_candidates": len(added),
            "combined_unique_candidates": len(combined),
            "combined_duplicates_removed": combined_duplicates,
            "added_finding_ids": [finding["id"] for finding in added],
            "added_locations": [finding["location"] for finding in added],
        },
        "enhanced_batch_selection": {
            "selected_batch_ids": selection["selected_batch_ids"],
            "selected_properties": [item["property"] for item in selected],
        },
        "delta_validation": {
            "candidate_count": validation["candidate_count"],
            "coverage_complete": validation["coverage_complete"],
            "counts": validation["counts"],
            "result": "validation-results.json",
        },
        "claim_boundary": (
            "증강 신규 후보는 생성된 정적 규칙의 출력이다. 제한 Validation은 그 신규 "
            "instance만 판정하며, 이번 재생에서 살아남은 추가 취약점은 없다. 후보 수 증가는 "
            "precision, recall 또는 실제 false negative 개선을 뜻하지 않는다."
        ),
    }
    write_json(output / "summary.json", summary)
    (output / "summary.md").write_text(_summary_markdown(summary), encoding="utf-8")
    return summary


def _summary_markdown(summary: dict[str, Any]) -> str:
    usage = summary["model_call"]["usage"]
    lines = [
        "# AI 증강 정적 분석 결과",
        "",
        f"- 상태: `{summary['status']}`",
        f"- AI 실호출: {1 if summary['model_call']['executed'] else 0}회",
        f"- AI session token: {usage['total_tokens']:,}",
        f"- 검증된 wrapper: {summary['security_model']['validated_wrappers']}개",
        f"- 컴파일된 정적 규칙: {summary['security_model']['compiled_rules']}개",
        f"- 검증된 source / propagator / sanitizer: "
        f"{summary['security_model']['validated_sources']} / "
        f"{summary['security_model']['validated_propagators']} / "
        f"{summary['security_model']['validated_sanitizers']}개",
        f"- baseline 고유 후보: {summary['delta']['baseline_unique_candidates']}건",
        f"- 증강 신규 고유 후보: {summary['delta']['added_unique_candidates']}건",
        f"- delta Validation reportable / suppressed / deferred: "
        f"{summary['delta_validation']['counts']['reportable']} / "
        f"{summary['delta_validation']['counts']['suppressed']} / "
        f"{summary['delta_validation']['counts']['deferred']}",
        "",
        "## 결과 해석",
        "",
        f"- 정적 baseline 밖 wrapper call-site 후보는 "
        f"{summary['delta']['added_unique_candidates']}건 늘었다.",
        f"- 제한 Validation을 통과한 추가 취약점은 "
        f"{summary['delta_validation']['counts']['reportable']}건이다.",
        "- 이 실행에서 확인한 범위는 프로젝트 wrapper를 규칙으로 바꿔 후보 범위를 "
        "넓힌 데까지다. 탐지 성능 향상은 ground truth 비교가 있어야 판단할 수 있다.",
        "- 이 수치의 AI 비용 0은 저장 모델 재생 비용이다. IR v2 prompt의 live 호출 비용은 "
        "측정하지 않았다.",
        "",
        "## 신규 후보",
        "",
        "| Finding | 위치 |",
        "|---|---|",
    ]
    for finding_id, location in zip(
        summary["delta"]["added_finding_ids"],
        summary["delta"]["added_locations"],
    ):
        lines.append(f"| `{finding_id}` | `{location['path']}:{location['line']}` |")
    lines.extend(["", summary["claim_boundary"], ""])
    return "\n".join(lines)


def _validation_markdown(validation: dict[str, Any]) -> str:
    lines = [
        "# 증강 신규 후보 제한 Validation",
        "",
        f"- 입력 후보: {validation['candidate_count']}건",
        f"- 전체 receipt 생성: {'예' if validation['coverage_complete'] else '아니오'}",
        f"- reportable / suppressed / deferred: "
        f"{validation['counts']['reportable']} / "
        f"{validation['counts']['suppressed']} / "
        f"{validation['counts']['deferred']}",
        "",
        "판정 기준은 `source → propagator/control → sink`다. source가 해당 instance의 "
        "추적 인자에 도달하면 `reportable`, literal·정적 초기화로 닫히면 `suppressed`, "
        "해석이 끝나지 않으면 `deferred`로 남긴다.",
        "",
        "| Candidate | 위치 | 판정 | 핵심 근거 | confidence |",
        "|---|---|---|---|---:|",
    ]
    for item in validation["receipts"]:
        location = item["affected_location"]
        tracked = item.get("tracked_arguments", [])
        expressions = ", ".join(
            f"arg{arg['argument_index']}={arg.get('expression', '?')} ({arg.get('state', 'unknown')})"
            for arg in tracked
        )
        basis = (
            "외부 source 미도달; " + expressions
            if item.get("source", {}).get("reaches_candidate") is False
            else item.get("counterevidence_or_proof_gap", "개별 receipt 참조")
        )
        basis = basis.replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| `{item['candidate_id']}` | `{location['path']}:{location['line']}` | "
            f"{item['disposition']} | {basis} | {item['confidence']:.2f} |"
        )
    lines.extend(
        [
            "",
            "각 후보의 source·control·sink, rubric, counterevidence와 proof gap은 "
            "`validation-results.json`에 개별 receipt로 기록했다.",
            "",
            "이 결과는 네 command-injection 후보에만 적용된다. PATH 기반 실행 파일 "
            "선택 문제와 다른 취약점 유형의 안전성을 대신 판정하지 않는다.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    args = parse_args()
    proposed = None
    runtime = None
    if args.security_model is not None:
        proposed = json.loads(args.security_model.read_text(encoding="utf-8"))
    else:
        try:
            backend = CodexCLIBackend(
                model=args.model,
                reasoning_effort="low",
                role_reasoning_efforts={"security_model_generation": "low"},
                timeout_seconds=args.timeout,
                max_output_tokens=args.agent_max_output_tokens,
                executable=args.codex_executable,
            )
            backend.verify_login()
        except (ValueError, AgentBackendError) as error:
            raise SystemExit(f"{error}; no security-model session was sent") from error
        cache_path = args.agent_cache or args.output_dir / "agent-cache.json"
        runtime = CachedAgentRuntime(
            backend,
            AgentResponseCache(cache_path),
            AgentCallBudget(
                max_calls=1,
                max_tokens=args.max_model_tokens,
                default_max_output_tokens=args.agent_max_output_tokens,
            ),
        )
    summary = run_enhanced_static(
        analysis_root=args.analysis_root,
        baseline_raw=args.baseline_raw,
        baseline_semgrep=args.baseline_semgrep,
        output_dir=args.output_dir,
        proposed_model=proposed,
        runtime=runtime,
        max_batches=args.max_batches,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
