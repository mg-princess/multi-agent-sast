#!/usr/bin/env python3
"""Build a reproducible summary from finalized Userland batch result files."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _role_total(result: dict[str, Any], field: str) -> int:
    return sum(int(role.get(field, 0)) for role in result["statistics"]["roles"].values())


def summarize(
    selection_path: Path,
    runs: list[tuple[str, Path, Path]],
) -> dict[str, Any]:
    selection = json.loads(selection_path.read_text(encoding="utf-8"))
    selected = {item["batch_id"]: item for item in selection["selected_batches"]}
    batches: list[dict[str, Any]] = []
    totals = {
        "processed_candidates": 0,
        "confirmed": 0,
        "needs_review": 0,
        "rejected": 0,
        "cold_agent_calls": 0,
        "cold_agent_cache_hits": 0,
        "cold_input_tokens": 0,
        "cold_output_tokens": 0,
        "warm_agent_calls": 0,
        "warm_agent_cache_hits": 0,
        "warm_function_cache_hits": 0,
        "warm_saved_tokens": 0,
    }
    for batch_id, cold_path, warm_path in runs:
        batch = selected[batch_id]
        cold = json.loads(cold_path.read_text(encoding="utf-8"))
        warm = json.loads(warm_path.read_text(encoding="utf-8"))
        candidates = [
            *warm.get("findings", []),
            *warm.get("deferred_findings", []),
            *warm.get("dropped_findings", []),
        ]
        decisions = []
        for finding in candidates:
            validation = finding.get("validation", {})
            decisions.append(
                {
                    "id": finding["id"],
                    "status": finding["status"],
                    "severity": finding["severity"],
                    "confidence": finding["confidence"],
                    "location": finding["location"],
                    "rationale": validation.get("rationale", ""),
                    "judge_disposition": (
                        finding.get("metadata", {})
                        .get("judge_reporter", {})
                        .get("decision", {})
                        .get("disposition")
                    ),
                }
            )
        status_counts = {
            status: sum(item["status"] == status for item in candidates)
            for status in ("confirmed", "needs-review", "rejected")
        }
        cold_metrics = {
            "agent_calls": _role_total(cold, "agent_calls"),
            "agent_cache_hits": _role_total(cold, "agent_cache_hits"),
            "input_tokens": _role_total(cold, "input_tokens"),
            "output_tokens": _role_total(cold, "output_tokens"),
            "reasoning_output_tokens": _role_total(cold, "reasoning_output_tokens"),
            "function_cache_hits": int(cold["statistics"]["cache"]["hits"]),
            "function_cache_misses": int(cold["statistics"]["cache"]["misses"]),
        }
        warm_metrics = {
            "agent_calls": _role_total(warm, "agent_calls"),
            "agent_cache_hits": _role_total(warm, "agent_cache_hits"),
            "function_cache_hits": int(warm["statistics"]["cache"]["hits"]),
            "saved_tokens": int(warm["statistics"]["agent_cache"]["saved_tokens"]),
        }
        batches.append(
            {
                "batch_id": batch_id,
                "selection_rank": batch["selection_rank"],
                "property": batch["property"],
                "entry_point": batch["entry_point"],
                "function_count": batch["function_count"],
                "tool_candidate_count": batch["tool_candidate_count"],
                "processed_candidates": len(candidates),
                "status_counts": status_counts,
                "decisions": decisions,
                "cold": {
                    "artifact": str(cold_path),
                    "sha256": _sha256(cold_path),
                    **cold_metrics,
                },
                "warm": {
                    "artifact": str(warm_path),
                    "sha256": _sha256(warm_path),
                    **warm_metrics,
                },
            }
        )
        totals["processed_candidates"] += len(candidates)
        totals["confirmed"] += status_counts["confirmed"]
        totals["needs_review"] += status_counts["needs-review"]
        totals["rejected"] += status_counts["rejected"]
        for field in ("agent_calls", "agent_cache_hits", "input_tokens", "output_tokens"):
            totals[f"cold_{field}"] += cold_metrics[field]
        totals["warm_agent_calls"] += warm_metrics["agent_calls"]
        totals["warm_agent_cache_hits"] += warm_metrics["agent_cache_hits"]
        totals["warm_function_cache_hits"] += warm_metrics["function_cache_hits"]
        totals["warm_saved_tokens"] += warm_metrics["saved_tokens"]
    return {
        "schema_version": "1.0.0",
        "selection_policy_version": selection["selection_policy_version"],
        "selection_artifact": {
            "path": str(selection_path),
            "sha256": _sha256(selection_path),
        },
        "batches": sorted(batches, key=lambda item: item["selection_rank"]),
        "totals": totals,
        "notes": [
            "Finalization artifacts reuse unchanged role responses after policy/prompt refinements; cold_agent_cache_hits records that reuse explicitly, so they are not fresh-cache cost measurements.",
            "Warm saved_tokens are exact cached Codex CLI session usage, not a prompt character estimate.",
            "needs-review candidates are preserved in deferred_findings rather than reported as confirmed vulnerabilities.",
        ],
    }


def markdown(summary: dict[str, Any]) -> str:
    lines = [
        "# Userland 3개 의미 배치 실행 요약",
        "",
        f"선정 정책: `{summary['selection_policy_version']}`",
        "",
        "| 순위 | 배치 | 속성 | 처리 | confirmed | needs-review | rejected | 최종화 호출 | warm 적중 | warm 절약 토큰 |",
        "|---:|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for batch in summary["batches"]:
        counts = batch["status_counts"]
        lines.append(
            f"| {batch['selection_rank']} | `{batch['batch_id']}` | {batch['property']} | "
            f"{batch['processed_candidates']} | {counts['confirmed']} | {counts['needs-review']} | "
            f"{counts['rejected']} | {batch['cold']['agent_calls']} | "
            f"{batch['warm']['agent_cache_hits']} | {batch['warm']['saved_tokens']:,} |"
        )
    totals = summary["totals"]
    lines.extend(
        [
            "",
            "## 합계",
            "",
            f"- 처리 후보: {totals['processed_candidates']}건",
            f"- 판정: confirmed {totals['confirmed']}건, needs-review {totals['needs_review']}건, rejected {totals['rejected']}건",
            f"- 최종 계약·정책 최적화 역할 호출: {totals['cold_agent_calls']}회 (변경 없는 역할 cache 적중 {totals['cold_agent_cache_hits']}회)",
            f"- warm 역할 호출: {totals['warm_agent_calls']}회, 에이전트 캐시 적중 {totals['warm_agent_cache_hits']}회",
            f"- warm 함수 캐시 적중: {totals['warm_function_cache_hits']}회",
            f"- warm 재사용 토큰: {totals['warm_saved_tokens']:,}",
            "",
            "## 후보별 결론",
            "",
        ]
    )
    for batch in summary["batches"]:
        lines.append(f"### {batch['property']} — `{batch['batch_id']}`")
        lines.append("")
        for decision in batch["decisions"]:
            location = decision["location"]
            lines.append(
                f"- `{decision['id']}` {location['path']}:{location['line']} — "
                f"**{decision['status']}**: {decision['rationale']}"
            )
        lines.append("")
    lines.extend(
        [
            "## 해석상 주의",
            "",
            "- confirmed는 현재 공개된 경로·조건 증거가 충족된 후보이며 저장소 전체에 취약점이 이것뿐이라는 뜻은 아니다.",
            "- needs-review는 caller 방향 역추적이나 타입·길이 의미 확인이 더 필요해 확정하지 않은 후보다.",
            "- rejected는 해당 후보의 필수 보안 조건이 충족되지 않았다는 뜻이며 정적 도구 자체의 실패를 의미하지 않는다.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--selection", type=Path, required=True)
    parser.add_argument("--run", action="append", required=True, help="batch_id,cold.json,warm.json")
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-md", type=Path, required=True)
    args = parser.parse_args()
    runs = []
    for value in args.run:
        batch_id, cold, warm = value.split(",", 2)
        runs.append((batch_id, Path(cold), Path(warm)))
    result = summarize(args.selection, runs)
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.output_md.write_text(markdown(result), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
