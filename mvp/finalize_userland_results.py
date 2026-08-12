#!/usr/bin/env python3
"""Create one canonical finding set from initial batches and later refinements."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from copy import deepcopy
from pathlib import Path
from typing import Any, Iterable


PROJECT_ROOT = Path(__file__).resolve().parent.parent

USERLAND_REPORT_KO: dict[str, dict[str, Any]] = {
    "SAST-5979548BB63E": {
        "rationale": "`printf`에 전달되는 `Usage`는 고정 문자열 literal만으로 초기화된다. 외부 입력이 format 값에 영향을 준다는 근거가 없어 uncontrolled-format-string 조건은 성립하지 않는다.",
    },
    "SAST-90C3BE5C4A36": {
        "rationale": "945행의 할당은 NULL을 반환할 수 있고 그 결과가 `params`에 저장된 뒤 953행에서 역참조된다. 그 사이에 NULL 검사나 실행 종료 barrier가 없어 null-dereference 경로가 성립한다.",
    },
    "SAST-C34E48DF9CA6": {
        "rationale": "1061행의 `malloc` 실패 결과가 1063행에서 `params`에 저장되고 1068행에서 직접 역참조된다. 유효한 NULL 검사나 종료 barrier가 없어 null-dereference 경로가 성립한다.",
    },
    "SAST-7F76C9FAEB48": {
        "rationale": "보고된 경로에서는 `strcpy` 전에 `new_path_len`을 256바이트 `target_path` 용량과 비교한다. 이 검사가 복사를 지배하므로 해당 경로의 overflow 조건은 반증된다.",
        "assumptions": ["공급된 경계 경로의 증거 안에서만 Validation했다."],
    },
    "SAST-A15F70E1362E": {
        "rationale": "목적지 할당은 구조체의 `char[1]` 뒤에 `strlen(name)`만큼을 추가해 정상적인 NUL 종료 문자열이라면 복사 크기와 맞는다. 다만 `fdt_getprop_by_offset`이 반환한 값의 길이·NUL 종료 계약을 현재 증거만으로 확정할 수 없어 상태는 needs-review로 유지한다.",
        "conditions": ["입력 문자열이 실제 목적지 용량을 초과하는지 확인"],
        "assumptions": ["`strlen(name)`과 `strcpy(name)`이 같은 정상 NUL 종료 문자열을 참조한다고 가정했다."],
    },
    "SAST-2B3FA4140454": {
        "rationale": "`override_value`가 256바이트 `target_value`의 `strcpy`에 직접 도달하며 목적지 크기 검사는 보이지 않는다. 그러나 caller 인자 결합과 256바이트 초과 가능성, 신뢰 경계 밖 입력 여부가 해결되지 않아 needs-review/report로 유지한다.",
        "conditions": ["`override_value`가 256바이트를 초과해 도달할 수 있는지 확인"],
        "assumptions": ["명령행 인자의 공격자 통제 여부는 호출 환경에 따라 달라지며 현재 증거로 확정하지 않는다.", "`argv` 유래 값에 암묵적인 최대 길이가 있다고 가정하지 않는다."],
    },
}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _resolve_artifact(reference: str, *, relative_to: Path) -> Path:
    path = Path(reference)
    if path.is_absolute():
        return path
    project_candidate = PROJECT_ROOT / path
    if project_candidate.is_file():
        return project_candidate
    return relative_to / path


def _artifact_label(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return resolved.as_posix()


def _all_findings(payload: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        finding
        for bucket in ("findings", "deferred_findings", "dropped_findings")
        for finding in payload.get(bucket, [])
    ]


def _disposition(finding: dict[str, Any]) -> str:
    decision = (
        finding.get("metadata", {})
        .get("judge_reporter", {})
        .get("decision", {})
    )
    value = decision.get("disposition")
    if value in {"report", "defer", "drop"}:
        return str(value)
    if finding.get("status") == "rejected":
        return "drop"
    return "defer"


def _stage_from_finding(
    finding: dict[str, Any], *, stage: str, artifact: str
) -> dict[str, Any]:
    validation = finding.get("validation") or {}
    rationale = validation.get("rationale")
    if not rationale:
        rationale = (
            finding.get("metadata", {})
            .get("judge_reporter", {})
            .get("decision", {})
            .get("rationale", "")
        )
    return {
        "stage": stage,
        "artifact": artifact,
        "status": finding.get("status", "needs-review"),
        "disposition": _disposition(finding),
        "severity": finding.get("severity", "medium"),
        "confidence": finding.get("confidence", 0.0),
        "rationale": str(rationale or "No rationale recorded."),
        "checked_conditions": deepcopy(validation.get("checked_conditions", [])),
        "assumptions": list(validation.get("assumptions", [])),
    }


def _initial_finding_lookup(
    summary: dict[str, Any], *, summary_path: Path
) -> dict[str, dict[str, Any]]:
    findings: dict[str, dict[str, Any]] = {}
    for batch in summary.get("batches", []):
        cold_reference = str(batch.get("cold", {}).get("artifact", ""))
        cold_path = _resolve_artifact(cold_reference, relative_to=summary_path.parent)
        if cold_reference and cold_path.is_file():
            payload = json.loads(cold_path.read_text(encoding="utf-8"))
            for finding in _all_findings(payload):
                findings[str(finding["id"])] = finding
        for decision in batch.get("decisions", []):
            finding_id = str(decision["id"])
            findings.setdefault(
                finding_id,
                {
                    **deepcopy(decision),
                    "validation": {"rationale": decision.get("rationale", "")},
                    "origins": [],
                    "required_conditions": [],
                    "metadata": {
                        "judge_reporter": {
                            "decision": {
                                "disposition": decision.get("judge_disposition", "defer")
                            }
                        }
                    },
                },
            )
    return findings


def _origin_classes(origins: Iterable[str]) -> list[str]:
    classes: set[str] = set()
    for origin in origins:
        if origin in {"ai-specification", "rg-specification"}:
            classes.add("ai-specification-expansion")
        elif origin == "ai-variant-mining":
            classes.add("ai-variant-mining")
        else:
            classes.add("static-tool")
    return sorted(classes)


def finalize(
    initial_summary_path: Path,
    refinements: Iterable[tuple[str, Path]],
) -> dict[str, Any]:
    initial_summary_path = initial_summary_path.resolve()
    summary = json.loads(initial_summary_path.read_text(encoding="utf-8"))
    initial_lookup = _initial_finding_lookup(summary, summary_path=initial_summary_path)
    batch_by_finding: dict[str, dict[str, Any]] = {}
    for batch in summary.get("batches", []):
        for decision in batch.get("decisions", []):
            batch_by_finding[str(decision["id"])] = batch

    entries: dict[str, dict[str, Any]] = {}
    for finding_id, finding in sorted(initial_lookup.items()):
        batch = batch_by_finding.get(finding_id, {})
        initial_artifact = str(batch.get("cold", {}).get("artifact", initial_summary_path))
        initial_stage = _stage_from_finding(
            finding, stage="initial-three-batch-analysis", artifact=initial_artifact
        )
        origins = list(dict.fromkeys(finding.get("origins", [])))
        entries[finding_id] = {
            "id": finding_id,
            "batch_id": batch.get("batch_id"),
            "property": batch.get("property", finding.get("kind")),
            "title": finding.get("title"),
            "location": deepcopy(finding.get("location", {})),
            "origins": origins,
            "origin_classes": _origin_classes(origins),
            "required_conditions": list(finding.get("required_conditions", [])),
            "history": [initial_stage],
            "final": deepcopy(initial_stage),
            "changed_after_refinement": False,
        }

    refinement_sources: list[dict[str, str]] = []
    for label, refinement_path in refinements:
        refinement_path = refinement_path.resolve()
        payload = json.loads(refinement_path.read_text(encoding="utf-8"))
        refinement_sources.append(
            {
                "label": label,
                "path": _artifact_label(refinement_path),
                "sha256": _sha256(refinement_path),
            }
        )
        for finding in _all_findings(payload):
            finding_id = str(finding["id"])
            if finding_id not in entries:
                continue
            stage = _stage_from_finding(
                finding, stage=label, artifact=_artifact_label(refinement_path)
            )
            previous = entries[finding_id]["final"]
            entries[finding_id]["history"].append(stage)
            entries[finding_id]["final"] = deepcopy(stage)
            entries[finding_id]["changed_after_refinement"] = (
                previous["status"] != stage["status"]
                or previous["disposition"] != stage["disposition"]
            )
            origins = list(
                dict.fromkeys([*entries[finding_id]["origins"], *finding.get("origins", [])])
            )
            entries[finding_id]["origins"] = origins
            entries[finding_id]["origin_classes"] = _origin_classes(origins)

    findings = sorted(
        entries.values(),
        key=lambda item: (
            str(item.get("batch_id", "")),
            str(item.get("location", {}).get("path", "")),
            int(item.get("location", {}).get("line", 0)),
            item["id"],
        ),
    )
    status_counts = Counter(item["final"]["status"] for item in findings)
    disposition_counts = Counter(item["final"]["disposition"] for item in findings)
    origin_class_counts = Counter(
        origin_class for item in findings for origin_class in item["origin_classes"]
    )
    return {
        "schema_version": "1.0.0",
        "scope": "canonical result for the three selected MVP batches",
        "sources": {
            "initial_summary": {
                "path": _artifact_label(initial_summary_path),
                "sha256": _sha256(initial_summary_path),
            },
            "refinements": refinement_sources,
        },
        "totals": {
            "findings": len(findings),
            "changed_after_refinement": sum(
                1 for item in findings if item["changed_after_refinement"]
            ),
            "status": dict(sorted(status_counts.items())),
            "disposition": dict(sorted(disposition_counts.items())),
            "origin_classes": dict(sorted(origin_class_counts.items())),
        },
        "findings": findings,
        "interpretation": [
            "This file supersedes the initial three-batch status table for final disposition, but preserves every original artifact and decision in history.",
            "The selected batches are an MVP scope reduction, not repository-wide vulnerability coverage.",
            "Legacy rg-specification origins are classified as AI specification expansion because an AI-produced specification drove deterministic rg collection.",
            "No new model call is required to build this canonical result.",
        ],
    }


def markdown(
    result: dict[str, Any], enhanced_summary: dict[str, Any] | None = None
) -> str:
    totals = result["totals"]
    status = ", ".join(f"{key} {value}" for key, value in totals["status"].items())
    dispositions = ", ".join(
        f"{key} {value}" for key, value in totals["disposition"].items()
    )
    lines = [
        "# Userland SAST 탐지 리포트",
        "",
        "이 문서는 최초 세 배치 분석과 후속 AST·caller 재검증을 finding ID 기준으로 합친 최종 판정표다. 원본 결과는 변경하지 않으며 각 단계의 판단을 `history`에 보존한다. 이후 수행한 AI 증강 정적 분석은 대상 배치와 후보 생성 경로가 다르므로 기존 후보에 합산하지 않고 별도 후속 결과로 기록한다.",
        "",
        "## 최종 집계",
        "",
        f"- 후보: {totals['findings']}건",
        f"- 상태: {status}",
        f"- 보고 결정: {dispositions}",
        f"- 후속 검증으로 상태 또는 보고 결정이 바뀐 후보: {totals['changed_after_refinement']}건",
        "",
        "| Finding | 속성 | 위치 | 최초 판정 | 최종 판정 | 최종 결정 | 변경 |",
        "|---|---|---|---|---|---|---|",
    ]
    for finding in result["findings"]:
        initial = finding["history"][0]
        final = finding["final"]
        location = finding["location"]
        lines.append(
            f"| `{finding['id']}` | {finding['property']} | "
            f"`{location.get('path', '?')}:{location.get('line', '?')}` | "
            f"{initial['status']}/{initial['disposition']} | "
            f"{final['status']} | {final['disposition']} | "
            f"{'예' if finding['changed_after_refinement'] else '아니오'} |"
        )
    lines.extend(["", "## 후보별 최종 근거", ""])
    for finding in result["findings"]:
        final = finding["final"]
        localized = USERLAND_REPORT_KO.get(finding["id"], {})
        lines.extend(
            [
                f"### `{finding['id']}` — {final['status']}/{final['disposition']}",
                "",
                localized.get("rationale", final["rationale"]),
                "",
                f"- Origin: {', '.join(finding['origins']) or '기록 없음'}",
            ]
        )
        unknown = [
            item
            for item in final.get("checked_conditions", [])
            if item.get("state") == "unknown"
        ]
        if unknown:
            conditions = localized.get(
                "conditions", [item["condition"] for item in unknown]
            )
            lines.append("- 남은 조건: " + "; ".join(conditions))
        assumptions = localized.get("assumptions", final.get("assumptions", []))
        if assumptions:
            lines.append("- 가정: " + "; ".join(assumptions))
        if len(finding["history"]) > 1:
            initial = finding["history"][0]
            lines.append(
                f"- 판정 이력: {initial['status']}/{initial['disposition']} → "
                f"{final['status']}/{final['disposition']}"
            )
        lines.append("")
    lines.extend(
        [
            "## 해석 범위",
            "",
            "- 세 배치는 대규모 저장소에서 MVP 실행 범위를 제한하기 위한 실험 단위이며 저장소 전체 탐지율을 뜻하지 않는다.",
            "- `confirmed`는 현재 공개된 정적 경로와 필수 조건을 통과했다는 뜻이며 실제 공격 재현이나 저장소 전체 ground truth를 대신하지 않는다.",
            "- 이 통합 과정은 저장된 JSON만 사용하며 새 모델 호출이나 token 비용을 발생시키지 않는다.",
            "",
        ]
    )
    if enhanced_summary is not None:
        delta = enhanced_summary["delta"]
        validation = enhanced_summary["delta_validation"]
        counts = validation["counts"]
        model = enhanced_summary["security_model"]
        model_call = enhanced_summary["model_call"]
        lines.extend(
            [
                "## AI 증강 정적 분석 후속 결과",
                "",
                "Security Model IR v2 재생에서는 프로젝트 wrapper·source·propagator 모델을 결정적으로 검증하고 Semgrep call-shape·taint 규칙으로 컴파일했다.",
                "",
                "| 항목 | 결과 |",
                "|---|---:|",
                f"| 검증된 wrapper / source / propagator / sanitizer | {model['validated_wrappers']} / {model['validated_sources']} / {model['validated_propagators']} / {model['validated_sanitizers']} |",
                f"| 생성된 정적 규칙 | {model['compiled_rules']}개 |",
                f"| baseline 밖 신규 후보 | {delta['added_unique_candidates']}건 |",
                f"| reportable | {counts['reportable']}건 |",
                f"| suppressed | {counts['suppressed']}건 |",
                f"| deferred | {counts['deferred']}건 |",
                "",
                f"기존 세 배치의 report {totals['disposition'].get('report', 0)}건은 유지되며, 증강 분석이 추가한 Validation 통과 취약점은 {counts['reportable']}건이다. 두 결과는 범위가 달라 후보 수를 합치지 않는다. Ground truth 비교가 없으므로 false negative·false positive 또는 precision·recall 개선으로 해석하지 않는다.",
                "",
                "상세 근거는 [증강 결과 요약](experiments/userland/results/enhanced-static-replay-v1/summary.json)과 [후보별 Validation receipt](experiments/userland/results/enhanced-static-replay-v1/validation-results.json)에 있다. "
                f"저장 모델 재생의 신규 AI token은 {model_call['usage']['total_tokens']}이지만, live IR v2 prompt 비용은 별도로 측정하지 않았다.",
                "",
            ]
        )
    return "\n".join(lines)


def _parse_refinement(value: str) -> tuple[str, Path]:
    if "=" not in value:
        raise argparse.ArgumentTypeError("refinement must use LABEL=PATH")
    label, raw_path = value.split("=", 1)
    if not label.strip() or not raw_path.strip():
        raise argparse.ArgumentTypeError("refinement must use LABEL=PATH")
    return label.strip(), Path(raw_path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--initial-summary", type=Path, required=True)
    parser.add_argument(
        "--refinement", action="append", type=_parse_refinement, default=[]
    )
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-md", type=Path, required=True)
    parser.add_argument(
        "--enhanced-summary",
        type=Path,
        help="Optional enhanced-static summary kept separate from the three-batch totals",
    )
    args = parser.parse_args()
    result = finalize(args.initial_summary, args.refinement)
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_md.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    enhanced_summary = None
    if args.enhanced_summary is not None:
        enhanced_summary = json.loads(args.enhanced_summary.read_text(encoding="utf-8"))
    args.output_md.write_text(
        markdown(result, enhanced_summary=enhanced_summary), encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
