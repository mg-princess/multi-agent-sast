#!/usr/bin/env python3
"""Public launcher for baseline and opt-in AI-enhanced static analysis."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence


PROJECT_ROOT = Path(__file__).resolve().parent.parent
ANALYSIS_RESULTS_ROOT = PROJECT_ROOT / "analysis-results"

ACTION_LABELS = {
    "test": "실행 전 점검",
    "scan": "기본 정적 분석과 의미 배치 생성",
    "hybrid": "동적 Security-Model-first Hybrid 실행",
    "compare": "고정 세 배치 Full Multi와 Hybrid 비교",
}


def _run(command: Sequence[str]) -> int:
    print("\n실행:", " ".join(str(item) for item in command), "\n", flush=True)
    return subprocess.run(command, cwd=PROJECT_ROOT, check=False).returncode


def _tool_status(name: str) -> tuple[bool, str]:
    path = shutil.which(name)
    return (True, path) if path else (False, "찾을 수 없음")


def check_environment() -> int:
    checks = [("Python 3.10+", sys.version_info >= (3, 10), sys.version.split()[0], True)]
    for label, executable, required in (
        ("ripgrep", "rg", True),
        ("Cppcheck", "cppcheck", True),
        ("Semgrep CE (pysemgrep)", "pysemgrep", True),
        ("Clang", "clang", False),
        ("Codex CLI", "codex", False),
    ):
        available, detail = _tool_status(executable)
        checks.append((label, available, detail, required))

    print("환경 확인")
    print("=" * 58)
    for label, available, detail, required in checks:
        if required:
            suffix = ""
        elif label == "Codex CLI":
            suffix = " (live --enhance·hybrid·compare 전용)"
        else:
            suffix = " (보관된 심층 검증용)"
        print(f"[{'OK' if available else '--'}] {(label + suffix):<36} {detail}")
    return 0 if all(available for _, available, _, required in checks if required) else 1


def _safe_slug(path: Path) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", path.name).strip("-.")
    return slug or "repository"


def _new_run_root(target: Path) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    return ANALYSIS_RESULTS_ROOT / f"{_safe_slug(target)}-{stamp}"


def build_prepare_command(
    target: Path, preparation_dir: Path, *, max_batches: int = 3
) -> list[str]:
    return [
        sys.executable,
        "mvp/prepare_userland_batches.py",
        "--analysis-root", str(target),
        "--output-dir", str(preparation_dir),
        "--zip", str(preparation_dir / "source-archive-not-provided.zip"),
        "--selected-count", str(max_batches),
    ]


def build_enhance_command(
    target: Path,
    preparation_dir: Path,
    enhanced_dir: Path,
    *,
    model: str,
    security_model: Path | None = None,
    max_batches: int = 3,
) -> list[str]:
    command = [
        sys.executable,
        "mvp/run_enhanced_static.py",
        "--analysis-root", str(target),
        "--baseline-raw", str(preparation_dir / "raw-results.json"),
        "--baseline-semgrep", str(preparation_dir / "semgrep-results.json"),
        "--output-dir", str(enhanced_dir),
        "--agent-cache", str(enhanced_dir / "agent-cache.json"),
        "--model", model,
        "--max-batches", str(max_batches),
    ]
    if security_model is not None:
        command.extend(["--security-model", str(security_model)])
    return command


def build_hybrid_command(
    target: Path,
    output_dir: Path,
    *,
    model: str,
    max_batches: int = 3,
    max_candidates: int = 100,
    max_functions: int = 100,
    max_agent_calls: int = 100,
    max_agent_tokens: int = 500_000,
    security_model: Path | None = None,
    resume: bool = False,
    plan_only: bool = False,
) -> list[str]:
    command = [
        sys.executable,
        "mvp/run_dynamic_hybrid.py",
        "--analysis-root", str(target),
        "--output-dir", str(output_dir),
        "--model", model,
        "--max-batches", str(max_batches),
        "--max-candidates", str(max_candidates),
        "--max-functions", str(max_functions),
        "--max-agent-calls", str(max_agent_calls),
        "--max-agent-tokens", str(max_agent_tokens),
    ]
    if security_model is not None:
        command.extend(["--security-model", str(security_model)])
    if resume:
        command.append("--resume")
    if plan_only:
        command.append("--plan-only")
    return command


def build_compare_command(
    target: Path,
    output_dir: Path,
    *,
    model: str,
    security_model: Path | None = None,
    resume: bool = False,
) -> list[str]:
    command = [
        sys.executable,
        "mvp/run_userland_full_multi_hybrid.py",
        "--analysis-root", str(target),
        "--output-dir", str(output_dir),
        "--model", model,
    ]
    if security_model is not None:
        command.extend(["--security-model", str(security_model)])
    if resume:
        command.append("--resume")
    return command


def _load_batches(selection_path: Path) -> list[dict]:
    payload = json.loads(selection_path.read_text(encoding="utf-8"))
    batches = list(payload.get("selected_batches", []))
    if not batches:
        raise RuntimeError("분석 가능한 의미 배치를 만들지 못했습니다.")
    return batches


def _write_baseline_summary(run_root: Path, target: Path, batches: list[dict]) -> None:
    compact_batches = [
        {
            "batch_id": batch["batch_id"],
            "property": batch.get("property"),
            "entry_point": batch.get("entry_point"),
            "function_count": batch.get("function_count", 0),
            "tool_candidate_count": batch.get("tool_candidate_count", 0),
        }
        for batch in batches
    ]
    summary = {
        "schema_version": "1.0.0",
        "mode": "baseline-static-and-batching",
        "analysis_root": str(target),
        "status": "completed",
        "agent_calls": 0,
        "agent_tokens": 0,
        "selected_batch_count": len(batches),
        "batches": compact_batches,
        "next_stage": "optional-ai-security-model-ir-and-enhanced-static-rescan",
    }
    run_root.mkdir(parents=True, exist_ok=True)
    (run_root / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    lines = [
        "# 기본 SAST 준비 결과",
        "",
        f"- 대상: `{target}`",
        "- AI 호출: 0회",
        f"- 선정 배치: {len(batches)}개",
        "",
        "| 배치 | 속성 | 함수 | 정적 후보 |",
        "|---|---|---:|---:|",
    ]
    for batch in compact_batches:
        lines.append(
            f"| `{batch['batch_id']}` | {batch['property']} | "
            f"{batch['function_count']} | {batch['tool_candidate_count']} |"
        )
    lines.extend(
        [
            "",
            "현재 기본 실행은 정적 분석과 의미 배치 생성까지만 수행한다.",
            "명시적인 --enhance는 AI 보안 모델, 규칙 컴파일, 증강 재스캔과 delta Validation 결과를 이 뒤에 추가한다.",
        ]
    )
    (run_root / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _attach_enhanced_summary(run_root: Path, enhanced_dir: Path) -> None:
    enhanced = json.loads((enhanced_dir / "summary.json").read_text(encoding="utf-8"))
    summary_path = run_root / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    summary["mode"] = "baseline-plus-ai-enhanced-static-analysis"
    summary["agent_calls"] = 1 if enhanced["model_call"]["executed"] else 0
    summary["agent_tokens"] = enhanced["model_call"]["usage"]["total_tokens"]
    summary["enhanced_static"] = {
        "result": str(enhanced_dir / "summary.json"),
        "validated_wrappers": enhanced["security_model"]["validated_wrappers"],
        "compiled_rules": enhanced["security_model"]["compiled_rules"],
        "added_unique_candidates": enhanced["delta"]["added_unique_candidates"],
        "enhanced_batch_selection": enhanced["enhanced_batch_selection"],
        "delta_validation": enhanced.get("delta_validation"),
    }
    summary["next_stage"] = "expand-taint-model-and-ground-truth-evaluation"
    summary_path.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    with (run_root / "summary.md").open("a", encoding="utf-8") as handle:
        handle.write(
            "\n## AI 증강 정적 분석\n\n"
            f"- AI 실호출: {summary['agent_calls']}회\n"
            f"- AI session token: {summary['agent_tokens']:,}\n"
            f"- 검증된 wrapper: {enhanced['security_model']['validated_wrappers']}개\n"
            f"- 컴파일된 규칙: {enhanced['security_model']['compiled_rules']}개\n"
            f"- baseline 밖 신규 정적 후보: {enhanced['delta']['added_unique_candidates']}건\n"
            f"- Validation reportable / suppressed / deferred: "
            f"{enhanced.get('delta_validation', {}).get('counts', {}).get('reportable', 0)} / "
            f"{enhanced.get('delta_validation', {}).get('counts', {}).get('suppressed', 0)} / "
            f"{enhanced.get('delta_validation', {}).get('counts', {}).get('deferred', 0)}\n"
            f"- 상세 결과: `{enhanced_dir / 'summary.md'}`\n"
        )


def scan_repository(
    target: Path,
    *,
    enhance: bool = False,
    model: str = "gpt-5.6-luna",
    security_model: Path | None = None,
    max_batches: int = 3,
) -> int:
    target = target.expanduser().resolve()
    if not target.is_dir():
        raise RuntimeError(f"분석할 폴더가 없습니다: {target}")
    if check_environment() != 0:
        raise RuntimeError("필수 도구를 설치한 뒤 다시 실행하세요.")

    run_root = _new_run_root(target)
    preparation_dir = run_root / "baseline"
    print(f"\n결과 폴더: {run_root}")
    print("기본 정적 후보 수집과 의미 배치 생성을 시작합니다. AI는 호출하지 않습니다.")
    if _run(
        build_prepare_command(target, preparation_dir, max_batches=max_batches)
    ) != 0:
        print(f"준비 단계가 실패했습니다. 진단 파일: {preparation_dir}")
        return 1

    batches = _load_batches(preparation_dir / "batch-selection.json")
    _write_baseline_summary(run_root, target, batches)
    if enhance:
        enhanced_dir = run_root / "enhanced"
        if security_model is None:
            print(
                "\nAI 보안 모델 생성과 증강 정적 분석을 시작합니다. "
                "모델은 최대 1회 호출됩니다."
            )
        else:
            print(
                "\n저장된 보안 모델을 검증하고 증강 정적 분석을 시작합니다. "
                "AI는 호출하지 않습니다."
            )
        if _run(
            build_enhance_command(
                target,
                preparation_dir,
                enhanced_dir,
                model=model,
                security_model=security_model,
                max_batches=max_batches,
            )
        ) != 0:
            print(
                "증강 단계가 실패했습니다. baseline 결과는 보존됐습니다: "
                f"{run_root / 'summary.md'}"
            )
            return 1
        _attach_enhanced_summary(run_root, enhanced_dir)
    print(f"\n준비 완료: {run_root / 'summary.md'}")
    return 0


def run_action(
    action: str,
    *,
    target: Path | None = None,
    enhance: bool = False,
    model: str = "gpt-5.6-luna",
    security_model: Path | None = None,
    output_dir: Path | None = None,
    resume: bool = False,
    max_batches: int = 3,
    plan_only: bool = False,
    max_candidates: int = 100,
    max_functions: int = 100,
    max_agent_calls: int = 100,
    max_agent_tokens: int = 500_000,
) -> int:
    if action == "test":
        if check_environment() != 0:
            return 1
        return _run(["sh", "scripts/reproduce_offline.sh"])
    if action == "scan":
        if target is None:
            if not sys.stdin.isatty():
                raise RuntimeError("비대화형 실행에는 --target이 필요합니다.")
            answer = input("분석할 C/C++ 폴더 [userland-master]: ").strip()
            target = Path(answer) if answer else PROJECT_ROOT / "userland-master"
        return scan_repository(
            target,
            enhance=enhance,
            model=model,
            security_model=security_model,
            max_batches=max_batches,
        )
    if action == "hybrid":
        if target is None:
            if not sys.stdin.isatty():
                raise RuntimeError("비대화형 실행에는 --target이 필요합니다.")
            answer = input("분석할 C/C++ 폴더 [userland-master]: ").strip()
            target = Path(answer) if answer else PROJECT_ROOT / "userland-master"
        target = target.expanduser().resolve()
        if not target.is_dir():
            raise RuntimeError(f"분석할 폴더가 없습니다: {target}")
        if check_environment() != 0:
            raise RuntimeError("필수 도구를 설치한 뒤 다시 실행하세요.")
        destination = (
            output_dir.expanduser().resolve()
            if output_dir is not None
            else _new_run_root(target).with_name(
                "dynamic-hybrid-"
                + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            )
        )
        print(
            "\n현재 저장소에서 후보와 의미 배치를 새로 구성한 뒤, "
            "결정적으로 닫히지 않는 후보만 Multi-Agent로 승격합니다."
        )
        return _run(
            build_hybrid_command(
                target,
                destination,
                model=model,
                max_batches=max_batches,
                max_candidates=max_candidates,
                max_functions=max_functions,
                max_agent_calls=max_agent_calls,
                max_agent_tokens=max_agent_tokens,
                security_model=security_model,
                resume=resume,
                plan_only=plan_only,
            )
        )
    if action == "compare":
        if target is None:
            bundled = PROJECT_ROOT / "userland-master"
            target = (
                bundled
                if bundled.is_dir()
                else PROJECT_ROOT.parent / "userland-master"
            )
        target = target.expanduser().resolve()
        if not target.is_dir():
            raise RuntimeError(f"비교할 Userland 폴더가 없습니다: {target}")
        if check_environment() != 0:
            raise RuntimeError("필수 도구를 설치한 뒤 다시 실행하세요.")
        destination = (
            output_dir.expanduser().resolve()
            if output_dir is not None
            else _new_run_root(target).with_name(
                "full-multi-hybrid-"
                + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            )
        )
        print(
            "\n같은 3개 배치·6개 후보를 Full Multi와 Hybrid로 각각 실행합니다. "
            "fresh 실행은 여러 Codex 세션과 상당한 토큰을 사용합니다."
        )
        return _run(
            build_compare_command(
                target,
                destination,
                model=model,
                security_model=security_model,
                resume=resume,
            )
        )
    raise RuntimeError(f"알 수 없는 작업: {action}")


def _interactive_menu() -> int:
    while True:
        print("\nMulti-Agent SAST MVP")
        print("=" * 30)
        print(f"  1. {ACTION_LABELS['test']}")
        print(f"  2. {ACTION_LABELS['scan']}")
        print(f"  3. {ACTION_LABELS['hybrid']}")
        print(f"  4. {ACTION_LABELS['compare']}")
        print("  5. 종료")
        answer = input("선택: ").strip()
        if answer == "5":
            return 0
        if answer not in {"1", "2", "3", "4"}:
            print("1, 2, 3, 4, 5 중 하나를 입력하세요.")
            continue
        try:
            action = {
                "1": "test",
                "2": "scan",
                "3": "hybrid",
                "4": "compare",
            }[answer]
            code = run_action(action)
            print("\n작업이 완료됐습니다." if code == 0 else "\n작업이 완료되지 않았습니다.")
        except (RuntimeError, OSError, json.JSONDecodeError) as error:
            print(f"\n실행할 수 없습니다: {error}")
        input("Enter를 누르면 메뉴로 돌아갑니다.")


def main() -> int:
    parser = argparse.ArgumentParser(description="환경 점검 또는 기본 SAST 준비를 실행합니다.")
    parser.add_argument("action", nargs="?", choices=tuple(ACTION_LABELS))
    parser.add_argument(
        "--target", type=Path, help="scan, hybrid 또는 compare가 분석할 C/C++ 저장소 폴더"
    )
    parser.add_argument("--output-dir", type=Path, help="hybrid 또는 compare 결과 폴더")
    parser.add_argument(
        "--enhance",
        action="store_true",
        help="Security Model Agent 1회와 증강 정적 재스캔 실행",
    )
    parser.add_argument("--model", default="gpt-5.6-luna")
    parser.add_argument(
        "--max-batches",
        type=int,
        default=3,
        help="scan·hybrid에서 동적으로 선택할 의미 배치 상한",
    )
    parser.add_argument("--max-candidates", type=int, default=100)
    parser.add_argument("--max-functions", type=int, default=100)
    parser.add_argument("--max-agent-calls", type=int, default=100)
    parser.add_argument("--max-agent-tokens", type=int, default=500_000)
    parser.add_argument(
        "--security-model",
        type=Path,
        help="scan --enhance 또는 hybrid에서 저장된 Security Model IR 재생",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="중단된 hybrid 또는 compare 결과 폴더에서 완료 단계 재사용",
    )
    parser.add_argument(
        "--plan-only",
        action="store_true",
        help="hybrid의 동적 배치·라우팅까지만 실행하고 Multi-Agent 호출 생략",
    )
    parser.add_argument("--list", action="store_true", help="가능한 작업 목록 출력")
    args = parser.parse_args()
    if args.max_batches < 1:
        parser.error("--max-batches must be at least 1")
    if min(
        args.max_candidates,
        args.max_functions,
        args.max_agent_calls,
        args.max_agent_tokens,
    ) < 1:
        parser.error("hybrid execution budgets must be positive")
    if args.enhance and args.action not in {None, "scan"}:
        parser.error("--enhance is only valid with scan")
    if args.plan_only and args.action not in {None, "hybrid"}:
        parser.error("--plan-only is only valid with hybrid")
    if args.list:
        for action, label in ACTION_LABELS.items():
            print(f"{action:<8} {label}")
        return 0
    if args.action:
        try:
            return run_action(
                args.action,
                target=args.target,
                enhance=args.enhance,
                model=args.model,
                security_model=args.security_model,
                output_dir=args.output_dir,
                resume=args.resume,
                max_batches=args.max_batches,
                plan_only=args.plan_only,
                max_candidates=args.max_candidates,
                max_functions=args.max_functions,
                max_agent_calls=args.max_agent_calls,
                max_agent_tokens=args.max_agent_tokens,
            )
        except (RuntimeError, OSError, json.JSONDecodeError) as error:
            print(f"실행할 수 없습니다: {error}", file=sys.stderr)
            return 1
    return _interactive_menu()


if __name__ == "__main__":
    raise SystemExit(main())
