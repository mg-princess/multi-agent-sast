#!/usr/bin/env python3
"""Human-facing launcher for the Token-Efficient Multi-Agent SAST MVP."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence


PROJECT_ROOT = Path(__file__).resolve().parent.parent
ANALYSIS_RESULTS_ROOT = PROJECT_ROOT / "analysis-results"

ACTION_LABELS = {
    "test": "실행 전 점검 (환경 확인 + 오프라인 테스트)",
    "scan": "C/C++ 폴더 분석",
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
        suffix = "" if required else " (AI/심층 분석 시 필요)"
        print(f"[{'OK' if available else '--'}] {(label + suffix):<34} {detail}")
    print("\n필수 도구가 없으면 폴더 분석을 시작하지 않습니다.")
    return 0 if all(available for _, available, _, required in checks if required) else 1


def _require_codex_chatgpt_login() -> None:
    executable = shutil.which("codex")
    if not executable:
        raise RuntimeError("Codex CLI가 없습니다. 설치 후 'codex'에서 ChatGPT로 로그인하세요.")
    status = subprocess.run(
        [executable, "login", "status"],
        cwd=PROJECT_ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    message = "\n".join(part.strip() for part in (status.stdout, status.stderr) if part.strip())
    if status.returncode != 0 or "chatgpt" not in message.lower():
        raise RuntimeError("Codex CLI의 ChatGPT 로그인이 필요합니다. 'codex'를 실행해 로그인하세요.")


def _safe_slug(path: Path) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", path.name).strip("-.")
    return slug or "repository"


def _new_run_root(target: Path) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    return ANALYSIS_RESULTS_ROOT / f"{_safe_slug(target)}-{stamp}"


def _load_batches(selection_path: Path) -> list[dict]:
    payload = json.loads(selection_path.read_text(encoding="utf-8"))
    batches = list(payload.get("selected_batches", []))
    if not batches:
        raise RuntimeError("분석 가능한 의미 배치를 만들지 못했습니다.")
    return batches


def _batch_description(batch: dict) -> str:
    entry = batch.get("entry_point", {})
    return (
        f"{entry.get('symbol', '?')} · {batch.get('property', '?')} · "
        f"후보 {batch.get('tool_candidate_count', 0)}개 · 함수 {batch.get('function_count', 0)}개"
    )


def build_batch_command(
    batch: dict,
    *,
    analysis_root: Path,
    preparation_dir: Path,
    run_root: Path,
    model: str = "gpt-5.6-luna",
) -> tuple[list[str], Path]:
    batch_id = str(batch["batch_id"])
    batch_dir = run_root / "batches" / batch_id
    candidate_count = max(1, min(10, int(batch.get("tool_candidate_count", 1))))
    function_ids = batch.get("function_ids") or []
    function_count = max(1, min(25, max(len(function_ids), int(batch.get("function_count", 1)))))
    max_calls = 1 + candidate_count * 3
    command = [
        sys.executable,
        "mvp/run_mvp.py",
        "--experiment-root", str(analysis_root),
        "--raw-results", str(preparation_dir / "raw-results.json"),
        "--semgrep-results", str(preparation_dir / "semgrep-results.json"),
        "--batch-selection", str(preparation_dir / "batch-selection.json"),
        "--selected-batch-id", batch_id,
        "--agent-backend", "codex-cli",
        "--model", model,
        "--codex-role-policy", "efficient",
        "--judge-routing", "risk-only",
        "--max-candidates", str(candidate_count),
        "--max-functions", str(function_count),
        "--max-agent-calls", str(max_calls),
        "--max-estimated-tokens", "300000",
        "--cache", str(run_root / "cache" / "function-cache.json"),
        "--agent-cache", str(run_root / "cache" / "agent-cache.json"),
        "--output", str(batch_dir / "result.json"),
    ]
    return command, batch_dir / "result.json"


def _result_metrics(result_path: Path) -> dict:
    result = json.loads(result_path.read_text(encoding="utf-8"))
    findings = [
        finding
        for bucket in ("findings", "deferred_findings", "dropped_findings")
        for finding in result.get(bucket, [])
    ]
    return {
        "result": str(result_path),
        "processed_candidates": len(findings),
        "status_counts": dict(sorted(Counter(item["status"] for item in findings).items())),
        "agent_calls": result["statistics"]["totals"]["agent_calls"],
        "input_tokens": result["statistics"]["totals"]["input_tokens"],
        "output_tokens": result["statistics"]["totals"]["output_tokens"],
        "stop_reason": result["statistics"]["exploration"]["stop_reason"],
    }


def _write_scan_summary(
    run_root: Path,
    *,
    target: Path,
    model: str,
    batches: list[dict],
    completed: list[dict],
    failed_batch: str | None = None,
) -> None:
    summary = {
        "schema_version": "1.0.0",
        "analysis_root": str(target),
        "model": model,
        "selected_batch_count": len(batches),
        "completed_batch_count": len(completed),
        "failed_batch": failed_batch,
        "status": "completed" if len(completed) == len(batches) else "partial",
        "batches": completed,
    }
    run_root.mkdir(parents=True, exist_ok=True)
    (run_root / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    lines = [
        "# SAST 분석 결과",
        "",
        f"- 대상: `{target}`",
        f"- 상태: `{summary['status']}`",
        f"- 완료 배치: {len(completed)}/{len(batches)}",
        "",
        "| 배치 | 속성 | 후보 | 판정 | Agent 호출 | 입력 토큰 |",
        "|---|---|---:|---|---:|---:|",
    ]
    by_id = {item["batch_id"]: item for item in batches}
    for item in completed:
        batch = by_id[item["batch_id"]]
        statuses = ", ".join(f"{key} {value}" for key, value in item["status_counts"].items()) or "없음"
        lines.append(
            f"| `{item['batch_id']}` | {batch.get('property', '?')} | "
            f"{item['processed_candidates']} | {statuses} | {item['agent_calls']} | {item['input_tokens']:,} |"
        )
    if failed_batch:
        lines.extend(["", f"분석이 `{failed_batch}`에서 중단됐다. 앞선 배치 결과는 그대로 보존했다."])
    (run_root / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def scan_repository(target: Path, *, model: str) -> int:
    target = target.expanduser().resolve()
    if not target.is_dir():
        raise RuntimeError(f"분석할 폴더가 없습니다: {target}")
    if check_environment() != 0:
        raise RuntimeError("필수 도구를 설치한 뒤 다시 실행하세요.")
    _require_codex_chatgpt_login()

    run_root = _new_run_root(target)
    preparation_dir = run_root / "preparation"
    prepare_command = [
        sys.executable,
        "mvp/prepare_userland_batches.py",
        "--analysis-root", str(target),
        "--output-dir", str(preparation_dir),
        "--zip", str(run_root / "source-archive-not-provided.zip"),
    ]
    print(f"\n분석 결과 폴더: {run_root}")
    print("정적 후보 수집과 의미 배치 생성을 시작합니다.")
    if _run(prepare_command) != 0:
        print(f"준비 단계가 실패했습니다. 진단 파일: {preparation_dir}")
        return 1

    selection_path = preparation_dir / "batch-selection.json"
    batches = _load_batches(selection_path)
    print(f"\n선정된 의미 배치 {len(batches)}개를 순서대로 분석합니다.")
    for index, batch in enumerate(batches, start=1):
        print(f"  {index}. {_batch_description(batch)}")

    completed: list[dict] = []
    for index, batch in enumerate(batches, start=1):
        batch_id = str(batch["batch_id"])
        print(f"\n[{index}/{len(batches)}] {batch_id} 분석")
        command, result_path = build_batch_command(
            batch,
            analysis_root=target,
            preparation_dir=preparation_dir,
            run_root=run_root,
            model=model,
        )
        if _run(command) != 0 or not result_path.is_file():
            _write_scan_summary(
                run_root,
                target=target,
                model=model,
                batches=batches,
                completed=completed,
                failed_batch=batch_id,
            )
            print(f"배치 분석이 중단됐습니다. 완료된 결과는 {run_root}에 남아 있습니다.")
            return 1
        completed.append({"batch_id": batch_id, **_result_metrics(result_path)})
        _write_scan_summary(
            run_root,
            target=target,
            model=model,
            batches=batches,
            completed=completed,
        )

    print(f"\n분석 완료: {run_root / 'summary.md'}")
    return 0


def run_action(action: str, *, target: Path | None = None, model: str = "gpt-5.6-luna") -> int:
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
        return scan_repository(target, model=model)
    raise RuntimeError(f"알 수 없는 작업: {action}")


def _interactive_menu(model: str) -> int:
    while True:
        print("\nToken-Efficient Multi-Agent SAST")
        print("=" * 38)
        print(f"  1. {ACTION_LABELS['test']}")
        print(f"  2. {ACTION_LABELS['scan']}")
        print("  3. 종료")
        answer = input("선택: ").strip()
        if answer == "3":
            return 0
        if answer not in {"1", "2"}:
            print("1, 2, 3 중 하나를 입력하세요.")
            continue
        action = "test" if answer == "1" else "scan"
        if action == "scan":
            confirmation = input(
                "정적 도구 실행 후 선정된 최대 3개 배치에 실제 Codex 세션을 호출합니다. 계속할까요? [y/N]: "
            )
            if confirmation.strip().lower() not in {"y", "yes"}:
                print("취소했습니다.")
                continue
        try:
            code = run_action(action, model=model)
            print("\n작업이 완료됐습니다." if code == 0 else "\n작업이 완료되지 않았습니다. 위 진단을 확인하세요.")
        except (RuntimeError, OSError, json.JSONDecodeError) as error:
            print(f"\n실행할 수 없습니다: {error}")
        input("Enter를 누르면 메뉴로 돌아갑니다.")


def main() -> int:
    parser = argparse.ArgumentParser(description="간단한 메뉴 또는 두 개의 명령으로 SAST를 실행합니다.")
    parser.add_argument("action", nargs="?", choices=tuple(ACTION_LABELS))
    parser.add_argument("--target", type=Path, help="scan이 분석할 C/C++ 저장소 폴더")
    parser.add_argument("--model", default="gpt-5.6-luna")
    parser.add_argument("--list", action="store_true", help="가능한 작업 목록 출력")
    args = parser.parse_args()
    if args.list:
        for action, label in ACTION_LABELS.items():
            print(f"{action:<8} {label}")
        return 0
    if args.action:
        try:
            return run_action(args.action, target=args.target, model=args.model)
        except (RuntimeError, OSError, json.JSONDecodeError) as error:
            print(f"실행할 수 없습니다: {error}", file=sys.stderr)
            return 1
    return _interactive_menu(args.model)


if __name__ == "__main__":
    raise SystemExit(main())
