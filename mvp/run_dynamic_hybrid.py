#!/usr/bin/env python3
"""Run the general dynamic Security-Model-first Hybrid SAST path."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


MVP_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = MVP_ROOT.parent
DEFAULT_RULES = PROJECT_ROOT / "experiments" / "sast-tools" / "rules" / "semgrep-c.yml"
sys.path.insert(0, str(MVP_ROOT))

from prepare_userland_batches import prepare_batches  # noqa: E402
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


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analysis-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-batches", type=int, default=3)
    parser.add_argument("--max-candidates", type=int, default=100)
    parser.add_argument("--max-functions", type=int, default=100)
    parser.add_argument("--max-agent-calls", type=int, default=100)
    parser.add_argument("--max-agent-tokens", type=int, default=500_000)
    parser.add_argument("--model", default="gpt-5.6-luna")
    parser.add_argument("--codex-executable", default="codex")
    parser.add_argument("--timeout", type=float, default=300.0)
    parser.add_argument("--agent-max-output-tokens", type=int, default=2_048)
    parser.add_argument(
        "--security-model",
        type=Path,
        help="Replay a stored proposed Security Model instead of calling that role.",
    )
    parser.add_argument(
        "--plan-only",
        action="store_true",
        help="Build dynamic batches and routing, but do not call Multi-Agent roles.",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Continue completed stages in the same output directory.",
    )
    return parser.parse_args()


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run_configuration(
    *,
    analysis_root: Path,
    max_batches: int,
    max_candidates: int,
    max_functions: int,
    max_agent_calls: int,
    max_agent_tokens: int,
    model: str,
    codex_executable: str,
    agent_max_output_tokens: int,
    security_model: Path | None,
) -> dict[str, Any]:
    model_source: dict[str, Any]
    if security_model is None:
        model_source = {"mode": "live-security-model-agent"}
    else:
        model_source = {
            "mode": "stored-security-model",
            "path": str(security_model),
            "sha256": _sha256(security_model),
        }
    return {
        "schema_version": "1.0.0",
        "analysis_root": str(analysis_root),
        "max_batches": max_batches,
        "max_candidates": max_candidates,
        "max_functions": max_functions,
        "max_agent_calls": max_agent_calls,
        "max_agent_tokens": max_agent_tokens,
        "model": model,
        "codex_executable": codex_executable,
        "agent_max_output_tokens": agent_max_output_tokens,
        "security_model_source": model_source,
    }


def _ensure_run_configuration(
    output_dir: Path,
    desired: dict[str, Any],
    *,
    resume: bool,
) -> None:
    path = output_dir / "run-config.json"
    if resume and path.is_file():
        existing = _read_json(path)
        if existing != desired:
            raise ValueError(
                "resume configuration differs from run-config.json; "
                "use the original options or a new output directory"
            )
        return
    if resume and output_dir.exists() and any(output_dir.iterdir()):
        raise ValueError(
            "cannot resume this directory because run-config.json is missing"
        )
    _write_json(path, desired)


def _git_state() -> dict[str, Any]:
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    dirty = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    return {
        "commit": commit.stdout.strip() if commit.returncode == 0 else None,
        "working_tree_dirty": bool(dirty.stdout.strip()) if dirty.returncode == 0 else None,
    }


def _candidate_inventory(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Return one routed representative for every candidate in selected batches."""

    by_id: dict[str, dict[str, Any]] = {}
    for bucket in (
        "findings",
        "deferred_findings",
        "dropped_findings",
        "skipped_candidates",
        "unprocessed_candidates",
    ):
        for finding in result.get(bucket, []):
            by_id.setdefault(finding["id"], finding)
    return [by_id[candidate_id] for candidate_id in sorted(by_id)]


def _multi_outcomes(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    outcomes: dict[str, dict[str, Any]] = {}
    for bucket in ("findings", "deferred_findings", "dropped_findings"):
        for finding in result.get(bucket, []):
            decision = (
                finding.get("metadata", {})
                .get("judge_reporter", {})
                .get("decision", {})
            )
            status = str(finding.get("status", "needs-review"))
            disposition = decision.get("disposition")
            if disposition is None:
                disposition = (
                    "drop"
                    if status == "rejected"
                    else "defer"
                    if status == "needs-review"
                    else "report"
                )
            outcomes[finding["id"]] = {
                "candidate_id": finding["id"],
                "property": finding["kind"],
                "location": finding["location"],
                "route": "multi-agent",
                "status": status,
                "disposition": disposition,
                "rationale": decision.get("rationale")
                or finding.get("validation", {}).get("rationale", ""),
            }
    return outcomes


def _multi_findings(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for bucket in ("findings", "deferred_findings", "dropped_findings"):
        for finding in result.get(bucket, []):
            by_id[finding["id"]] = finding
    return by_id


def _pipeline_config(
    *,
    analysis_root: Path,
    baseline_dir: Path,
    enhanced_dir: Path,
    output_path: Path,
    cache_path: Path,
    specification: dict[str, Any] | None,
    candidate_ids: tuple[str, ...] = (),
    max_candidates: int,
    max_functions: int,
    max_agent_calls: int,
    max_agent_tokens: int,
) -> PipelineConfig:
    return PipelineConfig(
        analysis_root=analysis_root,
        raw_results=baseline_dir / "raw-results.json",
        semgrep_results=baseline_dir / "semgrep-results.json",
        ai_candidates=enhanced_dir / "enhanced-findings.json",
        cache_path=cache_path,
        output_path=output_path,
        max_candidates=max_candidates,
        max_functions=max_functions,
        max_agent_calls=max_agent_calls,
        max_estimated_tokens=max_agent_tokens,
        semantic_batch_mode="off",
        batch_selection_path=enhanced_dir / "enhanced-batch-selection.json",
        selected_candidate_ids=candidate_ids,
        judge_routing_mode="conditional",
        coalesce_candidate_families=True,
        code_disclosure_mode="progressive-summary",
        reuse_function_summaries=True,
        precomputed_repository_specification=specification,
    )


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


def _merge_final_findings(
    candidates: list[dict[str, Any]],
    routing: dict[str, Any],
    multi_result: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    multi_payload = multi_result or {}
    outcomes = _multi_outcomes(multi_payload)
    multi_findings = _multi_findings(multi_payload)
    for decision in routing["decisions"]:
        if decision["route"] == "deterministic":
            outcomes[decision["candidate_id"]] = dict(decision)

    candidate_by_id = {item["id"]: item for item in candidates}
    merged: list[dict[str, Any]] = []
    for candidate_id in sorted(candidate_by_id):
        candidate = candidate_by_id[candidate_id]
        outcome = outcomes.get(candidate_id)
        if outcome is None:
            outcome = {
                "candidate_id": candidate_id,
                "property": candidate["kind"],
                "location": candidate["location"],
                "route": "multi-agent",
                "status": "needs-review",
                "disposition": "defer",
                "rationale": (
                    "The candidate was routed to Multi-Agent validation but did not "
                    "complete within the configured execution budget."
                ),
            }
        final_finding = deepcopy(multi_findings.get(candidate_id, candidate))
        final_finding["status"] = outcome["status"]
        final_finding["route"] = outcome["route"]
        final_finding["final"] = {
            "status": outcome["status"],
            "disposition": outcome["disposition"],
            "rationale": outcome.get("rationale") or outcome.get("evidence", ""),
        }
        merged.append(final_finding)
    return merged


def _summary_markdown(summary: dict[str, Any]) -> str:
    lines = [
        "# 범용 Security-Model-first Hybrid 실행 결과",
        "",
        f"- 상태: `{summary['status']}`",
        f"- 대상: `{summary['analysis_root']}`",
        f"- 동적 선정 배치: {summary['selected_batch_count']}개",
        f"- 선정 배치 후보 family: {summary['candidate_count']}개",
        f"- 결정적 종료 / Multi 승격: {summary['routing']['deterministically_closed']} / {summary['routing']['multi_agent_escalations']}",
        f"- Agent 호출: {summary['usage']['agent_calls']}회",
        f"- session token: {summary['usage']['session_tokens']:,}",
        "",
        "## 동적 배치",
        "",
        "| 배치 | Entry Point | 속성 | 함수 | 정적 후보 |",
        "|---|---|---|---:|---:|",
    ]
    for item in summary["selected_batches"]:
        entry = item.get("entry_point") or {}
        lines.append(
            f"| `{item['batch_id']}` | `{entry.get('path', '?')}:{entry.get('line', '?')}` "
            f"`{entry.get('symbol', '?')}` | {item.get('property')} | "
            f"{item.get('function_count', 0)} | {item.get('tool_candidate_count', 0)} |"
        )
    lines.extend(
        [
            "",
            "## 해석",
            "",
            "이 실행은 현재 저장소의 baseline과 Security Model 재스캔 결과로 후보와 배치를 새로 구성한다. 특정 Userland batch ID나 기존 final-findings.json의 후보 ID를 읽지 않는다.",
            "",
            "`compare`는 동일 입력 통제를 위해 기존 세 배치·후보 6개를 고정하는 별도 실험 하네스다. 이 범용 실행 결과와 비교 실험 수치를 섞어 해석하지 않는다.",
            "",
        ]
    )
    return "\n".join(lines)


def run_dynamic_hybrid(
    *,
    analysis_root: Path,
    output_dir: Path,
    max_batches: int = 3,
    max_candidates: int = 100,
    max_functions: int = 100,
    max_agent_calls: int = 100,
    max_agent_tokens: int = 500_000,
    proposed_model: dict[str, Any] | None = None,
    security_runtime: CachedAgentRuntime | None = None,
    multi_runtime: CachedAgentRuntime | None = None,
    plan_only: bool = False,
) -> dict[str, Any]:
    if max_batches < 1:
        raise ValueError("max_batches must be at least 1")
    if min(max_candidates, max_functions, max_agent_calls, max_agent_tokens) < 1:
        raise ValueError("execution budgets must be positive")

    root = analysis_root.resolve()
    output = output_dir.resolve()
    baseline_dir = output / "baseline"
    enhanced_dir = output / "security-model"
    preflight_dir = output / "preflight"
    multi_dir = output / "multi"
    output.mkdir(parents=True, exist_ok=True)
    stage_seconds: dict[str, float] = {}

    baseline_selection_path = baseline_dir / "batch-selection.json"
    started = time.monotonic()
    if not baseline_selection_path.is_file():
        prepare_batches(
            root,
            baseline_dir,
            DEFAULT_RULES,
            zip_path=None,
            selected_count=max_batches,
        )
    stage_seconds["baseline"] = round(time.monotonic() - started, 4)

    enhanced_summary_path = enhanced_dir / "summary.json"
    started = time.monotonic()
    if not enhanced_summary_path.is_file():
        if proposed_model is None and security_runtime is None:
            raise ValueError("security_runtime is required without a stored Security Model")
        enhanced_summary = run_enhanced_static(
            analysis_root=root,
            baseline_raw=baseline_dir / "raw-results.json",
            baseline_semgrep=baseline_dir / "semgrep-results.json",
            output_dir=enhanced_dir,
            proposed_model=proposed_model,
            runtime=security_runtime,
            max_batches=max_batches,
        )
    else:
        enhanced_summary = _read_json(enhanced_summary_path)
    stage_seconds["security_model"] = round(time.monotonic() - started, 4)
    if enhanced_summary.get("status") != "completed":
        raise RuntimeError("Security Model enhanced static stage did not complete")

    selection = _read_json(enhanced_dir / "enhanced-batch-selection.json")
    selected_batches = list(selection.get("selected_batches", []))
    if not selected_batches:
        candidates: list[dict[str, Any]] = []
        preflight = None
    else:
        preflight_path = preflight_dir / "result.json"
        started = time.monotonic()
        if not preflight_path.is_file():
            preflight = run_pipeline(
                _pipeline_config(
                    analysis_root=root,
                    baseline_dir=baseline_dir,
                    enhanced_dir=enhanced_dir,
                    output_path=preflight_path,
                    cache_path=preflight_dir / "function-cache.json",
                    specification=None,
                    max_candidates=max(max_candidates, 1_000),
                    max_functions=max(max_functions, 1_000),
                    max_agent_calls=1,
                    max_agent_tokens=10_000_000,
                ),
                agent_runtime=None,
            )
        else:
            preflight = _read_json(preflight_path)
        stage_seconds["preflight"] = round(time.monotonic() - started, 4)
        candidates = _candidate_inventory(preflight)

    validation = _read_json(enhanced_dir / "validation-results.json")
    routing = route_candidates(
        candidates,
        root,
        delta_validation=validation,
    )
    _write_json(output / "routing.json", routing)

    validated_model = _read_json(enhanced_dir / "validated-security-model.json")
    specification = security_model_to_repository_specification(
        validated_model, candidates
    )
    _write_json(output / "repository-specification.json", specification)

    escalated_ids = tuple(routing["escalated_candidate_ids"])
    if plan_only:
        multi_result = None
        status = "planned"
    elif not escalated_ids:
        multi_result = None
        status = "completed"
    else:
        if multi_runtime is None:
            raise ValueError("multi_runtime is required for escalated candidates")
        multi_path = multi_dir / "result.json"
        started = time.monotonic()
        if not multi_path.is_file():
            multi_result = run_pipeline(
                _pipeline_config(
                    analysis_root=root,
                    baseline_dir=baseline_dir,
                    enhanced_dir=enhanced_dir,
                    output_path=multi_path,
                    cache_path=multi_dir / "function-cache.json",
                    specification=specification,
                    candidate_ids=escalated_ids,
                    max_candidates=max_candidates,
                    max_functions=max_functions,
                    max_agent_calls=max_agent_calls,
                    max_agent_tokens=max_agent_tokens,
                ),
                agent_runtime=multi_runtime,
            )
        else:
            multi_result = _read_json(multi_path)
        stage_seconds["multi_agent"] = round(time.monotonic() - started, 4)
        status = "completed"

    security_usage = enhanced_summary["model_call"]["usage"]
    multi_totals = (
        (multi_result or {}).get("statistics", {}).get("totals", {})
    )
    security_calls = 1 if enhanced_summary["model_call"].get("executed") else 0
    multi_calls = int(multi_totals.get("agent_calls", 0))
    input_tokens = int(security_usage.get("input_tokens", 0)) + int(
        multi_totals.get("input_tokens", 0)
    )
    output_tokens = int(security_usage.get("output_tokens", 0)) + int(
        multi_totals.get("output_tokens", 0)
    )
    summary = {
        "schema_version": "1.0.0",
        "mode": "dynamic-security-model-first-hybrid",
        "status": status,
        "analysis_root": str(root),
        "max_batches": max_batches,
        "selected_batch_count": len(selected_batches),
        "selected_batch_ids": [item["batch_id"] for item in selected_batches],
        "selected_batches": [
            {
                "batch_id": item["batch_id"],
                "property": item.get("property"),
                "entry_point": item.get("entry_point"),
                "function_count": item.get("function_count", 0),
                "tool_candidate_count": item.get("tool_candidate_count", 0),
            }
            for item in selected_batches
        ],
        "candidate_count": len(candidates),
        "candidate_ids": [item["id"] for item in candidates],
        "candidate_sources": selection.get("candidate_sources", {}),
        "routing": {
            "policy": routing["policy"],
            "deterministically_closed": routing["deterministically_closed"],
            "delta_suppressed_closed": sum(
                item.get("reason") == "delta-validation-suppressed"
                for item in routing["decisions"]
            ),
            "multi_agent_escalations": routing["multi_agent_escalations"],
        },
        "usage": {
            "security_model_agent_calls": security_calls,
            "multi_agent_calls": multi_calls,
            "agent_calls": security_calls + multi_calls,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "session_tokens": input_tokens + output_tokens,
        },
        "stage_seconds": stage_seconds,
        "artifacts": {
            "run_configuration": (
                str(output / "run-config.json")
                if (output / "run-config.json").is_file()
                else None
            ),
            "baseline_selection": str(baseline_selection_path),
            "enhanced_selection": str(enhanced_dir / "enhanced-batch-selection.json"),
            "routing": str(output / "routing.json"),
            "multi_result": str(multi_dir / "result.json") if multi_result else None,
            "final_findings": str(output / "final-findings.json") if status == "completed" else None,
        },
        "claim_boundary": (
            "This run dynamically selects batches and candidates. It is not the fixed-input "
            "Full Multi versus Hybrid comparison and does not establish precision or recall."
        ),
    }

    if status == "completed":
        final_findings = _merge_final_findings(candidates, routing, multi_result)
        _write_json(
            output / "final-findings.json",
            {
                "schema_version": "1.0.0",
                "mode": summary["mode"],
                "selected_batch_ids": summary["selected_batch_ids"],
                "findings": final_findings,
            },
        )
        summary["disposition_counts"] = {
            disposition: sum(
                item["final"]["disposition"] == disposition
                for item in final_findings
            )
            for disposition in ("report", "drop", "defer")
        }

    _write_json(output / "summary.json", summary)
    (output / "summary.md").write_text(
        _summary_markdown(summary), encoding="utf-8"
    )
    manifest_inputs = [
        output / "run-config.json",
        baseline_dir / "raw-results.json",
        baseline_dir / "semgrep-results.json",
        enhanced_dir / "enhanced-findings.json",
        enhanced_dir / "enhanced-batch-selection.json",
        enhanced_dir / "validated-security-model.json",
    ]
    _write_json(
        output / "manifest.json",
        {
            "schema_version": "1.0.0",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "mode": summary["mode"],
            "analysis_root": str(root),
            "git": _git_state(),
            "max_batches": max_batches,
            "selected_batch_ids": summary["selected_batch_ids"],
            "candidate_ids": summary["candidate_ids"],
            "inputs": {
                str(path): _sha256(path) for path in manifest_inputs if path.is_file()
            },
        },
    )
    return summary


def main() -> int:
    args = parse_args()
    root = args.analysis_root.expanduser().resolve()
    output = args.output_dir.expanduser().resolve()
    if not root.is_dir():
        raise SystemExit(f"analysis root not found: {root}")
    if args.max_batches < 1:
        raise SystemExit("--max-batches must be at least 1")
    if min(
        args.max_candidates,
        args.max_functions,
        args.max_agent_calls,
        args.max_agent_tokens,
        args.agent_max_output_tokens,
    ) < 1:
        raise SystemExit("execution budgets must be positive")
    security_model_path = (
        args.security_model.expanduser().resolve()
        if args.security_model is not None
        else None
    )
    if security_model_path is not None and not security_model_path.is_file():
        raise SystemExit(f"security model not found: {security_model_path}")
    if output.exists() and any(output.iterdir()) and not args.resume:
        raise SystemExit(f"output directory must be new and empty: {output}")

    configuration = _run_configuration(
        analysis_root=root,
        max_batches=args.max_batches,
        max_candidates=args.max_candidates,
        max_functions=args.max_functions,
        max_agent_calls=args.max_agent_calls,
        max_agent_tokens=args.max_agent_tokens,
        model=args.model,
        codex_executable=args.codex_executable,
        agent_max_output_tokens=args.agent_max_output_tokens,
        security_model=security_model_path,
    )
    try:
        _ensure_run_configuration(output, configuration, resume=args.resume)
    except ValueError as error:
        raise SystemExit(str(error)) from error

    completed_summary = output / "summary.json"
    if args.resume and completed_summary.is_file():
        existing = _read_json(completed_summary)
        if existing.get("status") == "completed" or (
            existing.get("status") == "planned" and args.plan_only
        ):
            print(json.dumps(existing, indent=2, sort_keys=True))
            return 0

    proposed_model = (
        _read_json(security_model_path) if security_model_path is not None else None
    )
    backend = None
    if proposed_model is None or not args.plan_only:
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

    security_runtime = (
        _runtime(
            backend,
            output / "security-model" / "agent-cache.json",
            max_calls=1,
            max_tokens=100_000,
            max_output_tokens=args.agent_max_output_tokens,
        )
        if proposed_model is None and backend is not None
        else None
    )
    multi_runtime = (
        _runtime(
            backend,
            output / "multi" / "agent-cache.json",
            max_calls=args.max_agent_calls,
            max_tokens=args.max_agent_tokens,
            max_output_tokens=args.agent_max_output_tokens,
        )
        if not args.plan_only and backend is not None
        else None
    )
    summary = run_dynamic_hybrid(
        analysis_root=root,
        output_dir=output,
        max_batches=args.max_batches,
        max_candidates=args.max_candidates,
        max_functions=args.max_functions,
        max_agent_calls=args.max_agent_calls,
        max_agent_tokens=args.max_agent_tokens,
        proposed_model=proposed_model,
        security_runtime=security_runtime,
        multi_runtime=multi_runtime,
        plan_only=args.plan_only,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
