#!/usr/bin/env python3
"""Run local candidate tools and select three reproducible semantic batches."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
from pathlib import Path
from typing import Any


MVP_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = MVP_ROOT.parent
sys.path.insert(0, str(MVP_ROOT))

from token_sast.batch_selection import (  # noqa: E402
    SELECTION_POLICY_VERSION,
    expand_selected_functions,
    score_batches,
    select_diverse_batches,
)
from token_sast.graph import RepositoryGraph, SemanticBatchBuilder  # noqa: E402
from token_sast.local_tools import run_cppcheck, run_semgrep  # noqa: E402
from token_sast.normalizers import load_candidates  # noqa: E402
from token_sast.repository import RepositoryMap  # noqa: E402
from token_sast.schema import merge_findings  # noqa: E402


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _artifact_path(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return resolved.as_posix()


def _zip_provenance(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.is_file():
        return None
    with zipfile.ZipFile(path) as archive:
        comment = archive.comment.decode("utf-8", errors="replace").strip()
    return {"path": path.name, "sha256": _sha256(path), "embedded_commit": comment or None}


def _markdown(result: dict[str, Any]) -> str:
    lines = [
        "# C/C++ 저장소 의미 배치 선정 결과",
        "",
        "## 방법",
        "",
        "`rg` 기반 Repository Map으로 EP→CO 부분 호출 그래프를 만들고 Cppcheck·Semgrep CE 후보 근거, 진입점 종류, 위험 속성, 경로 해석률, 분석 크기를 결정적으로 점수화했다. AI는 배치 선정에 사용하지 않았다.",
        "",
        "## 선택 결과",
        "",
        "| 순위 | Entry Point | 속성 | 함수 | LOC | 도구 후보 | 점수 |",
        "|---:|---|---|---:|---:|---:|---:|",
    ]
    for item in result["selected_batches"]:
        entry = item["entry_point"]
        lines.append(
            f"| {item['selection_rank']} | `{entry['symbol']}` (`{entry['path']}:{entry['line']}`) | {item['property']} | {item['function_count']} | {item['line_count']} | {item['tool_candidate_count']} | {item['selection_score']} |"
        )
    lines.extend(
        [
            "",
            "## 해석 범위",
            "",
            "- 배치는 취약점 확정이 아니라 가능한 EP→CO 분석 경계다.",
            "- 현재 호출 그래프는 regex Mapper 결과이며 unresolved·ambiguous edge를 보존한다.",
            "- Cppcheck·Semgrep 결과는 독립 후보 근거이며 정답으로 취급하지 않는다.",
            "- 다음 단계에서 각 배치를 함수 요약 캐시와 조건부 Explorer/Validator/Judge로 분석한다.",
            "",
            "## 재현",
            "",
            "```bash",
            "python3 mvp/prepare_userland_batches.py",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def prepare_batches(
    analysis_root: Path,
    output_dir: Path,
    rules_path: Path,
    *,
    zip_path: Path | None = None,
    reuse_tool_results: bool = False,
    selected_count: int = 3,
) -> dict[str, Any]:
    if selected_count < 1:
        raise ValueError("selected_count must be at least 1")
    root = analysis_root.resolve()
    output = output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    raw_path = output / "raw-results.json"
    semgrep_path = output / "semgrep-results.json"

    if reuse_tool_results:
        if not raw_path.is_file() or not semgrep_path.is_file():
            raise ValueError("--reuse-tool-results requires existing raw and Semgrep result files")
        raw_execution = json.loads(raw_path.read_text(encoding="utf-8"))
    else:
        cppcheck = run_cppcheck(root, build_dir=output / "cppcheck-build")
        semgrep_record, semgrep_payload = run_semgrep(
            root,
            rules_path=rules_path,
            result_path=semgrep_path,
            state_dir=output / "semgrep-state",
        )
        raw_payload = {
            "schema_version": "1.0.0",
            "analysis_root_name": root.name,
            "results": [
                cppcheck,
                {
                    "tool": "clang-static-analyzer",
                    "status": "not-run-optional",
                    "stderr": "",
                },
                semgrep_record,
            ],
        }
        raw_path.write_text(json.dumps(raw_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        semgrep_path.write_text(
            json.dumps(semgrep_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        raw_execution = raw_payload

    semgrep_evidence = json.loads(semgrep_path.read_text(encoding="utf-8"))

    repository_map = RepositoryMap.build(root)
    findings, tool_statistics = load_candidates(
        raw_path,
        semgrep_path,
        None,
        root,
        include_initial_clang=False,
    )
    semgrep_errors = len(semgrep_evidence.get("errors", []))
    semgrep_scanned_paths = len(semgrep_evidence.get("paths", {}).get("scanned", []))
    tool_statistics["tools"]["semgrep-ce"].update(
        {
            "status": "completed-partial" if semgrep_errors else "completed",
            "parse_diagnostics": semgrep_errors,
            "scanned_paths": semgrep_scanned_paths,
        }
    )
    for record in raw_execution.get("results", []):
        if record.get("tool") == "semgrep-ce" and semgrep_errors:
            record["status"] = "completed-partial"
            record["error_count"] = semgrep_errors
            record["finding_count"] = len(semgrep_evidence.get("results", []))
    raw_path.write_text(
        json.dumps(raw_execution, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    attached = repository_map.attach_functions(findings)
    unique_findings, duplicates_removed = merge_findings(attached)
    graph = RepositoryGraph.from_repository_map(repository_map)
    graph.add_critical_operations_from_findings(unique_findings)
    batches = SemanticBatchBuilder(graph).build_catalog()
    scored = score_batches(graph, batches, unique_findings)
    selected = expand_selected_functions(
        graph, select_diverse_batches(scored, count=selected_count)
    )
    result = {
        "schema_version": "1.0.0",
        "selection_policy_version": SELECTION_POLICY_VERSION,
        "repository": {
            "directory": root.name,
            "repository_id": repository_map.repository_id,
            "zip": _zip_provenance(zip_path),
            "file_count": repository_map.metadata()["file_count"],
            "function_count": repository_map.metadata()["function_count"],
        },
        "artifacts": {
            "rules": {"path": _artifact_path(rules_path), "sha256": _sha256(rules_path)},
            "raw_results": {"path": _artifact_path(raw_path), "sha256": _sha256(raw_path)},
            "semgrep_results": {
                "path": _artifact_path(semgrep_path),
                "sha256": _sha256(semgrep_path),
            },
        },
        "tools": tool_statistics,
        "tool_execution": [
            {
                key: record.get(key)
                for key in (
                    "tool",
                    "status",
                    "version",
                    "exit_code",
                    "elapsed_seconds",
                    "finding_count",
                    "error_count",
                    "xml_valid",
                    "environment_policy",
                )
                if key in record
            }
            for record in raw_execution.get("results", [])
        ],
        "candidate_normalization": {
            "input_findings": len(attached),
            "unique_findings": len(unique_findings),
            "duplicates_removed": duplicates_removed,
        },
        "repository_graph": graph.metadata(include_functions=False),
        "batch_catalog_size": len(scored),
        "selection_count": len(selected),
        "selection_deferred": False,
        "selected_batch_ids": [item["batch_id"] for item in selected],
        "selected_batches": selected,
        "ranked_catalog": scored,
        "limitations": [
            "Regex call mapping is a possible-call approximation, not complete C/C++ dataflow proof.",
            "Callback registration and externally visible entry points include heuristic candidates.",
            "Static tool matches are independent candidate evidence, not vulnerability verdicts.",
        ],
    }
    (output / "batch-selection.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output / "batch-selection.md").write_text(_markdown(result), encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analysis-root", type=Path, default=PROJECT_ROOT / "userland-master")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=PROJECT_ROOT / "experiments" / "userland" / "results",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=PROJECT_ROOT / "experiments" / "sast-tools" / "rules" / "semgrep-c.yml",
    )
    parser.add_argument("--zip", type=Path, default=PROJECT_ROOT / "userland-master.zip")
    parser.add_argument("--reuse-tool-results", action="store_true")
    parser.add_argument(
        "--selected-count",
        type=int,
        default=3,
        help="Maximum number of semantic batches to select.",
    )
    args = parser.parse_args()
    result = prepare_batches(
        args.analysis_root,
        args.output_dir,
        args.rules,
        zip_path=args.zip,
        reuse_tool_results=args.reuse_tool_results,
        selected_count=args.selected_count,
    )
    print(
        json.dumps(
            {
                "batch_catalog_size": result["batch_catalog_size"],
                "selected_batch_ids": result["selected_batch_ids"],
                "selected": [
                    {
                        "rank": item["selection_rank"],
                        "entry_point": item["entry_point"]["symbol"],
                        "property": item["property"],
                        "functions": item["function_count"],
                        "tool_candidates": item["tool_candidate_count"],
                        "score": item["selection_score"],
                    }
                    for item in result["selected_batches"]
                ],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
