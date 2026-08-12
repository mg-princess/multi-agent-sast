#!/usr/bin/env python3
"""Replay saved AI candidate proposals through the current deterministic policy."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


MVP_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = MVP_ROOT.parent
sys.path.insert(0, str(MVP_ROOT))

from token_sast.batch_scope import SelectedBatchScope  # noqa: E402
from token_sast.graph import RepositoryGraph  # noqa: E402
from token_sast.normalizers import load_candidates, semgrep_successful_paths  # noqa: E402
from token_sast.repository import RepositoryMap  # noqa: E402
from token_sast.schema import merge_findings  # noqa: E402
from token_sast.spec_collection import collect_specification_evidence  # noqa: E402


DEFAULT_BATCH_ID = "batch-ddd3637cda8ec0c7"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment-root", type=Path, default=PROJECT_ROOT / "userland-master")
    parser.add_argument(
        "--results-root",
        type=Path,
        default=PROJECT_ROOT / "experiments" / "userland" / "results",
    )
    parser.add_argument("--batch-id", default=DEFAULT_BATCH_ID)
    parser.add_argument(
        "--input",
        type=Path,
        default=(
            PROJECT_ROOT
            / "experiments"
            / "userland"
            / "results"
            / "ai-candidate-canary-unbounded-v1"
            / "discovery.json"
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=(
            PROJECT_ROOT
            / "experiments"
            / "userland"
            / "results"
            / "ai-candidate-canary-unbounded-v1"
            / "policy-replay.json"
        ),
    )
    return parser.parse_args()


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def replay(args: argparse.Namespace) -> dict[str, Any]:
    repository = RepositoryMap.build(args.experiment_root)
    scope = SelectedBatchScope.load(
        args.results_root / "batch-selection.json",
        repository_id=repository.repository_id,
        requested_batch_ids=(args.batch_id,),
    )
    properties = {str(batch["property"]) for batch in scope.batches}
    raw_findings, _ = load_candidates(
        args.results_root / "raw-results.json",
        args.results_root / "semgrep-results.json",
        None,
        args.experiment_root,
    )
    seeds = [
        finding
        for finding in raw_findings
        if finding.get("kind") in properties
        and scope.contains_location(finding.get("location", {}))
    ]
    saved = json.loads(args.input.read_text(encoding="utf-8"))
    specification = saved["multi_agent"]["repository_specification"]
    collected, stats = collect_specification_evidence(
        args.experiment_root,
        seeds,
        specification,
        repository,
        allowed_paths=scope.allowed_paths,
        static_tool_covered_paths={
            "semgrep-ce": semgrep_successful_paths(
                args.results_root / "semgrep-results.json", args.experiment_root
            )
        },
    )
    graph = RepositoryGraph.from_repository_map(repository, specification=specification)
    merged, _ = merge_findings(repository.attach_functions(collected))
    scoped = [finding for finding in merged if scope.refs_for_finding(finding, graph)]
    return {
        "schema_version": "1.0.0",
        "experiment": "userland-ai-candidate-policy-replay",
        "model_calls": 0,
        "batch_id": args.batch_id,
        "input_artifact": {
            "path": str(args.input.relative_to(PROJECT_ROOT)),
            "sha256": _sha256(args.input),
        },
        "seed_count": len(seeds),
        "policy_result": {
            "static_sink_coverage": stats["static_sink_coverage"],
            "skipped_covered_sink_patterns": stats[
                "skipped_covered_sink_patterns"
            ],
            "variant_policy": stats["variant_policy"],
            "executed_sink_patterns": stats["sink_patterns"],
            "executed_variant_patterns": stats["verified_variant_patterns"],
            "variant_sink_matches": stats["variant_sink_matches"],
            "generated_direct_candidates": stats["generated_candidates"],
            "generated_variant_candidates": stats["generated_variant_candidates"],
            "generated_wrapper_candidates": stats["generated_wrapper_candidates"],
        },
        "final_scope": {
            "unique_candidates": len(scoped),
            "finding_ids": sorted(finding["id"] for finding in scoped),
            "origins": {
                finding["id"]: sorted(finding.get("origins", []))
                for finding in sorted(scoped, key=lambda item: item["id"])
            },
        },
    }


def main() -> int:
    args = parse_args()
    result = replay(args)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
