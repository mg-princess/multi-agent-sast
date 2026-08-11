#!/usr/bin/env python3
"""Compare MVP findings with the synthetic expected set."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from token_sast.schema import canonical_kind


def evaluate(expected_path: Path, result_path: Path) -> dict[str, object]:
    expected = json.loads(expected_path.read_text(encoding="utf-8"))
    result = json.loads(result_path.read_text(encoding="utf-8"))
    expected_keys = {
        (item["file"], int(item["line"]), canonical_kind(item["kind"]))
        for item in expected["true_positives"]
    }
    actual_keys = {
        (Path(item["location"]["path"]).name, int(item["location"]["line"]), item["kind"])
        for item in result["findings"]
    }
    negative_file = expected["negative_control"]["file"]
    negative_findings = [
        item for item in result["findings"] if Path(item["location"]["path"]).name == negative_file
    ]
    missing = sorted(expected_keys - actual_keys)
    unexpected = sorted(actual_keys - expected_keys)
    passed = not missing and not unexpected and not negative_findings
    return {
        "passed": passed,
        "expected_findings": len(expected_keys),
        "actual_findings": len(actual_keys),
        "missing": missing,
        "unexpected": unexpected,
        "negative_control_findings": len(negative_findings),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    project_root = Path(__file__).resolve().parent.parent
    experiment = project_root / "experiments" / "sast-tools"
    parser.add_argument("--expected", type=Path, default=experiment / "expected.json")
    parser.add_argument("--result", type=Path, default=experiment / "results" / "mvp-results.json")
    args = parser.parse_args()
    evaluation = evaluate(args.expected, args.result)
    print(json.dumps(evaluation, indent=2, sort_keys=True))
    return 0 if evaluation["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
