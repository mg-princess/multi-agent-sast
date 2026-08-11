#!/usr/bin/env python3
"""Run deterministic local SAST smoke tests and retain raw evidence."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parent
FIXTURES = ROOT / "fixtures"
RESULTS = ROOT / "results"


def run(
    name: str,
    command: list[str],
    extra_env: dict[str, str] | None = None,
    capture_output: bool = True,
) -> dict[str, object]:
    executable = shutil.which(command[0])
    if executable is None:
        return {
            "tool": name,
            "status": "unavailable",
            "command": command,
        }

    started = time.perf_counter()
    environment = os.environ.copy()
    environment.update(extra_env or {})
    process = subprocess.run(
        command,
        cwd=ROOT,
        stdout=subprocess.PIPE if capture_output else subprocess.DEVNULL,
        stderr=subprocess.PIPE if capture_output else subprocess.STDOUT,
        text=True,
        check=False,
        env=environment,
        timeout=120,
    )
    elapsed = time.perf_counter() - started
    return {
        "tool": name,
        "status": "completed",
        "executable": executable,
        "command": command,
        "exit_code": process.returncode,
        "elapsed_seconds": round(elapsed, 4),
        "stdout": process.stdout or "",
        "stderr": process.stderr or "",
    }


def load_semgrep_result() -> dict[str, object]:
    result_path = RESULTS / "semgrep-results.json"
    if not result_path.exists():
        return {
            "tool": "semgrep-ce-custom-rules",
            "status": "not-run",
            "instruction": "Run experiments/sast-tools/run_semgrep.sh first.",
        }

    payload = json.loads(result_path.read_text(encoding="utf-8"))
    return {
        "tool": "semgrep-ce-custom-rules",
        "status": "completed",
        "version": payload.get("version"),
        "finding_count": len(payload.get("results", [])),
        "result_file": str(result_path.relative_to(ROOT)),
    }


def main() -> int:
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "semgrep-config").mkdir(exist_ok=True)
    fixture_files = sorted(str(path.relative_to(ROOT)) for path in FIXTURES.glob("*.c"))

    results = [
        run(
            "cppcheck",
            [
                "cppcheck",
                "--enable=warning,style,performance,portability",
                "--inconclusive",
                "--xml",
                "--xml-version=2",
                *fixture_files,
            ],
        ),
        run(
            "clang-static-analyzer",
            [
                "clang",
                "--analyze",
                "-std=c11",
                "-Xanalyzer",
                "-analyzer-output=text",
                *fixture_files,
            ],
        ),
        load_semgrep_result(),
        run("codeql", ["codeql", "version", "--format=json"]),
    ]

    output = {
        "fixture_files": fixture_files,
        "results": results,
    }
    output_path = RESULTS / "raw-results.json"
    output_path.write_text(json.dumps(output, indent=2), encoding="utf-8")
    print(output_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
