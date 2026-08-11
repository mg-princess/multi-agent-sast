"""Reproducible local C/C++ candidate-tool execution."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


def semgrep_environment(state_dir: Path) -> dict[str, str]:
    """Isolate Semgrep from the user home and disable network telemetry."""

    state_dir.mkdir(parents=True, exist_ok=True)
    config_dir = state_dir / "config"
    config_dir.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment.update(
        {
            "XDG_CONFIG_HOME": str(config_dir),
            "SEMGREP_LOG_FILE": str(state_dir / "semgrep.log"),
            "SEMGREP_SETTINGS_FILE": str(state_dir / "settings.yml"),
            "SEMGREP_VERSION_CACHE_PATH": str(state_dir / "version-cache.json"),
            "SEMGREP_SEND_METRICS": "off",
        }
    )
    for certificate in (
        Path("/etc/ssl/cert.pem"),
        Path("/opt/homebrew/etc/ca-certificates/cert.pem"),
    ):
        if certificate.is_file():
            environment["SSL_CERT_FILE"] = str(certificate)
            break
    return environment


def run_cppcheck(
    analysis_root: Path,
    *,
    build_dir: Path,
    timeout_seconds: float = 900.0,
    jobs: int = 4,
) -> dict[str, Any]:
    executable = shutil.which("cppcheck")
    if executable is None:
        return {"tool": "cppcheck", "status": "unavailable", "stderr": ""}
    build_dir.mkdir(parents=True, exist_ok=True)
    command = [
        executable,
        "--quiet",
        "--enable=warning,performance,portability",
        "--inconclusive",
        "--check-level=normal",
        "--xml",
        "--xml-version=2",
        f"--cppcheck-build-dir={build_dir}",
        f"-j{max(1, jobs)}",
        ".",
    ]
    result = _run(command, cwd=analysis_root, timeout_seconds=timeout_seconds)
    xml_valid = False
    if result["stderr"].strip():
        try:
            ET.fromstring(result["stderr"])
            xml_valid = True
        except ET.ParseError:
            pass
    result.update(
        {
            "tool": "cppcheck",
            "status": "completed" if result["exit_code"] == 0 and xml_valid else "failed",
            "xml_valid": xml_valid,
            "version": _simple_version([executable, "--version"]),
        }
    )
    return result


def run_semgrep(
    analysis_root: Path,
    *,
    rules_path: Path,
    result_path: Path,
    state_dir: Path,
    timeout_seconds: float = 900.0,
    jobs: int = 4,
) -> tuple[dict[str, Any], dict[str, Any]]:
    # The Homebrew `semgrep` launcher initializes a native telemetry client
    # before local scanning and fails to discover macOS trust anchors in this
    # environment. pysemgrep uses the same CE engine while respecting the
    # isolated local state paths above.
    executable = shutil.which("pysemgrep")
    if executable is None:
        return (
            {"tool": "semgrep-ce", "status": "unavailable"},
            {"version": None, "results": [], "errors": [{"message": "pysemgrep unavailable"}]},
        )
    result_path.parent.mkdir(parents=True, exist_ok=True)
    command = [
        executable,
        "scan",
        "--config",
        str(rules_path.resolve()),
        "--json-output",
        str(result_path.resolve()),
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--jobs",
        str(max(1, jobs)),
        ".",
    ]
    result = _run(
        command,
        cwd=analysis_root,
        timeout_seconds=timeout_seconds,
        environment=semgrep_environment(state_dir),
    )
    payload: dict[str, Any]
    try:
        payload = json.loads(result_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        payload = {
            "version": None,
            "results": [],
            "errors": [{"message": "Semgrep did not produce valid JSON"}],
        }
    result.update(
        {
            "tool": "semgrep-ce",
            "status": (
                "completed-partial"
                if result["exit_code"] == 0
                and isinstance(payload.get("results"), list)
                and payload.get("errors")
                else "completed"
                if result["exit_code"] == 0 and isinstance(payload.get("results"), list)
                else "failed"
            ),
            "version": payload.get("version"),
            "finding_count": len(payload.get("results", [])),
            "error_count": len(payload.get("errors", [])),
            "environment_policy": {
                "network_registry_rules": False,
                "metrics": "off",
                "isolated_state": True,
                "certificate_file": semgrep_environment(state_dir).get("SSL_CERT_FILE"),
            },
        }
    )
    return result, payload


def _run(
    command: list[str],
    *,
    cwd: Path,
    timeout_seconds: float,
    environment: dict[str, str] | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        process = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            check=False,
            env=environment,
            text=True,
            timeout=timeout_seconds,
        )
        return {
            "exit_code": process.returncode,
            "elapsed_seconds": round(time.perf_counter() - started, 4),
            "command": command,
            "stdout": process.stdout or "",
            "stderr": process.stderr or "",
        }
    except subprocess.TimeoutExpired as error:
        return {
            "exit_code": None,
            "elapsed_seconds": round(time.perf_counter() - started, 4),
            "command": command,
            "stdout": error.stdout or "",
            "stderr": error.stderr or "",
            "timeout": True,
        }


def _simple_version(command: list[str]) -> str | None:
    try:
        process = subprocess.run(
            command,
            capture_output=True,
            check=False,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    value = (process.stdout or process.stderr).strip()
    return value or None
