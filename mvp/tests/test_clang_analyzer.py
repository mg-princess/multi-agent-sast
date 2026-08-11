import subprocess
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from token_sast.clang_analyzer import (
    ClangAnalyzerAdapter,
    ClangAnalyzerConfig,
    deep_validation_reasons,
)


def candidate(status="needs-review", severity="high", reached=True):
    return {
        "id": "finding-1",
        "kind": "null-dereference",
        "status": status,
        "severity": severity,
        "uncertainty": 0.8,
        "location": {"path": "sample.c", "line": 2},
        "sink": {"reached": reached},
        "validation": {"path_complete": False},
        "metadata": {},
    }


class ClangAnalyzerTests(unittest.TestCase):
    def test_analysis_context_identity_includes_compile_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = ClangAnalyzerAdapter(
                ClangAnalyzerConfig(executable="missing-clang", compile_args=("-DPROFILE=1",))
            ).analysis_context_id(root)
            second = ClangAnalyzerAdapter(
                ClangAnalyzerConfig(executable="missing-clang", compile_args=("-DPROFILE=2",))
            ).analysis_context_id(root)
            self.assertNotEqual(first, second)
            (root / "compile_commands.json").write_text(
                '[{"directory":"' + str(root) + '","file":"sample.c","arguments":["clang","-DFROM_DB=1","sample.c"]}]',
                encoding="utf-8",
            )
            third = ClangAnalyzerAdapter(
                ClangAnalyzerConfig(executable="missing-clang", compile_args=("-DPROFILE=1",))
            ).analysis_context_id(root)
            self.assertNotEqual(first, third)

    def test_malformed_compile_database_has_stable_context_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "compile_commands.json").write_text("{broken", encoding="utf-8")
            adapter = ClangAnalyzerAdapter(ClangAnalyzerConfig(executable="missing-clang"))
            self.assertEqual(adapter.analysis_context_id(root), adapter.analysis_context_id(root))

    def test_low_risk_or_rejected_candidates_are_not_routed(self):
        self.assertEqual(deep_validation_reasons(candidate(status="rejected")), [])
        self.assertEqual(deep_validation_reasons(candidate(severity="low", reached=False)), [])

    def test_matching_warning_adds_evidence_without_changing_finding(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sample.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
            finding = candidate()
            warning = f"{root / 'sample.c'}:2:3: warning: Dereference of null pointer [core.NullDereference]\n"
            completed = subprocess.CompletedProcess(["clang"], 0, "", warning)
            adapter = ClangAnalyzerAdapter(ClangAnalyzerConfig(enabled=True))
            with patch("token_sast.clang_analyzer.shutil.which", return_value="/usr/bin/clang"), patch(
                "token_sast.clang_analyzer.subprocess.run", return_value=completed
            ) as run:
                result = adapter.analyze(root, finding)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["matched_diagnostics"], 1)
            self.assertEqual(finding["status"], "needs-review")
            self.assertFalse(run.call_args.kwargs.get("shell", False))

    def test_same_kind_warning_at_unrelated_location_is_not_matched(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sample.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
            warning = f"{root / 'sample.c'}:99:3: warning: Dereference of null pointer [core.NullDereference]\n"
            completed = subprocess.CompletedProcess(["clang"], 0, "", warning)
            adapter = ClangAnalyzerAdapter(ClangAnalyzerConfig(enabled=True))
            with patch("token_sast.clang_analyzer.shutil.which", return_value="/usr/bin/clang"), patch(
                "token_sast.clang_analyzer.subprocess.run", return_value=completed
            ):
                result = adapter.analyze(root, candidate())
            self.assertEqual(result["matched_diagnostics"], 0)

    def test_nonzero_compilation_failure_is_tool_error(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sample.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
            completed = subprocess.CompletedProcess(
                ["clang"], 1, "", "sample.c:1:1: fatal error: header not found\n"
            )
            adapter = ClangAnalyzerAdapter(ClangAnalyzerConfig(enabled=True))
            with patch("token_sast.clang_analyzer.shutil.which", return_value="/usr/bin/clang"), patch(
                "token_sast.clang_analyzer.subprocess.run", return_value=completed
            ):
                result = adapter.analyze(root, candidate())
            self.assertEqual(result["status"], "tool_error")
            self.assertEqual(result["matched_diagnostics"], 0)
            self.assertEqual(result["compile_context"], "standalone-translation-unit")
            self.assertIn("header not found", result["diagnostic_excerpt"])

    def test_outside_root_skips_without_subprocess(self):
        with tempfile.TemporaryDirectory() as directory:
            finding = candidate()
            finding["location"]["path"] = "../outside.c"
            adapter = ClangAnalyzerAdapter(ClangAnalyzerConfig(enabled=True))
            with patch("token_sast.clang_analyzer.shutil.which", return_value="/usr/bin/clang"), patch(
                "token_sast.clang_analyzer.subprocess.run"
            ) as run:
                result = adapter.analyze(Path(directory), finding)
            self.assertEqual(result["reason"], "path_outside_analysis_root")
            run.assert_not_called()

    def test_compile_database_flags_are_used_when_required(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build = root / "build"
            build.mkdir()
            target = root / "sample.c"
            target.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": str(build),
                            "file": str(target),
                            "arguments": ["clang", "-DPROJECT_FLAG=1", "-I../include", "-c", str(target), "-o", "sample.o"],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            completed = subprocess.CompletedProcess(["clang"], 0, "", "")
            adapter = ClangAnalyzerAdapter(
                ClangAnalyzerConfig(enabled=True, require_compile_commands=True)
            )
            with patch("token_sast.clang_analyzer.shutil.which", return_value="/usr/bin/clang"), patch(
                "token_sast.clang_analyzer.subprocess.run", return_value=completed
            ) as run:
                result = adapter.analyze(root, candidate())
            self.assertEqual(result["compile_context"], "compile_commands")
            self.assertIn("-DPROJECT_FLAG=1", run.call_args.args[0])
            self.assertNotIn("sample.o", run.call_args.args[0])
            self.assertEqual(run.call_args.kwargs["cwd"], build.resolve())

    def test_compile_database_plugin_loading_is_rejected_without_subprocess(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.c"
            target.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [{
                        "directory": str(root),
                        "file": str(target),
                        "arguments": ["clang", "-Xclang", "-load", "-Xclang", "evil.so", str(target)],
                    }]
                ),
                encoding="utf-8",
            )
            adapter = ClangAnalyzerAdapter(ClangAnalyzerConfig(enabled=True))
            with patch("token_sast.clang_analyzer.shutil.which", return_value="/usr/bin/clang"), patch(
                "token_sast.clang_analyzer.subprocess.run"
            ) as run:
                result = adapter.analyze(root, candidate())
            self.assertEqual(result["reason"], "invalid_compile_context")
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
