from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from token_sast.normalizers import normalize_semgrep, semgrep_successful_paths


class SemgrepNormalizationTests(unittest.TestCase):
    def _result(self, line: int, rule: str) -> dict:
        return {
            "check_id": f"sast-lab.{rule}",
            "path": "sample.c",
            "start": {"line": line, "col": 5},
            "end": {"line": line, "col": 30},
            "extra": {"message": rule, "severity": "ERROR"},
        }

    def test_literal_printf_is_filtered_but_variable_format_is_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "sample.c").write_text(
                'void f(char *fmt) {\n  printf("fixed\\n");\n  printf(fmt);\n}\n',
                encoding="utf-8",
            )
            findings, filtered = normalize_semgrep(
                {
                    "results": [
                        self._result(2, "uncontrolled-format-string"),
                        self._result(3, "uncontrolled-format-string"),
                    ]
                },
                root,
            )
            self.assertEqual(filtered, 1)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["metadata"]["tracked_value"], "fmt")

    def test_strcpy_source_argument_becomes_tracked_value(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "sample.c").write_text(
                "void f(char *src) { char dst[8]; strcpy(dst, src); }\n",
                encoding="utf-8",
            )
            findings, filtered = normalize_semgrep(
                {"results": [self._result(1, "unbounded-strcpy")]}, root
            )
            self.assertEqual(filtered, 0)
            self.assertEqual(findings[0]["metadata"]["tracked_value"], "src")
            self.assertEqual(findings[0]["metadata"]["call_arguments"]["first"], "dst")

    def test_relocated_absolute_result_recovers_existing_relative_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            fixtures = root / "fixtures"
            fixtures.mkdir()
            (fixtures / "sample.c").write_text(
                "void f(char *src) { char dst[8]; strcpy(dst, src); }\n",
                encoding="utf-8",
            )
            result = self._result(1, "unbounded-strcpy")
            result["path"] = "/old/workspace/fixtures/sample.c"
            findings, filtered = normalize_semgrep({"results": [result]}, root)
            self.assertEqual(filtered, 0)
            self.assertEqual(findings[0]["location"]["path"], "fixtures/sample.c")
            self.assertEqual(findings[0]["metadata"]["tracked_value"], "src")

    def test_successful_paths_exclude_scanner_errors(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "ok.c").write_text("void ok(void) {}\n", encoding="utf-8")
            (root / "partial.c").write_text("void partial(void) {}\n", encoding="utf-8")
            artifact = root / "semgrep.json"
            artifact.write_text(
                json.dumps(
                    {
                        "results": [],
                        "paths": {
                            "scanned": [str(root / "ok.c"), str(root / "partial.c")]
                        },
                        "errors": [
                            {"path": "partial.c", "type": "PartialParsing"}
                        ],
                        "skipped_rules": [],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                semgrep_successful_paths(artifact, root), frozenset({"ok.c"})
            )


if __name__ == "__main__":
    unittest.main()
