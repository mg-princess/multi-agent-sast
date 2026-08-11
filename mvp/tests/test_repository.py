from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from token_sast.repository import RepositoryMap
from token_sast.schema import finalize_finding


class RepositoryMapTests(unittest.TestCase):
    def test_repository_id_is_independent_of_checkout_path(self) -> None:
        with tempfile.TemporaryDirectory() as first_name, tempfile.TemporaryDirectory() as second_name:
            first = Path(first_name)
            second = Path(second_name)
            content = "void f(const char *input) { system(input); }\n"
            (first / "same.c").write_text(content, encoding="utf-8")
            (second / "same.c").write_text(content, encoding="utf-8")
            self.assertEqual(RepositoryMap.build(first).repository_id, RepositoryMap.build(second).repository_id)

    def test_sink_function_is_mapped_from_sink_location(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "flow.c").write_text(
                "void source(void) { }\nvoid sink(void) { system(0); }\n",
                encoding="utf-8",
            )
            finding = finalize_finding(
                {
                    "kind": "shell-command-injection",
                    "location": {"path": "flow.c", "line": 1},
                    "sink": {
                        "symbol": "system",
                        "reached": True,
                        "location": {"path": "flow.c", "line": 2},
                    },
                }
            )
            attached = RepositoryMap.build(root).attach_functions([finding])[0]
            self.assertEqual(attached["location"]["function"], "source")
            self.assertEqual(attached["sink"]["location"]["function"], "sink")


if __name__ == "__main__":
    unittest.main()
