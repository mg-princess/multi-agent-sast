from __future__ import annotations

import tempfile
import textwrap
import unittest
from pathlib import Path

from token_sast.batch_selection import score_batches, select_diverse_batches
from token_sast.graph import RepositoryGraph, SemanticBatchBuilder
from token_sast.local_tools import semgrep_environment
from token_sast.repository import RepositoryMap
from token_sast.schema import finalize_finding


class BatchSelectionTests(unittest.TestCase):
    def test_zero_evidence_batch_cannot_displace_evidenced_batch(self) -> None:
        batches = [
            {
                "batch_id": "zero",
                "property": "out-of-bounds-write",
                "base_score": 100.0,
                "tool_candidate_count": 0,
                "function_ids": ["zero"],
                "entry_point": {"path": "zero/main.c"},
            },
            {
                "batch_id": "copy",
                "property": "unbounded-copy",
                "base_score": 50.0,
                "tool_candidate_count": 1,
                "function_ids": ["copy"],
                "entry_point": {"path": "copy/main.c"},
            },
            {
                "batch_id": "format",
                "property": "uncontrolled-format-string",
                "base_score": 40.0,
                "tool_candidate_count": 1,
                "function_ids": ["format"],
                "entry_point": {"path": "format/main.c"},
            },
        ]
        selected = select_diverse_batches(batches, count=2)
        self.assertEqual({item["batch_id"] for item in selected}, {"copy", "format"})

    def test_selection_is_stable_and_prefers_property_diversity(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "flows.c").write_text(
                textwrap.dedent(
                    """
                    void shell_sink(char *v) { system(v); }
                    void copy_sink(char *d, char *s) { strcpy(d, s); }
                    int main(int argc, char **argv) { shell_sink(argv[0]); return argc; }
                    void exported(char *d, char *s) { copy_sink(d, s); }
                    """
                ),
                encoding="utf-8",
            )
            repository_map = RepositoryMap.build(root)
            graph = RepositoryGraph.from_repository_map(repository_map)
            findings = [
                finalize_finding(
                    {
                        "kind": "shell-command-injection",
                        "severity": "high",
                        "confidence": 0.7,
                        "location": {"path": "flows.c", "line": 2},
                        "origins": ["semgrep-ce"],
                    }
                ),
                finalize_finding(
                    {
                        "kind": "unbounded-copy",
                        "severity": "high",
                        "confidence": 0.7,
                        "location": {"path": "flows.c", "line": 3},
                        "origins": ["cppcheck"],
                    }
                ),
            ]
            graph.add_critical_operations_from_findings(findings)
            scored = score_batches(
                graph, SemanticBatchBuilder(graph).build_catalog(), findings
            )
            first = select_diverse_batches(scored, count=2)
            second = select_diverse_batches(scored, count=2)
            self.assertEqual(first, second)
            self.assertEqual({item["property"] for item in first}, {
                "shell-command-injection",
                "unbounded-copy",
            })

    def test_semgrep_environment_isolated_from_user_home(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            state = Path(directory_name)
            environment = semgrep_environment(state)
            self.assertTrue(environment["SEMGREP_LOG_FILE"].startswith(str(state)))
            self.assertTrue(environment["SEMGREP_SETTINGS_FILE"].startswith(str(state)))
            self.assertTrue(environment["SEMGREP_VERSION_CACHE_PATH"].startswith(str(state)))
            self.assertEqual(environment["SEMGREP_SEND_METRICS"], "off")
            self.assertTrue(Path(environment["SSL_CERT_FILE"]).is_file())


if __name__ == "__main__":
    unittest.main()
