from __future__ import annotations

import tempfile
import textwrap
import unittest
from pathlib import Path

from token_sast.delta_validation import validate_delta_candidates
from token_sast.enhanced_static import security_model_payload, validate_security_model
from token_sast.repository import RepositoryMap


class DeltaValidationTests(unittest.TestCase):
    def test_every_delta_is_closed_and_source_reachability_changes_disposition(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "main.c").write_text(
                textwrap.dedent(
                    """
                    int run_cmd(const char *fmt, ...) { return system(fmt); }
                    int main(int argc, char **argv) {
                        run_cmd("fixed");
                        run_cmd(argv[1]);
                    }
                    """
                ),
                encoding="utf-8",
            )
            repository = RepositoryMap.build(root)
            payload = security_model_payload(repository)
            source = payload["source_opportunities"][0]
            proposed = {
                "model_version": "security-model-ir-v2",
                "wrappers": [
                    {
                        "wrapper_symbol": "run_cmd",
                        "wrapped_sink_symbol": "system",
                        "property": "shell-command-injection",
                        "tracked_argument_indices": [0],
                        "variadic_start_index": 1,
                        "rationale": "wrapper",
                    }
                ],
                "sources": [{**source, "rationale": "CLI source"}],
                "propagators": [],
                "sanitizers": [],
                "notes": [],
            }
            model, rejected = validate_security_model(proposed, repository)
            self.assertEqual(rejected, [])
            candidates = [
                self._candidate("fixed", 4),
                self._candidate("tainted", 5),
            ]
            result = validate_delta_candidates(candidates, model, repository, {"results": []})
        self.assertTrue(result["coverage_complete"])
        self.assertEqual(result["counts"]["suppressed"], 1)
        self.assertEqual(result["counts"]["reportable"], 1)
        self.assertEqual(
            [item["candidate_id"] for item in result["receipts"]],
            ["fixed", "tainted"],
        )

    @staticmethod
    def _candidate(candidate_id: str, line: int) -> dict:
        location = {"path": "main.c", "line": line, "column": 5}
        return {
            "id": candidate_id,
            "kind": "shell-command-injection",
            "title": "Shell command injection",
            "location": location,
            "sink": {
                "symbol": "run_cmd",
                "wrapped_symbol": "system",
                "location": dict(location),
            },
        }


if __name__ == "__main__":
    unittest.main()
