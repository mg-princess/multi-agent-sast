from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from token_sast.hybrid_routing import (
    route_candidates,
    security_model_to_repository_specification,
)


def finding(
    candidate_id: str,
    kind: str,
    path: str,
    line: int,
    *,
    sink: str,
    first: str,
    tracked: str,
) -> dict:
    return {
        "id": candidate_id,
        "kind": kind,
        "title": kind,
        "severity": "high",
        "confidence": 0.6,
        "location": {"path": path, "line": line, "function": "main"},
        "sink": {"symbol": sink, "reached": True},
        "metadata": {
            "tracked_value": tracked,
            "call_arguments": {"first": first, "second": tracked},
        },
    }


class HybridRoutingTests(unittest.TestCase):
    def test_static_format_and_bounds_guard_close_without_multi(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "sample.c").write_text(
                """
char Usage[] = "usage" "\\n";
int main(void) {
  char target[16];
  int n = 20;
  if (n >= (int)sizeof(target)) { return 1; }
  strcpy(target, input);
  printf(Usage);
}
""",
                encoding="utf-8",
            )
            candidates = [
                finding(
                    "SAST-COPY",
                    "unbounded-copy",
                    "sample.c",
                    7,
                    sink="strcpy",
                    first="target",
                    tracked="input",
                ),
                finding(
                    "SAST-FORMAT",
                    "uncontrolled-format-string",
                    "sample.c",
                    8,
                    sink="printf",
                    first="Usage",
                    tracked="Usage",
                ),
            ]
            result = route_candidates(candidates, root)
        self.assertEqual(result["deterministically_closed"], 2)
        self.assertEqual(result["multi_agent_escalations"], 0)
        self.assertTrue(
            all(item["disposition"] == "drop" for item in result["decisions"])
        )

    def test_unsupported_property_and_unresolved_copy_escalate(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "sample.c").write_text(
                "int main(void) { strcpy(target, input); return *ptr; }\n",
                encoding="utf-8",
            )
            candidates = [
                finding(
                    "SAST-COPY",
                    "unbounded-copy",
                    "sample.c",
                    1,
                    sink="strcpy",
                    first="target",
                    tracked="input",
                ),
                finding(
                    "SAST-NULL",
                    "null-dereference",
                    "sample.c",
                    1,
                    sink="dereference",
                    first="ptr",
                    tracked="ptr",
                ),
            ]
            result = route_candidates(candidates, root)
        self.assertEqual(result["multi_agent_escalations"], 2)
        reasons = {item["reason"] for item in result["decisions"]}
        self.assertIn("unsupported-security-model-property", reasons)
        self.assertIn("unresolved-high-risk-candidate", reasons)

    def test_suppressed_delta_receipt_closes_before_multi(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            (root / "sample.c").write_text(
                'int main(void) { return run_cmd("fixed"); }\n',
                encoding="utf-8",
            )
            candidate = finding(
                "SAST-DELTA",
                "shell-command-injection",
                "sample.c",
                1,
                sink="run_cmd",
                first='"fixed"',
                tracked='"fixed"',
            )
            result = route_candidates(
                [candidate],
                root,
                delta_validation={
                    "receipts": [
                        {
                            "candidate_id": "SAST-DELTA",
                            "disposition": "suppressed",
                            "confidence": 0.9,
                            "counterevidence_or_proof_gap": "No external source reaches the argument.",
                        }
                    ]
                },
            )
        self.assertEqual(result["deterministically_closed"], 1)
        self.assertEqual(result["multi_agent_escalations"], 0)
        self.assertEqual(result["decisions"][0]["reason"], "delta-validation-suppressed")

    def test_security_model_adapter_preserves_verified_contracts(self) -> None:
        model = {
            "model_version": "v2",
            "wrappers": [
                {
                    "wrapper_symbol": "run_cmd",
                    "wrapped_sink_symbol": "system",
                    "property": "shell-command-injection",
                    "tracked_argument_indices": [],
                    "variadic_start_index": 0,
                }
            ],
            "sources": [
                {
                    "parameter_name": "argv",
                    "property": "shell-command-injection",
                }
            ],
            "sanitizers": [],
        }
        candidate = finding(
            "SAST-SHELL",
            "shell-command-injection",
            "sample.c",
            1,
            sink="run_cmd",
            first="fmt",
            tracked="fmt",
        )
        result = security_model_to_repository_specification(model, [candidate])
        self.assertTrue(result["model_version"].startswith("security-model-adapter"))
        self.assertEqual(result["wrapper_sinks"][0]["wrapper_symbol"], "run_cmd")
        self.assertEqual(result["sources"][0]["symbol_pattern"], "argv")


if __name__ == "__main__":
    unittest.main()
