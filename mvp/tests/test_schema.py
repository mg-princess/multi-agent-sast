from __future__ import annotations

import unittest

from token_sast.schema import canonical_kind, finalize_finding, merge_findings, validate_finding


class FindingSchemaTests(unittest.TestCase):
    def test_cppcheck_null_variants_are_canonicalized_conservatively(self) -> None:
        self.assertEqual(canonical_kind("nullPointerOutOfMemory"), "null-dereference")
        self.assertEqual(canonical_kind("ctunullpointer"), "null-dereference")
        self.assertIsNone(canonical_kind("invalidPrintfArgType_sint"))

    def candidate(self, origin: str) -> dict[str, object]:
        return finalize_finding(
            {
                "kind": "double free",
                "severity": "high",
                "confidence": 0.7,
                "location": {"path": "fixtures/a.c", "line": 9, "function": "release"},
                "sink": {
                    "symbol": "free",
                    "reached": True,
                    "location": {"path": "fixtures/a.c", "line": 9, "function": "release"},
                },
                "origins": [origin],
                "evidence": [
                    {
                        "producer": origin,
                        "rule_id": "rule",
                        "message": "candidate",
                        "locations": [{"path": "fixtures/a.c", "line": 9}],
                    }
                ],
            }
        )

    def test_independent_origins_merge_without_changing_identity(self) -> None:
        first = self.candidate("cppcheck")
        second = self.candidate("semgrep-ce")
        second["metadata"]["fixture_assumptions"] = [
            {"text": "synthetic precondition", "producer": "test"}
        ]
        self.assertEqual(first["fingerprint"], second["fingerprint"])
        merged, duplicates = merge_findings([first, second])
        self.assertEqual(duplicates, 1)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["origins"], ["cppcheck", "semgrep-ce"])
        self.assertEqual(
            merged[0]["metadata"]["fixture_assumptions"],
            [{"text": "synthetic precondition", "producer": "test"}],
        )

    def test_runtime_validation_rejects_schema_invalid_status_and_types(self) -> None:
        candidate = self.candidate("cppcheck")
        candidate["status"] = "not-in-schema"
        with self.assertRaises(ValueError):
            validate_finding(candidate)
        candidate = self.candidate("cppcheck")
        candidate["origins"] = "cppcheck"
        with self.assertRaises(ValueError):
            validate_finding(candidate)
        candidate = self.candidate("cppcheck")
        candidate["validation"]["route"] = "yes"
        with self.assertRaises(ValueError):
            validate_finding(candidate)
        candidate = self.candidate("cppcheck")
        candidate["unexpected"] = True
        with self.assertRaises(ValueError):
            validate_finding(candidate)
        candidate = self.candidate("cppcheck")
        candidate["location"] = {"path": 123, "line": True}
        with self.assertRaises(ValueError):
            validate_finding(candidate)


if __name__ == "__main__":
    unittest.main()
