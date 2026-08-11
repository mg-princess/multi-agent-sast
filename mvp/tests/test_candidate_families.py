from __future__ import annotations

import unittest

from token_sast.candidate_families import coalesce_selected_candidate_families
from token_sast.schema import finalize_finding


def _finding(line: int, function: str, confidence: float) -> dict:
    return finalize_finding(
        {
            "kind": "null-dereference",
            "confidence": confidence,
            "location": {
                "path": "sample.c",
                "line": line,
                "function": function,
            },
            "sink": {
                "symbol": "pointer-dereference",
                "reached": True,
                "location": {
                    "path": "sample.c",
                    "line": line,
                    "function": function,
                },
            },
            "origins": ["cppcheck"],
            "evidence": [
                {
                    "producer": "cppcheck",
                    "rule_id": "nullPointerOutOfMemory",
                    "message": "If allocation fails, possible null dereference: params",
                    "locations": [{"path": "sample.c", "line": line}],
                }
            ],
            "required_conditions": ["the pointer remains null on the dereference path"],
        }
    )


class CandidateFamilyTests(unittest.TestCase):
    def test_same_cppcheck_root_cause_uses_highest_confidence_representative(self) -> None:
        first = _finding(10, "first", 0.72)
        strongest = _finding(12, "first", 0.9)
        other_function = _finding(20, "second", 0.72)
        representatives, coalesced = coalesce_selected_candidate_families(
            [first, strongest, other_function]
        )
        self.assertEqual(len(representatives), 2)
        representative = next(
            item for item in representatives if item["location"]["function"] == "first"
        )
        self.assertEqual(representative["id"], strongest["id"])
        family = representative["metadata"]["candidate_family"]
        self.assertEqual(family["member_count"], 2)
        self.assertEqual(
            {item["finding_id"] for item in family["members"]},
            {first["id"], strongest["id"]},
        )
        self.assertEqual(len(coalesced), 1)
        self.assertEqual(
            coalesced[0]["metadata"]["coalesced_into"]["representative_id"],
            strongest["id"],
        )


if __name__ == "__main__":
    unittest.main()
