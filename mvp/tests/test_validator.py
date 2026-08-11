from __future__ import annotations

import unittest

from token_sast.schema import finalize_finding
from token_sast.validator import DeterministicFixtureValidator


class ValidatorTests(unittest.TestCase):
    def test_external_does_not_mean_attacker_controlled(self) -> None:
        finding = finalize_finding(
            {
                "kind": "shell-command-injection",
                "severity": "high",
                "confidence": 0.7,
                "location": {"path": "fixtures/a.c", "line": 5, "function": "run"},
                "source": {"symbol": "input", "external": True, "attacker_controlled": False},
                "sink": {
                    "symbol": "system",
                    "reached": True,
                    "location": {"path": "fixtures/a.c", "line": 5},
                },
                "origins": ["ai-candidate"],
            }
        )
        result = DeterministicFixtureValidator().validate(finding, {"barriers": []})
        self.assertEqual(result["status"], "needs-review")


if __name__ == "__main__":
    unittest.main()
