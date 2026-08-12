from __future__ import annotations

import tempfile
import textwrap
import unittest
from pathlib import Path

from token_sast.enhanced_static import (
    compile_semgrep_rules,
    security_model_payload,
    validate_security_model,
)
from token_sast.normalizers import normalize_semgrep
from token_sast.repository import RepositoryMap


class EnhancedStaticTests(unittest.TestCase):
    def _repository(self, root: Path) -> RepositoryMap:
        (root / "wrapper.c").write_text(
            textwrap.dedent(
                """
                int run_cmd(const char *fmt, ...)
                {
                    va_list ap;
                    char *cmd;
                    va_start(ap, fmt);
                    cmd = vsprintf_dup(fmt, ap);
                    va_end(ap);
                    return system(cmd);
                }

                int main(int argc, char **argv)
                {
                    return run_cmd("echo %s", argv[1]);
                }
                """
            ),
            encoding="utf-8",
        )
        return RepositoryMap.build(root)

    def test_model_is_verified_by_local_parameter_flow_and_compiled(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repository = self._repository(Path(directory))
            source = security_model_payload(repository)["source_opportunities"][0]
            proposed = {
                "model_version": "security-model-ir-v2",
                "wrappers": [
                    {
                        "wrapper_symbol": "run_cmd",
                        "wrapped_sink_symbol": "system",
                        "property": "shell-command-injection",
                        "tracked_argument_indices": [7],
                        "variadic_start_index": None,
                        "rationale": "proposal is independently checked",
                    }
                ],
                "sources": [{**source, "rationale": "CLI input"}],
                "propagators": [],
                "sanitizers": [],
                "notes": [],
            }
            validated, rejected = validate_security_model(proposed, repository)
            rules = compile_semgrep_rules(validated)
        self.assertEqual(rejected, [])
        self.assertEqual(validated["model_version"], "security-model-ir-v2")
        self.assertEqual(len(validated["sources"]), 1)
        wrapper = validated["wrappers"][0]
        self.assertEqual(wrapper["tracked_argument_indices"], [0])
        self.assertEqual(wrapper["variadic_start_index"], 1)
        self.assertEqual(wrapper["argument_authority"], "deterministic-wrapper-flow")
        self.assertEqual(rules["rules"][0]["patterns"], [{"pattern": "run_cmd(...)"}])
        self.assertTrue(
            rules["rules"][0]["metadata"]["ai_generated_static_rule"]
        )
        self.assertEqual(
            rules["rules"][0]["metadata"]["canonical_rule_id"],
            rules["rules"][0]["id"],
        )
        self.assertEqual(len(rules["rules"]), 2)
        self.assertEqual(rules["rules"][1]["mode"], "taint")
        self.assertEqual(rules["rules"][1]["pattern-sources"], [{"pattern": "argv[$INDEX]"}])

    def test_invented_wrapper_is_rejected_before_rule_compilation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repository = self._repository(Path(directory))
            proposed = {
                "model_version": "security-model-ir-v1",
                "wrappers": [
                    {
                        "wrapper_symbol": "invented_exec",
                        "wrapped_sink_symbol": "system",
                        "property": "shell-command-injection",
                        "tracked_argument_indices": [0],
                        "variadic_start_index": None,
                        "rationale": "invented",
                    }
                ],
                "notes": [],
            }
            validated, rejected = validate_security_model(proposed, repository)
        self.assertEqual(validated["wrappers"], [])
        self.assertEqual(rejected[0]["reason"], "not-a-deterministic-wrapper-opportunity")

    def test_model_payload_discloses_only_compact_wrapper_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repository = self._repository(Path(directory))
            payload = security_model_payload(repository)
        opportunity = next(
            item
            for item in payload["wrapper_opportunities"]
            if item["wrapper_symbol"] == "run_cmd"
        )
        self.assertEqual(opportunity["wrapped_sink_symbol"], "system")
        self.assertEqual(opportunity["caller_symbols"], ["main"])
        self.assertNotIn("body", opportunity["definitions"][0])

    def test_generated_semgrep_result_has_distinct_static_rule_origin(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "main.c").write_text(
                'int main(void) { return run_cmd("fixed"); }\n', encoding="utf-8"
            )
            payload = {
                "results": [
                    {
                        "check_id": "ai-model-run-cmd-1234.sast-lab.shell-command",
                        "path": str(root / "main.c"),
                        "start": {"line": 1, "col": 25},
                        "end": {"line": 1, "col": 41},
                        "extra": {
                            "message": "generated",
                            "severity": "WARNING",
                            "metadata": {
                                "ai_generated_static_rule": True,
                                "canonical_rule_id": "ai-model-run-cmd-1234.sast-lab.shell-command",
                                "security_model_version": "security-model-ir-v1",
                                "wrapper_symbol": "run_cmd",
                                "wrapped_sink_symbol": "system",
                                "tracked_argument_indices": [0],
                                "variadic_start_index": 1,
                                "argument_authority": "deterministic-wrapper-flow",
                            },
                        },
                    }
                ]
            }
            findings, filtered = normalize_semgrep(payload, root)
        self.assertEqual(filtered, 0)
        self.assertEqual(findings[0]["origins"], ["ai-generated-static-rule"])
        self.assertEqual(
            findings[0]["evidence"][0]["rule_id"],
            "ai-model-run-cmd-1234.sast-lab.shell-command",
        )
        self.assertEqual(findings[0]["sink"]["symbol"], "run_cmd")
        self.assertEqual(findings[0]["sink"]["wrapped_symbol"], "system")


if __name__ == "__main__":
    unittest.main()
