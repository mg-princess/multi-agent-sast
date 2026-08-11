import os
import subprocess
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]


class SmokeCLITests(unittest.TestCase):
    def test_live_smoke_without_key_stops_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            for backend, variable in (("openai", "OPENAI_API_KEY"), ("gemini", "GEMINI_API_KEY")):
                output = Path(directory) / f"{backend}.json"
                environment = os.environ.copy()
                environment.pop(variable, None)
                process = subprocess.run(
                    [
                        "python3",
                        "mvp/run_mvp.py",
                        "--agent-backend",
                        backend,
                        "--smoke",
                        "--output",
                        str(output),
                    ],
                    cwd=PROJECT_ROOT,
                    env=environment,
                    check=False,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self.assertNotEqual(process.returncode, 0)
                self.assertFalse(output.exists())
                self.assertIn("no API request was sent", process.stderr)

    def test_live_smoke_rejects_existing_cache_or_output_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "existing.json"
            output.write_text("{}\n", encoding="utf-8")
            environment = os.environ.copy()
            environment["OPENAI_API_KEY"] = "not-sent"
            process = subprocess.run(
                [
                    "python3", "mvp/run_mvp.py", "--agent-backend", "openai",
                    "--smoke", "--output", str(output),
                ],
                cwd=PROJECT_ROOT,
                env=environment,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertNotEqual(process.returncode, 0)
            self.assertIn("fresh output path", process.stderr)
            self.assertEqual(output.read_text(encoding="utf-8"), "{}\n")

    def test_codex_cli_smoke_missing_executable_stops_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "codex-cli.json"
            process = subprocess.run(
                [
                    "python3",
                    "mvp/run_mvp.py",
                    "--agent-backend",
                    "codex-cli",
                    "--codex-executable",
                    str(Path(directory) / "missing-codex"),
                    "--smoke",
                    "--output",
                    str(output),
                ],
                cwd=PROJECT_ROOT,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertNotEqual(process.returncode, 0)
            self.assertFalse(output.exists())
            self.assertIn("no Codex role session was sent", process.stderr)


if __name__ == "__main__":
    unittest.main()
