#!/bin/sh
set -eu

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
temporary_root=$(mktemp -d "${TMPDIR:-/tmp}/token-sast-offline.XXXXXX")
trap 'rm -rf "$temporary_root"' EXIT HUP INT TERM

cd "$project_root"

echo "[1/3] Python test suite"
PYTHONPATH=mvp python3 -m unittest discover -s mvp/tests -v

echo "[2/3] Canonical final-result reproduction (no model call)"
python3 mvp/finalize_userland_results.py \
  --initial-summary experiments/userland/results/three-batch-summary.json \
  --refinement ast-caller-deep-validation=experiments/archive/userland/batch-ddd3637cda8ec0c7-ast-caller-v1/codex-targeted-ast-v2/cold.json \
  --enhanced-summary experiments/userland/results/enhanced-static-replay-v1/summary.json \
  --output-json "$temporary_root/final-findings.json" \
  --output-md "$temporary_root/DETECTION_REPORT.md"
cmp "$temporary_root/final-findings.json" experiments/userland/results/final-findings.json
cmp "$temporary_root/DETECTION_REPORT.md" DETECTION_REPORT.md

echo "[3/3] AI-generated static-rule replay (no model call)"
enhanced_repository="$project_root/userland-master"
if [ ! -d "$enhanced_repository" ]; then
  enhanced_repository="$project_root/../userland-master"
fi
if [ ! -d "$enhanced_repository" ]; then
  echo "Userland checkout not found for enhanced static replay" >&2
  exit 1
fi
python3 mvp/run_enhanced_static.py \
  --analysis-root "$enhanced_repository" \
  --baseline-raw experiments/userland/results/raw-results.json \
  --baseline-semgrep experiments/userland/results/semgrep-results.json \
  --output-dir "$temporary_root/enhanced-static" \
  --security-model experiments/userland/security-model-replay.json
cmp "$temporary_root/enhanced-static/summary.json" \
  experiments/userland/results/enhanced-static-replay-v1/summary.json
cmp "$temporary_root/enhanced-static/validated-security-model.json" \
  experiments/userland/results/enhanced-static-replay-v1/validated-security-model.json
cmp "$temporary_root/enhanced-static/enhanced-findings.json" \
  experiments/userland/results/enhanced-static-replay-v1/enhanced-findings.json
cmp "$temporary_root/enhanced-static/validation-results.json" \
  experiments/userland/results/enhanced-static-replay-v1/validation-results.json
cmp "$temporary_root/enhanced-static/validated-delta-findings.json" \
  experiments/userland/results/enhanced-static-replay-v1/validated-delta-findings.json

echo "offline reproduction completed"
