#!/bin/sh
set -eu

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
temporary_root=$(mktemp -d "${TMPDIR:-/tmp}/token-sast-offline.XXXXXX")
trap 'rm -rf "$temporary_root"' EXIT HUP INT TERM

cd "$project_root"

echo "[1/3] Python test suite"
PYTHONPATH=mvp python3 -m unittest discover -s mvp/tests -v

echo "[2/3] Synthetic replay ablation"
python3 mvp/run_orchestration_ablation.py \
  --output-dir "$temporary_root/orchestration-ablation"

echo "[3/3] Existing live-result integrity summary (no model call)"
mkdir -p "$temporary_root/live-result"
cp experiments/userland/results/live-cold-ablation-null-v3/comparison.json \
  experiments/userland/results/live-cold-ablation-null-v3/site-baseline.json \
  experiments/userland/results/live-cold-ablation-null-v3/optimized.json \
  "$temporary_root/live-result/"
python3 mvp/run_userland_live_ablation.py \
  --output-dir "$temporary_root/live-result" \
  --summarize-existing

echo "offline reproduction completed"
