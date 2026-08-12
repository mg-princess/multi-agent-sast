#!/bin/sh
set -eu

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
run_label=$(date -u +%Y%m%dT%H%M%SZ)
output_dir=${1:-"$project_root/experiments/userland/results/live-cold-ablation-$run_label"}

cd "$project_root"

if ! codex login status; then
  echo "Codex CLI ChatGPT login is required. Run: codex login" >&2
  exit 1
fi

if [ -e "$output_dir" ]; then
  echo "Refusing to reuse an existing output path: $output_dir" >&2
  exit 1
fi

echo "This starts two fresh-cache live model runs and may take several minutes."
echo "Output: $output_dir"

python3 mvp/run_userland_live_ablation.py \
  --output-dir "$output_dir" \
  --model gpt-5.6-luna
