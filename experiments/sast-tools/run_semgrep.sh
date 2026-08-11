#!/bin/sh
set -eu

experiment_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
result_dir="$experiment_dir/results"
config_dir="$result_dir/semgrep-config"

mkdir -p "$config_dir"

export XDG_CONFIG_HOME="$config_dir"
export SEMGREP_LOG_FILE="$result_dir/semgrep.log"
export SEMGREP_SETTINGS_FILE="$result_dir/semgrep-settings.yml"
export SSL_CERT_FILE=/etc/ssl/cert.pem

pysemgrep scan \
  --config "$experiment_dir/rules/semgrep-c.yml" \
  --json-output "$result_dir/semgrep-results.json" \
  --metrics=off \
  --no-git-ignore \
  "$experiment_dir/fixtures"
