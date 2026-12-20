#!/usr/bin/env bash
# Run the promptfoo prompt regression suite (M6) and record a passing run.
#
# Usage: scripts/prompt_suite.sh
# Needs: Node.js 22.22+ (npx), Ollama with the models the suite names per stage
# (bench/promptfoo/promptfooconfig.yaml), `uv run forge attack download` and
# the pinned SigmaHQ checkout (scripts/toolchain_smoke.sh). On success it updates
# bench/promptfoo/last-pass.json, which CI compares with the current prompts
# (`forge bench prompts --check`); commit it with any prompt change.
set -euo pipefail

PROMPTFOO_VERSION="0.128.0"   # checked on npm, 2026-12-20
cd "$(dirname "$0")/.."
out=".forge-cache/promptfoo/results.json"
mkdir -p "$(dirname "$out")"

uv sync --locked --quiet
# promptfoo starts this interpreter for the Python prompt, provider and assertion.
PROMPTFOO_PYTHON="$(pwd)/.venv/bin/python"
export PROMPTFOO_PYTHON PYTHONPATH="$(pwd)"
export PROMPTFOO_DISABLE_TELEMETRY=1 PROMPTFOO_DISABLE_UPDATE=1

# --no-cache: promptfoo's own cache is not needed; forge caches model answers itself.
# promptfoo exits non-zero when a case fails, which stops this script before recording.
npx --yes "promptfoo@${PROMPTFOO_VERSION}" eval \
  -c bench/promptfoo/promptfooconfig.yaml --output "$out" --no-cache --no-table
uv run forge bench prompts --record "$out"
