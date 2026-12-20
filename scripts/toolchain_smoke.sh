#!/usr/bin/env bash
# Convert a fixed sample of SigmaHQ rules with sigma-cli to prove the toolchain works.
#
# Usage: scripts/toolchain_smoke.sh [SIGMAHQ_DIR]
#   SIGMAHQ_DIR  An existing SigmaHQ/sigma checkout. If omitted, the repository is
#                shallow-cloned at the pinned commit into vendor/sigma (git-ignored).
#
# The pinned commit makes the result reproducible; bump it deliberately and record
# the change in CHANGELOG.md. Requires `uv sync` (toolchain dependency group) and, for the
# KQL conversion, `uv sync --project toolchains/kusto --locked` (ADR 0020).
set -euo pipefail

SIGMAHQ_COMMIT="9688134317a26242bf6e3a1a047e2a4451fcd648"  # SigmaHQ/sigma main, 2026-12-02
SIGMA_DIR="${1:-vendor/sigma}"

if [[ ! -d "${SIGMA_DIR}/rules" ]]; then
  mkdir -p "${SIGMA_DIR}"
  git -C "${SIGMA_DIR}" init -q
  git -C "${SIGMA_DIR}" fetch -q --depth 1 https://github.com/SigmaHQ/sigma.git "${SIGMAHQ_COMMIT}"
  git -C "${SIGMA_DIR}" checkout -q FETCH_HEAD
fi

rules="${SIGMA_DIR}/rules"
convert() {
  echo "::group::sigma convert $*"
  uv run --frozen sigma convert "$@"
  echo "::endgroup::"
}

convert -t splunk -p splunk_windows "${rules}/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml"
convert -t splunk -p splunk_windows "${rules}/windows/process_creation/proc_creation_win_7zip_password_compression.yml"
convert -t splunk --without-pipeline "${rules}/cloud/aws/cloudtrail/aws_cloudtrail_bucket_block_public_access_weakened.yml"
convert -t lucene -p ecs_windows "${rules}/windows/process_creation/proc_creation_win_7zip_password_compression.yml"
convert -t sqlite --without-pipeline "${rules}/windows/process_creation/proc_creation_win_7zip_password_compression.yml"
echo "::group::forge convert (SPL, Lucene, ES|QL, KQL)"
uv run --frozen forge convert "${rules}/windows/process_creation/proc_creation_win_7zip_password_compression.yml"
echo "::endgroup::"
echo "toolchain smoke test passed"
