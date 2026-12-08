#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
source "${repo_root}/scripts/codex/environment.sh"
cd "${repo_root}/vulsdetector-extension/vulsdetector"

for tool in node npm python semgrep cppcheck gcc g++; do
  command -v "${tool}" >/dev/null || { echo "Missing dependency: ${tool}" >&2; exit 1; }
done
# The runner refuses to overwrite evidence, so retain a directory per run.
evidence_dir="${repo_root}/.codex-cloud-evidence/fast-$(date -u +%Y%m%dT%H%M%SZ)-$$"
node scripts/verify_release_candidate.cjs --profile=fast --skip-package \
  --output-dir="${evidence_dir}"
for suite in kaggle_runtime kaggle_session kaggle_integration kaggle_manual_connection \
  report_provider_selection report_panel_host report_client_wiring report_bundle; do
  node "scripts/${suite}_test.cjs"
done
if [[ "${1:-}" == --with-codeql ]]; then
  command -v codeql >/dev/null || { echo 'Missing CodeQL dependency' >&2; exit 1; }
  node scripts/integration_test.cjs
else
  node scripts/integration_test.cjs --skip-codeql
fi
echo 'Cloud checks passed. Live inference and native Windows UI are separate checks.'
