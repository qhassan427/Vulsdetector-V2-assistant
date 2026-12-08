#!/usr/bin/env bash
# Source this file from any directory before development commands.
_vuls_cloud_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
export PATH="${_vuls_cloud_root}/.codex-cloud-evidence/cppcheck/bin:${_vuls_cloud_root}/.codex-cloud-evidence/bin:${_vuls_cloud_root}/.venv-cloud/bin:${_vuls_cloud_root}/codeql:${PATH}"
export SEMGREP_SEND_METRICS=off
export SEMGREP_ENABLE_VERSION_CHECK=0
# Cloud home directories may be read-only; keep tool state in ignored storage.
export SEMGREP_SETTINGS_FILE="${_vuls_cloud_root}/.codex-cloud-evidence/semgrep/settings.yml"
export SEMGREP_LOG_FILE="${_vuls_cloud_root}/.codex-cloud-evidence/semgrep/semgrep.log"
export SEMGREP_VERSION_CACHE_PATH="${_vuls_cloud_root}/.codex-cloud-evidence/semgrep/version"
export VULSDETECTOR_RESULTS_DIR="${_vuls_cloud_root}/.codex-cloud-evidence/results"
export npm_config_cache="${_vuls_cloud_root}/.codex-cloud-evidence/npm-cache"
mkdir -p "${_vuls_cloud_root}/.codex-cloud-evidence/semgrep"
unset _vuls_cloud_root
