#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"

if [[ "$(uname -s)" != Linux ]]; then
  echo 'This setup targets the Linux Cloud environment.' >&2
  exit 1
fi
if ! command -v node >/dev/null || ! command -v npm >/dev/null; then
  echo 'Select Node.js 24 in the Cloud runtime before running setup.' >&2
  exit 1
fi
if [[ "$(node -p 'process.versions.node.split(".")[0]')" != 24 ]]; then
  echo 'The verified local baseline uses Node.js 24; select that runtime.' >&2
  exit 1
fi

if [[ "$(id -u)" == 0 ]] || command -v sudo >/dev/null; then
  privilege=()
  if [[ "$(id -u)" != 0 ]]; then privilege=(sudo); fi
  "${privilege[@]}" apt-get update -qq
  "${privilege[@]}" apt-get install -y --no-install-recommends \
    python3 python3-venv python3-pip build-essential cmake ninja-build \
    git curl ca-certificates
else
  # Debian Cloud containers can be unprivileged and have no sudo. Download
  # authenticated packages into an isolated APT cache, then extract locally.
  source /etc/os-release
  [[ "${ID}" == debian ]] || { echo 'Local setup requires Debian or sudo.' >&2; exit 1; }
  for tool in python3 gcc g++ make git curl dpkg-deb; do
    command -v "${tool}" >/dev/null || { echo "Missing base tool: ${tool}" >&2; exit 1; }
  done
  apt_root="${repo_root}/.codex-cloud-evidence/apt"
  mkdir -p "${apt_root}/lists/partial" "${apt_root}/archives/partial" "${apt_root}/empty"
  cat > "${apt_root}/sources.list" <<EOF
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian ${VERSION_CODENAME} main
EOF
  cat > "${apt_root}/config" <<EOF
Dir::Etc::parts "${apt_root}/empty";
Dir::Etc::main "${apt_root}/empty/config";
Dir::Etc::sourcelist "${apt_root}/sources.list";
Dir::Etc::sourceparts "${apt_root}/empty";
Dir::State::lists "${apt_root}/lists";
Dir::Cache::archives "${apt_root}/archives";
APT::Get::List-Cleanup "false";
EOF
  APT_CONFIG="${apt_root}/config" /usr/bin/apt-get update -qq
  # No dpkg transaction occurs: only download verified packages.
  APT_CONFIG="${apt_root}/config" /usr/bin/apt-get -o Debug::NoLocking=true \
    install --download-only -y --no-install-recommends cmake ninja-build
  sysroot="${repo_root}/.codex-cloud-evidence/sysroot"
  mkdir -p "${sysroot}" "${repo_root}/.codex-cloud-evidence/bin"
  for package in "${apt_root}"/archives/*.deb; do
    dpkg-deb -x "${package}" "${sysroot}"
  done
  for tool in cmake ninja; do
    cat > "${repo_root}/.codex-cloud-evidence/bin/${tool}" <<EOF
#!/usr/bin/env bash
export LD_LIBRARY_PATH="${sysroot}/usr/lib/$(gcc -dumpmachine)\${LD_LIBRARY_PATH:+:\${LD_LIBRARY_PATH}}"
exec "${sysroot}/usr/bin/${tool}" "\$@"
EOF
    chmod +x "${repo_root}/.codex-cloud-evidence/bin/${tool}"
  done
fi
python3 -m venv "${repo_root}/.venv-cloud"
source "${repo_root}/scripts/codex/environment.sh"
python -m pip install --disable-pip-version-check 'semgrep==1.168.0'
# Debian 2.17.1 omits CWE metadata from SARIF, so use a compatible pinned CLI.
cppcheck_commit=502c802a69c78f3d8cfd9973aa2108ae169c73b5
cppcheck_source="${repo_root}/.codex-cloud-evidence/cppcheck-source"
cppcheck_prefix="${repo_root}/.codex-cloud-evidence/cppcheck"
if [[ ! -d "${cppcheck_source}/.git" ]]; then
  git clone --depth 1 --branch 2.20.0 https://github.com/danmar/cppcheck.git "${cppcheck_source}"
fi
[[ "$(git -C "${cppcheck_source}" rev-parse HEAD)" == "${cppcheck_commit}" ]] || {
  echo 'Cppcheck source revision does not match the pinned release.' >&2; exit 1;
}
[[ -z "$(git -C "${cppcheck_source}" status --porcelain)" ]] || {
  echo 'Cppcheck source has unexpected local modifications.' >&2; exit 1;
}
cmake -S "${cppcheck_source}" -B "${repo_root}/.codex-cloud-evidence/cppcheck-build" \
  -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="${cppcheck_prefix}" \
  -DBUILD_GUI=OFF -DBUILD_TESTING=OFF -DDISABLE_DMAKE=ON -DUSE_BUNDLED_TINYXML2=ON
cmake --build "${repo_root}/.codex-cloud-evidence/cppcheck-build" --parallel 4
cmake --install "${repo_root}/.codex-cloud-evidence/cppcheck-build"
codeql_version=2.25.6
if [[ ! -x "${repo_root}/codeql/codeql" ]] || \
   [[ "$(codeql version --format=terse)" != "${codeql_version}" ]]; then
  mkdir -p "${repo_root}/.codex-cloud-evidence/downloads"
  codeql_archive="${repo_root}/.codex-cloud-evidence/downloads/codeql-bundle-linux64.tar.gz"
  curl --fail --location --retry 3 \
    "https://github.com/github/codeql-action/releases/download/codeql-bundle-v${codeql_version}/codeql-bundle-linux64.tar.gz" \
    --output "${codeql_archive}"
  echo "55c5a760f8a98d882ce452f69c427116a034d91450c627bef717d4acd896632c  ${codeql_archive}" | sha256sum --check
  tar -xzf "${codeql_archive}" -C "${repo_root}"
fi
cd "${repo_root}/vulsdetector-extension/vulsdetector"
npm ci --no-audit --no-fund
node --version
npm --version
python --version
semgrep --version
cppcheck --version
codeql version --format=terse
codeql resolve languages
codeql resolve queries codeql/cpp-queries:codeql-suites/cpp-security-and-quality.qls
echo 'Dependencies installed. Run bash scripts/codex/verify.sh from the repository root.'
