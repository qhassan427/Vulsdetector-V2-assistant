# Codex Cloud setup

Scope: extension development, builds, deterministic checks and scanner
integration. Large research datasets, model training and live inference are
separate workloads.

1. Grant Codex access to `i221581/Vulsdetector-V2` and select the intended
   source branch (`codex/cloud-ready` for the initial prepared snapshot).
2. Create an environment named **VulsDetector Development** with Node.js 24
   and Python 3.12 or newer on Linux. Set access to **Only me**.
3. From the checkout root, run `bash scripts/codex/setup.sh`, then
   `bash scripts/codex/verify.sh --with-codeql`. Retain the setup report and command results.
4. Publish the prepared environment after the checks pass. Start future tasks
   from that environment and the intended branch.

When setup installs dependencies it needs package-manager network access.
No provider API keys are required for this baseline. Semgrep is pinned to
1.168.0 and CodeQL to 2.25.6, matching the source machine; npm dependencies use `package-lock.json`.
The Linux CodeQL bundle is downloaded from GitHub and checked against the
release asset SHA-256 before extraction (approximately 811 MB compressed).
System packages come from the environment's distribution and their versions
should be recorded in the setup report.

On Debian containers without root or `sudo`, setup downloads signed Debian
packages with an isolated APT configuration and extracts CMake,
Ninja and their missing dependencies under `.codex-cloud-evidence/sysroot/`.
The base image must already provide Python with venv support, GCC/G++, Make,
Git, curl, `dpkg-deb` and the Debian archive keyring. Package signatures and
artifact checksums remain enabled; the download-only APT operation does not
modify the system package database. Root or sudo-capable images use the
normal system package installation path.

Cppcheck 2.20.0 is built locally from the pinned upstream release commit
`502c802a69c78f3d8cfd9973aa2108ae169c73b5` with four build jobs and bundled
TinyXML2. This is required because Debian's 2.17.1 SARIF output lacks CWE
metadata used by the extension's security checks. Setup verifies the source
revision and rejects local source changes; reruns reuse the existing build.
The upstream checkout is an ignored build dependency, not a project checkout.

For later commands, `source scripts/codex/environment.sh` activates the pinned
Semgrep Python environment and the local tool wrappers. Semgrep settings,
logs and version state, npm's cache, and generated evaluation results live in ignored
`.codex-cloud-evidence/` storage so a read-only home directory is supported.
Wrappers supply extracted shared libraries only to their own tool process.
Python's virtual environment, downloaded CodeQL bundle, npm dependencies and
local tool files are retained in the environment snapshot; source the
activation script again in each future task. Use the existing checkout;
cloud tasks are already isolated and do not need additional Git worktrees.

Validated runtime: Node.js 24.19.0, npm 11.9.0, Python 3.12.14,
Semgrep 1.168.0, Cppcheck 2.20.0, CMake 3.31.6, Ninja 1.12.1 and CodeQL 2.25.6.

The Linux onboarding check passed all 41 fast release checks, eight additional
mocked provider/report suites, and real scanner integration (7 Semgrep,
5 Cppcheck and 3 CodeQL findings). The header-only PowerShell auto-build test
is skipped on Linux. Fast-profile sanitizer execution and packaging are not
run; native desktop UI and live inference remain separate acceptance checks.

When dependencies change, rerun setup and verify,
then republish the Cloud environment.

Each verification run retains a unique `.codex-cloud-evidence/fast-*/`
directory with a `run-manifest.json` and individual check logs. Repeated runs
do not overwrite earlier evidence. Setup also disables the upstream
Cppcheck build's optional Makefile regeneration to keep its source checkout
clean across reruns.

The default baseline includes mocked CodeQL/provider tests and real
Semgrep/Cppcheck integration. `--with-codeql` also runs real CodeQL integration.
Neither establishes live model quality, GPU feasibility or Windows VS Code UI
acceptance. For live providers, configure the destination
and credentials through Cloud settings rather than committing them.

Useful Cloud task prompt:

> Work in vulsdetector-extension/vulsdetector. Follow the root AGENTS.md. Source
> scripts/codex/environment.sh from the repository root before commands. Make
> the requested change, run relevant checks, and report unsupported capabilities
> explicitly. Keep all scanner alerts visible and independently verify repairs.
