# Antigravity cloud development

Use the private repository `i221581/Vulsdetector-V2` and branch `master` as
the source for the cloud workspace. Give the workspace's GitHub connection
access to that repository.

## Prepare the workspace

Choose a Linux environment with Node.js 24, Python 3, Git and a C/C++
toolchain. The existing setup script supports Debian without root access
and Debian/Ubuntu environments with root or sudo. It needs outbound access
to npm, PyPI, Debian package mirrors and GitHub releases.

From the checkout root, run the setup once.

```bash
bash scripts/codex/setup.sh
```

This installs the locked npm dependencies, Semgrep 1.168.0, Cppcheck 2.20.0
and CodeQL 2.25.6. It downloads and builds scanner tools under ignored
workspace directories. Allow enough time and disk space for the CodeQL
bundle and Cppcheck build.

For each new shell, load the environment and run the verification command.

```bash
source scripts/codex/environment.sh
bash scripts/codex/verify.sh --with-codeql
```

Use `bash scripts/codex/verify.sh` for checks that skip the real CodeQL
integration run. The script records verification output in
`.codex-cloud-evidence/`. Read capability skips alongside its exit status.

## Continue the accuracy iteration

Ask Antigravity to read `AGENTS.md`, `README.md`, `FINDINGS.md`, the
[iteration specification](2026-11-13-last-iteration-large-repo-and-accuracy.md)
and the [current implementation plan](superpowers/plans/2026-11-16-antigravity-cloud-implementation-plan.md).
Use the [implementation prompt](ANTIGRAVITY_IMPLEMENTATION_PROMPT.md) to start a cloud execution conversation.
The plan's implementation tasks remain pending. Start at Task 0 and
recheck its historical source anchors against the current checkout.

Resolve the checkout root with `git rev-parse --show-toplevel`. Historical
`D:/FYP` examples in the plan refer to that root. Run npm and Node scripts
from `vulsdetector-extension/vulsdetector/`.

The README contains the pinned clone commands for the unseen evaluation
repositories and the build-configuration preparation command. Restore those
inputs before freezing the iteration baseline or running real-code audits.
Downloaded corpora, model weights, credentials and generated databases are
kept outside Git. Configure inference endpoints and credentials through the
provider settings when live inference is needed.

Run Windows witness and native VS Code UI acceptance on a Windows host.
Record unavailable capabilities in cloud results. Use a feature branch for
implementation and include fresh verification evidence with each change.

The cloud scripts are committed entry points. This handoff does not record
a newly provisioned cloud workspace or a completed cloud verification run.
