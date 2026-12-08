# VulsDetector development

The product is in `vulsdetector-extension/vulsdetector/`. This repository also
contains the FYP research pipeline; keep changes scoped to the requested task.
Read `README.md` and `FINDINGS.md` for architecture and evidence. Dated status
documents can be stale: verify current behavior against source and fresh checks.

## Cloud environment

- From the repository root, run `bash scripts/codex/setup.sh` for dependencies.
- For subsequent commands, run `source scripts/codex/environment.sh` first.
- Run `bash scripts/codex/verify.sh` for the Cloud baseline. This compiles the
  extension, runs the existing fast release checks and mocked provider tests,
  and exercises real Semgrep/Cppcheck through the integration harness.
- Setup installs the pinned Linux CodeQL bundle and checks its C/C++ query
  suite. Run `bash scripts/codex/verify.sh --with-codeql` for real CodeQL
  integration; mock tests do not prove it works.
- Cloud checks do not prove Windows VS Code UI behavior. Native UI acceptance
  remains a separate check on the supported desktop.
- Do not launch GPU notebooks, download model weights or start live inference
  as part of environment setup. Live provider tests require separately
  configured endpoints, credentials and network access.

## Product invariants

- Keep every scanner finding visible. AI assessment and ranking are advisory.
- Marking or applying a repair as verified requires independent
  extension-generated verification. Model claims and cached explanations are
  not verification evidence. An explicit modal manual override must remain
  labelled unverified, clear any certificate, and record its manual status.
- Preserve abstentions, incomplete scans and source provenance explicitly.
- Never commit credentials, weights, generated databases, caches or vendored
  repositories. Keep reproducibility manifests and relevant source fixtures.

## Working efficiently

- Inspect exported interfaces before reading large files; use `rg` for searches.
- Keep command output concise and retain full failure logs locally.
- Use version-pinned documentation through Context7 when available.
- Use `rtk` when installed; otherwise run the underlying command directly.
  Do not rely on user-specific Windows instruction paths.
- Run relevant checks and report their actual results and capability limits.
