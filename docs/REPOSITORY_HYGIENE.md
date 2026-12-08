# Repository hygiene audit — 2026-09-29

## Scope and decision process

This pass covers repository hygiene in `D:\FYP`. Source refactoring is a later pass. Two independent GPT-6 Luna audits inventoried Git state and local artifacts; GitNexus checked source relationships inside `vulsdetector-extension/vulsdetector`; GPT-6 Sol reconciled those findings with direct file and script inspection. GitNexus does not index the whole FYP tree, and its current extension index has no Git commit association (`--skip-git`), so a missing graph edge is not evidence that a file can be removed.

Before removing or relocating a path, check its Git state, its writer and reader references, whether the exact contents can be reproduced, and the project's retention requirements. No files are removed in this pass.

## Current decisions

- Preserve the existing tracked edits while reviewing the newly staged extension source, tests, and plans as one connected change. GitNexus import edges connect several new CodeQL repair modules to those edited source files.
- Keep `vulsdetector-supervisor-demo` as its own Git repository. The parent ignores its directory; source and pending changes remain managed by the demo repository.
- Stage release-run `run-manifest.json` files, Markdown summaries, and the detailed result JSON files for review. Ignore only per-command `.log` files and `.vsix` packages under `task-evidence/rc-runs`; both remain on disk. The smoke test discovers the newest local VSIX there. Other evidence paths were staged at the owner's request and still need content review before commit.
- Keep the local CMake/Ninja install on disk and ignore it in Git after recording the setup below. Do not run `git clean -X` over `task-evidence`: that would remove ignored release packages and tools still read by scripts.
- Defer decisions on large ignored datasets, model weights, archived results, `.vscode-test`, and `.vulsdetector-tmp` until their retention and exact regeneration requirements are established. An ignored or temporary name alone does not establish that removal is safe.

## Recreate the CodeQL repair build tools on Windows

From a fresh `D:\FYP` checkout in PowerShell, use 64-bit Windows and Python 3.8 or newer. The audited local copy is the `py3-none-win_amd64` pip distribution of `cmake` 4.4.3 and `ninja` 1.13.2, installed into `task-evidence/codeql-repair-tools`. The repair scripts use these exact relative paths:

```powershell
py -3 -m pip install --only-binary=:all: --no-deps --target .\task-evidence\codeql-repair-tools "cmake==4.4.3" "ninja==1.13.2"
& .\task-evidence\codeql-repair-tools\cmake\data\bin\cmake.exe --version
& .\task-evidence\codeql-repair-tools\bin\ninja.exe --version
```

Run the install command only when this target is absent; pip does not reliably replace an existing `--target` tree. The audited executables report `cmake version 4.4.3` and `1.13.2.git.kitware.jobserver-pipe-1`. Their installed-file SHA-256 values are `ab8247ca4554871e5d75c0ee118ee8663727bd6fdf37ad76b17e9cc8d5f286a8` (CMake) and `a7f084e8ee37bff0872aa8bd3d17cc19632d2a37734f6c242dd3dee22d77c0b4` (Ninja). These are not wheel hashes. The package versions are pinned, but no wheel files or wheel hashes were retained in the audited tree, so byte-for-byte reconstruction is not established. A fresh install requires access to the package source or a matching local wheel cache. This setup only provisions CMake/Ninja; the live repair scripts also require CodeQL and C/C++ compilers.

## Next review gate

Review the staged source together with the existing tracked edits before committing either set. Review all staged evidence, including the 66 release result JSON files, logs, and packages outside `rc-runs`, for historical value and sensitive content before committing it. Any local disk cleanup requires a separate inventory of retained evidence and a verified recreation or backup path.
