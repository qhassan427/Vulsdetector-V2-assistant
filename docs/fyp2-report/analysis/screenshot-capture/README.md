# How the Chapter 3 screenshots (Figures 3.4–3.9) were captured

Captured on 6 December 2026 on Windows 11, VS Code 1.149.

- **Build:** VulsDetector VSIX packaged from `master` at `b1f3e869`
  (`vulsdetector-0.1.0-b1f3e869.vsix`), installed into a clean profile
  (`--user-data-dir`, `--extensions-dir`).
- **Profile settings:** `profile-settings.json`. It contains no API keys, tokens or
  remote endpoints. `window.zoomLevel` is 1 and the window is 1600×1100 pixels, so UI
  text stays legible in print. Screen-reader mode is on so that UI Automation can see
  the buttons inside the report webview.
- **Workspaces** (outside the repository, so the paths in the figures are short):
  - `D:\demo\cap\kilo\kilo.c`, byte-identical to
    `phase0/repos/antirez_kilo/0099562d0e79/kilo.c`; settings in
    `kilo-workspace-settings.json` (Cppcheck on, CodeQL off). Figures 3.4, 3.8, 3.9.
  - `D:\demo\cap\repair\main.cpp` plus `CMakeLists.txt`: the use-after-free fixture
    from `task-evidence/recall-coverage-v3/ui-new-acceptance-sol-2026-10-06/repair-workspace/`,
    restored to its vulnerable form; settings in `repair-workspace-settings.json`
    (CodeQL on). Figures 3.5–3.7.
- **Scripted repair provider:** `fixture_provider.py`, an Ollama-style server on
  127.0.0.1:18765 that always returns the same explanation and fix. It makes no claim
  about model quality. Its cited file path must match the workspace, or the extension
  discards the fix as uncited.
- **Driver:** `driver-extension.js`, loaded with `--extensionDevelopmentPath`
  (manifest `driver-package.json`). `SHOT_MODE=kilo` runs a repository scan, the proof
  trail and the MCP server list. `SHOT_MODE=repair` scans with CodeQL, opens the alert
  evidence (dark theme), then presses *Explain & fix*, *Verify fix with CodeQL* and
  *Apply verified fix* (light theme).
- **Capture:** `capture.ps1` answers the driver's requests. It captures only the VS Code
  window owned by the `Code` process whose title contains ` - <workspace> - Visual Studio Code`,
  using Win32 `PrintWindow` (never a screen grab). It presses webview buttons through UI
  Automation, scrolling each button into view first.
- **Results:** kilo scan, 51 alerts (49 Semgrep, 2 Cppcheck; CodeQL disabled). Repair:
  CodeQL `cpp/use-after-free` on line 4; the extension's CodeQL verification passed
  (certificate `2f1379769126`); after apply the notification read "Applied and reverified
  suggested fix for CWE-416". The post-apply re-check took about 1.5 minutes, so the
  Figure 3.7 frame was taken once the notification appeared.
- **Crops:** the PNGs in `ThesisFigs/` are crops of the full-window captures (no other
  edits).
