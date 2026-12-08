# G5 acceptance receipt

Run: 2026-10-05 16:21 UTC
Product: C:\Users\sfaiq\.codex\worktrees\recall-coverage-sol\FYP\vulsdetector-extension\vulsdetector
HEAD: 99d7f8c7b8e658e433df664dd7f76fa77083ab92

## Screen acceptance

Native VS Code screen acceptance is UNVERIFIED. The supported computer-use inventory returned no native apps (apps: []); it exposed browser surfaces only. No browser, shell, renderer, or screenshot was substituted for a native VS Code screen. No clean-profile install was performed and no screen evidence exists.

## UI and setup contracts

New test: C:\Users\sfaiq\.codex\worktrees\recall-coverage-sol\FYP\vulsdetector-extension\vulsdetector\scripts\coverage_ui_contract_test.cjs

- rtk proxy node scripts/coverage_ui_contract_test.cjs; exit 0; 8 checks passed; 31 build/setup issue codes checked.
- rtk proxy node scripts/report_overview_test.cjs; exit 0; 17 passed.
- rtk proxy node scripts/report_worklist_test.cjs; exit 0; 12 passed.
- rtk proxy node scripts/report_client_wiring_test.cjs; exit 0; 7 passed.
- rtk proxy node scripts/vsix_smoke_test.cjs "D:/FYP/task-evidence/recall-coverage-v3/g5/vulsdetector-0.1.0-g5.vsix"; exit 0; 11 artifacts checked, 5 SHA matches.

Coverage suite verifies legacy unknown coverage; complete-empty vs failed-empty; partial scans retain alerts; disabled engines; discovery limit; 200 alerts on one file; escaping malicious paths/diagnostics in both renderers; and specific guidance/remedies for every issue code.

The client-wiring test first stopped with ReferenceError: Element is not defined because its VM fixture omitted the standard browser Element constructor. Parent added that constructor to the test sandbox; final run passed 7/7. This test-harness correction is separate from native screen verification.

## Temporary package

Official cached CLI: @vscode/vsce 3.9.2 at C:\Users\sfaiq\AppData\Local\npm-cache\_npx\66fbc91407e86cd3\node_modules\@vscode\vsce\vsce

Command from product directory:
rtk proxy node "C:\Users\sfaiq\AppData\Local\npm-cache\_npx\66fbc91407e86cd3\node_modules\@vscode\vsce\vsce" package --out "D:\FYP\task-evidence\recall-coverage-v3\g5\vulsdetector-0.1.0-g5.vsix"

Exit 0. VSCE ran package prepublish (typecheck, lint, production bundle/build-info), packaging 65 files (485.11 KB per VSCE); exact archive size 496,753 bytes. Non-blocking warning: no LICENSE, LICENSE.md, or LICENSE.txt found. VSIX was not installed.

VSIX: D:\FYP\task-evidence\recall-coverage-v3\g5\vulsdetector-0.1.0-g5.vsix
SHA-256: 7b71cc1840bce0737c38bdd15110378fd0c6daba610b5a4005913be432b902ed
Build info: source snapshot 8a2a87ff6703 (420 files); revision 99d7f8c7b8e658e433df664dd7f76fa77083ab92; builtAt 2026-10-05T16:17:19.146Z.

### Packaged asset SHA-256

| SHA-256 | Bytes | VSIX path |
|---|---:|---|
| 603b079fa9058f69138df59ab0c2131cece53eabfc23d6628eb1d17baf032dc3 | 403 | extension/dist/build-info.json |
| 77e18e6a6ab6d372d44727316ec7e3f46931e0db4e248a154bc634842aa8ac82 | 4689 | extension/dist/coverageClient.css |
| 55e823cf6b255e318b003f27e9347fe7cf7cb7642dc309cd50a8b740924a6f80 | 2502 | extension/dist/coverageClient.js |
| 4a871f67c177399bf61075cf86f296ec44cb7ffe2340765b542b50ec88e6b94f | 722800 | extension/dist/extension.js |
| 892aa9ef0ee3b6f01a9c687cb9e7c6cbd954e62ded9f831ffb6af7c73557c695 | 20810 | extension/dist/reportClient.css |
| 9271583d1d3c6f77c3e405c34648b79a99f89caf1e26de00dff7a0214605424c | 64532 | extension/dist/reportClient.js |
| 182b9f3e7ae3e487ed6595259d1b317d2a57be7bcc9b55c5a34571f8b52e1d49 | 3231 | extension/resources/kaggle/acceptance-gates.json |
| 215ee7efa107a6171bc8dd6cf6dbe5710f6594e9e312e427c2f57497944e04cf | 1004 | extension/resources/kaggle/model-lock.json |
| 834e6d4711704f5257be472f7ee93db7aa8dde45fcb44e112472bfbae93849ae | 109274 | extension/resources/kaggle/notebook-entry.py |
| 206618b2586f0a28713d7fb8e6f1c0a9740c00b47b1348391b9fee910febc231 | 318 | extension/resources/kaggle/preflight.example.json |
| 65d819cee76b196a6f1ce6af7be56ae6718683fc60cf80d597d602a5b50f12fa | 4456 | extension/resources/kaggle/runtime-lock.json |
| 7a2f60be4c77a460841aa7370143e74cf7b23a718610c7604e8746b62ef26c05 | 9388 | extension/resources/kaggle/SETUP.md |
| cf7e9cef1143de899c0fe88aef472900fe48e267f35b054bdf3bb7fd89b96c59 | 8249 | extension/resources/semgrepJobRunner.ps1 |
| 7bd8f53aad2ab917075f008e1445ef2bdc18f9506573c6f8b1f36f187796ea11 | 1545 | extension/rules/vulsdetector-embedded-rules.yaml |
| 03dfdd2acb7fdf35b5766143c7b80d918d623ed4173d466866cfcfc220999226 | 41181 | extension/rules/vulsdetector-semgrep-rules-v2.yaml |
| 39956f8a759a7dfd6added724f0b7bd15170a2019af34be57cabd03558ab9926 | 60 | extension/vulsdetector-queries/cpp/codeql-pack.lock.yml |
| 560dca86a82eec949e56c1fb40390986efedf134ec5f5059188b5e65963c029d | 383 | extension/vulsdetector-queries/cpp/codeql-suites/vulsdetector-cpp-security.qls |
| af94f834e3833a42be0f936e21e6e165fe795a967e4161b225d4ce8ff97edbb9 | 140 | extension/vulsdetector-queries/cpp/qlpack.yml |
| dbf686789693457e37a07abc05b8849d8b0da3381a67a0a2b3fddf3b5393dde5 | 1685 | extension/vulsdetector-queries/cpp/queries/AllocationCounterUnderflow.ql |
| a74a6613459fb0711a19d091a040e25588433cb2516da0d909aa5b0ec1951c5d | 1733 | extension/vulsdetector-queries/cpp/queries/DuplicateFreeListInsertion.ql |
| 1e4daf5472535451d4a7ccbf0533b78c16bc70370771f16174f2f7b2e2da5c3b | 1571 | extension/vulsdetector-queries/cpp/queries/InteriorPointerDeallocation.ql |
| e52b27a18828e339018860b74b3e5926bd797cc81fab20d9f78262d9c090943a | 3003 | extension/vulsdetector-queries/cpp/queries/UncheckedAllocationMultiplication.ql |
| 8d3a45c79078120a5fe0a0e885106d7124a6c936d16b4b44a9696215282b91ee | 1437 | extension/vulsdetector-queries/cpp/queries/UninitializedAllocatorMetadata.ql |

## Documentation scan

Current product README/docs search found no universal "14 of 41", "61%", or "41 rules" claims. Master plan records the current corpus as 54 IDs and treats older counts as historical, not universal guarantees. No historical docs were rewritten.

## G5 result

Contract/package checks passed. Native screen acceptance and clean-profile screenshots remain unverified because native VS Code was unavailable through the supported computer-use surface.
