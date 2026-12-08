# New UI coverage section removal

The user requested removal of the entire detailed coverage section shown in the screenshot. The new overview no longer displays its counts, enabled-engine/configuration lists or coverage-details button. Incomplete results retain a concise plain-English warning. Scanner badges, alerts, filters and full exported coverage receipts remain unchanged. Complete scans do not display the warning.

Only the new overview renderer and its focused checks changed. The old UI, backend receipts, repair verification and Apply authorization were not changed. This request supersedes the earlier requirement to show detailed coverage diagnostics in the overview; previous reports are preserved as historical evidence.

Validation: TypeScript compilation, production build/type/lint checks, 13 new-UI regression checks, 17 overview checks and the coverage export suite passed. The export suite includes 14 behavior checks and parity across six shared campaigns plus zero-file scope. Git diff whitespace checks passed.

Actual native VS Code testing in the isolated profile confirmed that the safe scan has no coverage section or warning, and the failed scan has only a concise warning plus the failed Semgrep badge. Evidence: D:/FYP/task-evidence/recall-coverage-v3/ui-compact-summary-sol-2026-10-07/native-safe.txt, native-safe.jpg, native-failed.txt and native-failed.jpg. The failed report was exported through its visible Export Report button. This is a focused presentation retest, not a fresh full acceptance or accuracy benchmark.

The update is packaged and reinstalled in the normal VS Code profile under the user's existing installation authorization. Installation and package verification receipts are saved in the current evidence directory. Existing windows need Developer: Reload Window and a fresh scan to render the new overview.
