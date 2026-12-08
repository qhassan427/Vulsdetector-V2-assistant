# Repair certification tightening

## Implemented

- Extent/range and allocation-arithmetic repairs cannot discharge their property through disappearance of the original call or scanner rule alone. A complete bounded-safety evidence contract is required; otherwise verification remains a warning and no certificate is issued.
- Certificate issuance and Apply validation independently reject scanner-only discharge for those property families.
- Certificates now carry repairPolicyVersion=1. Intact certificates from the prior policy require fresh verification before Apply.
- A supported violation in the patched contract cannot be overridden by the scanner-disappearance fallback.
- The existing property classifier keeps the issuance and Apply gates aligned with the evidence contract.

## Verification

Before the fix, scripts/repair_certification_test.cjs failed because the real verifier marked the reproduced overflow's property passed. The test compiles the original and proposed functions and checks adjacent-memory guards: original `1:canary=1`, proposed `1:canary=0`.

After the fix, that replacement fails property verification, receives no certificate, and cannot create an Apply candidate. A real printf("%s", text) repair still certifies and creates a candidate. An intact certificate with its new policy marker removed and digest recomputed is rejected, proving the policy check is separate from integrity validation.

The test runs in npm run explainer:test and both release-check profiles. The fast release check passed all 41 commands in 117233 ms, including compilation, lint/types, real compiler/Semgrep certification checks, and existing explainer/repair/report suites. git diff --check passed. Manifest: rc-runs/repair-certification-2026-10-01/run-manifest.json.

## Limits

This closes the reproduced scanner-disappearance certification hole. It does not prove general patch correctness. Safe bounds repairs without evidence the current property pack can establish remain blocked; replacement APIs are not automatically rebound to a new bounds proof. Residual scanner-match classification and the prior native VS Code verification discrepancy remain separate outstanding work. No new screen test, live-model evaluation, CodeQL full scan, installation, publication, commit or push was performed.

Prior unrelated working-tree changes were preserved.

Subsequent direct Sol screen acceptance found and fixed the Explain-state update bug that caused the apparent native verification discrepancy. See repair-screen-sol-2026-10-01.md for successful certification/Apply, a zero-finding rescan, unsafe bounds-repair rejection and the updated passing release check.
