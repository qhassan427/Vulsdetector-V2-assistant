# CodeQL Verify Action Repair Plan

> **For agentic workers:** Use systematic debugging and a failing regression before changing behavior.

**Goal:** Make the report's CodeQL verification action give immediate, accurate feedback and enable Apply only after a valid proof; explain the current cache behavior.

**Architecture:** Trace the client action through host dispatch, finding lookup, verification, model refresh, and patch creation. Fix the first demonstrated break in that chain. Keep CodeQL proof validation and Apply gating intact.

**Tech Stack:** TypeScript VS Code extension, Node test scripts, CMake/Ninja CodeQL demo.

**Spec:** User's screenshot and request in this chat, 2026-09-27.

## Global Constraints

- Work in `D:/FYP` with existing uncommitted work preserved; do not reset or overwrite unrelated changes.
- The verify action must show a visible running state and a specific success or failure outcome.
- Apply must remain unavailable until syntax, scanner, and certificate checks pass and a patch candidate exists.
- A fresh scan must not reuse a stale repair certificate.
- Avoid unnecessary full CodeQL runs; use focused tests first, then one representative live path if feasible.

## Review Focus

- A clicked verify request with a stale scan ID gets a visible error and a usable button afterward.
- A failed or unsupported CodeQL check gives a reason and permits retry.
- An in-flight verification cannot run twice for the same finding.
- A passed proof yields a patch candidate and Apply; a missing certificate never does.
- A refreshed model keeps the expanded card and updates its verification status.

### Task 1: Reproduce and repair verification action

**Files:** `vulsdetector-extension/vulsdetector/src/report/client/main.ts`, `src/report/host/reportPanel.ts`, `src/extension.ts`, `src/report/reportViewModel.ts`; focused existing test scripts as needed.

- [ ] Trace a click from `data-action="verify"` to `onVerify`, including scan ID and finding identity, and state the confirmed failure point.
- [ ] Add a failing regression for that failure and run it.
- [ ] Make the smallest repair that shows progress and terminal outcome; preserve proof and Apply guards.
- [ ] Run focused report/action, view model, CodeQL repair, type, and lint checks.
- [ ] Run one representative live verification and Apply gate check if tools and runtime allow; otherwise state the precise limit.

### Task 2: Cache behavior and result report

**Files:** `src/extension.ts`, `src/llmProviders.ts` and cache tests only if behavior must change.

- [ ] Confirm whether automatic scans read `.vulsdetector-cache.json`, whether they write it, and whether manual Explain reads it.
- [ ] Check cache keys and verification proof handling before any cache behavior change. Do not enable cached repair proofs from old scans.
- [ ] Report exact cache behavior, changed files, test evidence, and how the user can obtain the updated VSIX if packaged.

### Task 3: Recover from a rejected generated suggestion

**Files:** `src/report/client/findingCard.ts`, `src/report/reportViewModel.ts` if needed, focused report tests.

- [ ] Use the demo cache's syntax-failed `std::nothrow` suggestion as the regression case: CodeQL cannot certify an uncompilable patch.
- [ ] After a completed failed or warning verification, offer an explicit `Regenerate suggestion` action that uses the existing manual Explain handler.
- [ ] Keep regeneration unavailable while verifying and after a certified Apply-ready result; do not automatically call the provider.
- [ ] Re-run focused report tests, typecheck, lint, and bundle build.
