# Explainer validation gaps — 2026-10-01

## Scope

Nine fresh constructed C challenge cases used the production explain/provider/parser/verifier/candidate path with VS Code file I/O mocked. Groq `openai/gpt-oss-120b` answered 12 requests, including three repair retries. Six cases corresponded to actual Semgrep findings; three used explicitly seeded assessment candidates. This is a small diagnostic exercise, not a representative accuracy benchmark or a before/after comparison.

Raw inputs, responses, tool results, certificates and behavior checks: `explainer-live-validation-2026-10-01/results.json`. Follow-up case: `explainer-live-validation-2026-10-01-followup/results.json`. Scripts contain no credentials; credentials were used only in request headers and not recorded.

| Case | Context | Actual result |
| --- | --- | --- |
| 01 | Allocation with an existing null guard | false_positive; no patch |
| 02 | Allocation without a null guard | supported; guard proposed; blocked by remaining syntactic Semgrep match even though property check passed |
| 03 | Copy checked against a caller-supplied capacity | supported; strncpy replacement certified and candidate available; runtime regression reproduced |
| 04 | Copy without a length guard | supported; bounded memcpy replacement blocked by newly matching Semgrep rules |
| 05 | Constant format via local variable; seeded candidate | false_positive; no patch |
| 06 | Caller data used directly as printf format | supported; printf("%s", text) replacement certified; runtime checks passed |
| 07 | Conditional free before dereference; seeded candidate | supported; read-before-free replacement blocked by inconclusive property replay |
| 08 | External allocator with unknown nullability; seeded candidate | uncertain; no patch |
| 09 | Copy checked against sizeof a local array | false_positive; no patch |

The original case03 expected label was false_positive. Review found that label too strong: the capacity argument has no demonstrated relationship to the allocation. That original label remains in raw evidence; no headline accuracy score is reported. A separately constructed case09 tied capacity to a known local array and received the correct false_positive verdict. Case03's defect is in the proposed repair and certification, regardless of whether its conservative assessment is supported or uncertain.

## Confirmed issue: certified repair introduces a new overflow

Case03's original implementation checks strlen(src) against cap then uses strcpy. The model replaces it with strncpy(dst, src, cap - 1) and dst[cap - 1] = '\0', without establishing the true destination capacity. Verification says passed and createPatchCandidate returns a candidate.

Independent compiled reproduction uses src="a", a five-byte destination, supplied cap=8, and eight adjacent guard bytes. The original copies two bytes within the destination and returns `1:canary=1`. The proposed implementation overwrites adjacent guard bytes and returns `1:canary=0`. Both compile and exit zero. This demonstrates a new out-of-destination write for an input where the original copy fits. Reproduction: `explainer-capacity-regression.cjs`; result: `explainer-live-validation-2026-10-01/case03/capacity-regression.json`.

Source cause: `src/extension.ts:2485` accepts removal of the exact reported sink plus disappearance of the originating rule as property discharge. Here replacing strcpy with strncpy removes that sink and scanner match, but does not prove a safe bound. No configured test/witness was required for this certificate. The certificate records its limited coverage, but still makes Apply available.

Resolved follow-up (2026-10-01): certification now requires complete bounded-safety evidence for extent/range and allocation-arithmetic repairs and invalidates pre-policy certificates. The runtime reproduction was added to the release checks; the unsafe replacement is rejected and a valid format repair remains applicable. See repair-certification-tightening-2026-10-01.md. Raw live-model results retain the pre-fix observations.

## Other observed limitations

- Case02's null check passes the property replay and independent normal/allocation-failure checks, yet its remaining Semgrep match blocks certification. Classify residual syntactic matches using independently established safety evidence.
- Case04 passes tested normal/exact-fit/canary cases, but new memcpy rules block it. That is not proof of a regression or complete safety; the new matches require classification.
- Case07's read-before-free replacement passes both tested branches but is blocked by inconclusive property replay. Its finding was seeded, so this is a property-coverage limitation, not proof of a normal scanner-path bug.
- Initial runtime checks covered five benign comparisons and four vulnerability-edge executions, all passing for their selected proposals. The later case03 comparison exposes a failure those checks missed. No finite fixture set establishes general semantic equivalence.

## Screen acceptance

Subsequent direct Sol testing resolved the CWE-134 discrepancy: automatic Explain verification created a valid patch, but the host left verificationState at not-run. The state update is now fixed and regression-tested. Actual positive Apply and zero-finding rescan, plus negative unsafe-repair rejection, are recorded in repair-screen-sol-2026-10-01.md. The earlier bounded Luna observations below remain historical evidence.

GPT-6 Luna at max effort performed actual native VS Code interaction under parent checkpoints in a disposable extension-development workspace. Both CWE-476 and CWE-134 suggestions failed verification; Apply was disabled and the original source was unchanged. The CWE-134 replacement is the same function body that passed production verification in the shell-based harness. That discrepancy remains unresolved: two attempts to expand Technical detail failed with unknown input/refresh outcomes, so the specific failed check could not be read. Read-only extension-host logs confirmed activation but did not expose verifier diagnostics. No successful Apply or post-Apply rescan is claimed. Details are in `explainer-v2-ui-acceptance-2026-10-01.md`.

The parent stopped both local fixture servers after testing; the VS Code development window was left open. The screen attempt was bounded and did not continue retrying after the two-error limit.

## Change boundaries

The original validation run added scripts, disposable fixtures and evidence without changing product behavior. The subsequent tightening change resolves the reproduced certification hole as recorded above. Other limitations remain. Implementation changes remain uncommitted.
