# Master consolidation verification — 2026-11-05

This change combines the published recall-coverage and cloud-ready branches,
the pending preview/apply work, and project source, reports and relevant evidence
from the original working directory. Downloaded corpora, independent repositories,
tool installations, editor profiles, caches and generated packages remain local.

## Results

- TypeScript compilation, ESLint and development build passed.
- Fast release-candidate profile: all 41 commands passed on the final production
  changes. Subsequent edits only corrected integration-test fixtures.
- 124 additional standalone suites passed; the affected Semgrep, recovery,
  snapshot and certification suites were rerun after the rule-identity fix.
- Native VS Code host: both tests passed after the production fix, including
  rapid-save isolation, incomplete coverage retention and complete-scan clearing.
- Full accuracy gate passed against the existing local reviewed datasets.
  Soundness audit: 137 held, 86 counter-fixtures, zero unsafe refutations,
  zero recall regressions and zero base regressions. These are local evaluation
  results, not a new human review or a general accuracy claim.
- Real Semgrep/Cppcheck checks and real CodeQL extraction (3/3 fixture files)
  passed. Repair checks verified actual certificates, apply/reverification,
  CRLF surrounding-byte preservation, failed-save rollback, changed compiler
  rejection, concurrent-edit preservation, forgery rejection and mixed batches.
- Report/export checks and scanner failure resilience passed. CSV assertions
  select the findings export separately from the coverage sidecar.
- Python tooling: 58 passed, one optional tokenizer-dependency check skipped.
- All 24 curated C fixtures passed GCC syntax checks. All three cloud shell
  scripts passed syntax checks; Linux environment setup was not executed here.
- Added-artifact validation passed: 351 JSON files, 20 Office ZIP/XML documents,
  three PDF file envelopes and 54 Python source files. This was integrity/syntax
  validation, not fresh visual acceptance of historical documents.
- Staged whitespace, merge-conflict and Git connectivity checks passed.

## Fix and test-policy reconciliation

Semgrep originally assigned different directory prefixes to the same non-CWE
rule in a temporary rules snapshot and the installed rules file. Five unchanged
occurrences were incorrectly treated as including a new occurrence after Apply,
and a valid repair was rolled back. Every production Semgrep CLI scan now uses
`--no-rewrite-rule-ids`; exact YAML rule IDs remain stable without dropping
namespace components during comparisons.

Old integration fixtures attempted to mint certificates from scalar `passed`
statuses, including invalid or unrelated code. The current certificate policy
correctly rejects those fixtures. Transaction and report tests now obtain real
verification receipts. Unsupported lifetime-analyzer certification stays
unverified. The tests retain positive application and independent rejection,
rollback, concurrent-edit and export checks.

## Verification limits

The long integration script was checked in sections while repairing obsolete
fixtures. Scanner/CodeQL checks, repair checks, transactions, reports/exports and
failure resilience passed, but the entire top-level integration command was not
rerun in a single invocation after the final test-only fixture edits. The fast
profile and native host were run as complete commands.

Dynamic sanitizer execution was skipped because this Windows GCC installation
lacks `libasan` and `libubsan`. The Python tokenizer check requiring the isolated
locked regex wheel was skipped. Live GPU inference, external provider accounts
and fresh native visual acceptance were not exercised.

Secret scanning reviews only the retained commit contents. The initial 31
findings were individually confirmed as SHA-256 provenance digests, not
credentials; the reviewed scan passed. Account/credential setup screenshots
were excluded. Final package and secret-scan receipts accompany this report.
