# S3 implementation review: build configuration and compiler context

Implementation commit: `998163d13544c75c08f63058536062aacb6f2b23`, branch `codex/recall-coverage-sol`. This stage makes compiler-assisted analysis use a selected, checked build context. It does not complete the recall-improvement project.

## What changed

| Previous behavior | Current behavior |
|---|---|
| First database match was used without exposing alternatives; build-directory databases could be missed | Discover the owning root's database, retain all matching profiles, select one disclosed default or exact configured IDs |
| GCC context could be sent to a replacement Clang compiler | Keep the selected compiler; unsupported AST capability is explicit |
| Driver flags could be mixed; all `-o...` prefixes were discarded | Separate supported GNU/Microsoft grammars, remove known output actions, preserve or block context flags explicitly |
| Preprocessing added an extra source-directory include path or replaced a missing working directory | Preserve declared include context and working directory; unavailable directories block compiler analysis |
| Response files and forced/generated headers had no shared context receipt | Expand bounded response files within allowed roots and record hashes; missing/oversized declared dependencies remain unknown |
| Compiler-fact cache did not track included header changes | Do not reuse compiler facts while the transitive dependency closure is incomplete |
| Compiler calls had no explicit Workspace Trust requirement | Check trust before invocation; raw scanner outcomes remain independent |
| C++ record layouts with `dsize` were omitted by the layout parser | Parse the real C++ layout format; regression and installed-driver tests verify sizes |

The metadata resolver runs no processes. Compiler actions use executable/argv/cwd through `execFile`, without a shell. Plugin/tool forwarding, shell wrappers/expansion, arbitrary extra inputs and unsupported actions are refused. Workspace-local compiler binaries need explicit trusted-tool configuration; database entries cannot grant that authorization.

## Verification

- Compile-tests, full type checking, lint and both host/client bundles passed.
- 36 build-configuration scenarios passed. New regressions were observed failing before the corresponding changes: missing module, warning forwarding, mixed driver flags, legacy wrappers, unavailable working directory, nested roots, C++ driver language, C++ layout output and large dependency hashing.
- Compiler facts, preprocessing slices, real campaign entry points, scan outcomes, caller capacities, allocation arithmetic, evidence contracts and repair certification passed. Repair checks still reject a reproduced overflow and a certificate from an older policy.
- Installed Clang/clang++/clang-cl **22.1.8** and GCC/g++ **16.1.0** passed controlled preprocessing/syntax probes. Clang variants also passed JSON AST and record-layout fact checks. Forced include and response context were observed; no object/dependency files were created by these analysis invocations.
- **MSVC `cl` was unavailable and skipped**, not passed. No native VS Code settings/setup UI acceptance is claimed by this stage.
- The 64 original product input hashes still match their baseline. Old review and plan files were preserved.

Receipts/logs: `D:/FYP/task-evidence/recall-coverage-s3-2026-10-04/`. Frozen contract: `docs/recall-coverage-s3-handoff-2026-10-04/contract-receipt.json`. Antigravity prompt/assignment: `docs/recall-coverage-antigravity-g2-g4-start-2026-10-04.md`.

## Limits and next stages

Declared dependency hashes do not establish the transitive include closure. Unusual compiler flags/wrappers/encodings can be unsupported; raw scanning remains separately available. `.h` language context requires an explicit owner or language. Owner-based preprocessing is supported, but header-only AST facts are withheld until source-origin filtering exists. Compatibility adapters consume one selected profile rather than executing a configuration matrix.

The existing recovery mapper/merge logic still awaits S4. Snapshot freshness, shared budgets, process cancellation and repair/cache receipts await S5. Existing external evaluation callers must explicitly supply trusted BuildOptions before compiler recovery; the old benchmark script was preserved. G2 settings and G4 setup guidance are ready for Antigravity implementation, followed by Sol host wiring. G3/G5 remain subsequent work.

S1 still lacks the fresh independently reviewed corpus. S6/S7 tuning and S8 accuracy/release decisions cannot be claimed complete. These tests demonstrate build-context correctness on controlled cases; they do not show a measured improvement in real-project recall or a universal reduction in parse failures.

## Documentation used

Format/action decisions were checked against [Clang 22.1.0 compilation-database documentation](https://releases.llvm.org/22.1.0/tools/clang/docs/JSONCompilationDatabase.html), [GCC 16.1 output options](https://gcc.gnu.org/onlinedocs/gcc-16.1.0/gcc/Overall-Options.html), [GCC 16.1 preprocessing options](https://gcc.gnu.org/onlinedocs/gcc-16.1.0/gcc/Preprocessor-Options.html), [GCC 16.1 C++ driver behavior](https://gcc.gnu.org/onlinedocs/gcc-16.1.0/gcc/Invoking-G_002b_002b.html), and Microsoft's [`/E`](https://learn.microsoft.com/en-us/cpp/build/reference/e-preprocess-to-stdout?view=msvc-170)/[`/Zs`](https://learn.microsoft.com/en-us/cpp/build/reference/zs-syntax-check-only?view=msvc-170) references. Context7's available LLVM 20.1.5 references supplied the plugin/database baseline; they were not represented as installed-version documentation. Actual Clang 22.1.8 behavior is recorded by the smoke receipts.
