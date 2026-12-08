# Bounded C++ filtered AST probe

Product was read-only. Exactly the existing vulnerable WABT indent and ref-resolution ready profiles were used, with the selected `out/buildConfiguration` invocation, original configuration flags and `out/compilerFacts` captured-source/frontend/dependency helpers. No rules, scanners, labels or corpus outcomes were executed or changed.

| Context | Qualified-name substring | Outcome | Consumed output bytes | Completed JSON roots | Largest raw root |
|---|---|---|---:|---:|---:|
| indent | `wabt` | Compiler success, all roots parsed | 29,940,442 | 19 | 14,757,893 |
| ref-resolution | `wabt` | Root exceeds 16 MiB; job cancelled | 65,044,480 | 36 | 16,803,966 partial |
| indent | `wabt::` | Compiler success, all roots parsed | 27,413,229 | 348 | 4,304,225 |
| ref-resolution | `wabt::` | Next chunk exceeds 64 MiB transfer; job cancelled | 67,059,712 | 481 | 6,703,361 |

The transport rejects a chunk that would exceed its total limit before calling the consumer. The recorded consumed count for qualified ref-resolution therefore lies just below 67,108,864 bytes; it is not an assertion that Clang finished emission.

`wabt` emits four global config-helper FunctionDecl roots and namespace roots. `wabt::` excludes those global helpers and emits smaller member/free declaration roots, plus an anonymous namespace root. It does not eliminate WABT header declarations. Qualified ref-resolution completed compact roots total 33,077,646 bytes, but completed physically captured-source roots total only 7,095,830 bytes (65 roots). Output stops during source methods after ParseGlobalModuleField around original line 1820. Qualified indent has 242 physically captured-source roots totaling 4,672,662 compact bytes, including 239 CXXMethodDecl roots. These are mapping observations, not structural-dataflow support claims.

Every completed root in all four probes begins with an explicit physical file in its first location. Intra-root range and child locations elide filenames. Thus independent root framing can start a fresh physical-file state for these observed dumps, then follow serialized location order inside each root. Main-source roots have a temporary physical file and original `presumedFile` from the capture helper's `#line` prefix; original presumed identity and header `includedFrom` must not replace physical ownership. Namespace roots still contain nested declarations that require recursive mapping.

Limits: 64 MiB total stdout, 16 MiB raw JSON root, depth 256, 200,000 AST nodes per root, 30-second compiler timeout, 1 MiB stderr. Each completed root was parsed with JSON.parse; output was UTF8-decoded in fatal mode. No complete AST payload was retained in evidence; receipts contain byte counts, digests and location metadata. Total retained payload was not certified against the product's separate 16 MiB aggregate limit.

All original source, generated config, build-definition, response-file, compiler and complete included-file hashes matched before and after. Captured dependency closures were complete and unchanged (indent 236 files, ref-resolution 273). Captured temporary files were removed after success/cancellation. No remaining compiler or Windows job-runner process from these probes was observed.
