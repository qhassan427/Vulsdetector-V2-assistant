# WABT development compilation contexts

This directory contains benign compilation setup for exactly the six WABT development proposals in `corpus-completion/sources/review-packet.json`. It does not modify proposal labels, admission reviews, validation/final data or scanner results. `ready` means the pinned original translation unit passed syntax and dependency enumeration with a genuine configured build context; it does not establish runtime feature settings, complete JSON parsing, product structural readiness or detection coverage. AST emission is attempted separately and its failures or limits are retained. Admission remains false.

External staging, generated headers, tool archives and command receipts are under `D:/FYP/task-evidence/recall-coverage-v3/priority-build-2026-10-06`. Original snapshots remain unchanged. Each complete staged copy is checked against an inventory of every regular file before configuring; the original inventory is checked again before compilation.

Portable CMake 3.31.6 is downloaded from the official Kitware release and checked against its official SHA256 manifest. ZIP SHA256: `d163cd3ab4959b0a53fa8988f2ddbd2e6c501658201e6a154386bad9dbe4f836`. Extraction was bounded to 256 MiB and 10,000 entries; actual extraction was 120,726,417 bytes / 8,146 entries. No system installation or global PATH change occurs.

Configuration uses the pinned upstream CMake definitions, Clang 22.1.8, MinGW Makefiles and Release. Upstream `BUILD_TESTS` and `BUILD_LIBWASM` are disabled. `BUILD_TOOLS` is enabled for the reloc pair, whose owner is part of the `wasm-objdump` target, and disabled for library owners. Local OpenSSL is selected by CMake, avoiding the optional PicoSHA2 submodule branch. The selected configurations require no external submodule source. Release preserves `NDEBUG`. The section-size pair retains `-m32`; an unavailable 32-bit context is reported as blocked and is never replaced with 64-bit compilation. The initial reloc configuration with tools disabled is preserved as an unsuccessful owner-context attempt alongside the corrected upstream configuration.

The exact CMake database entry and response-file hashes are retained. For original-source proof, only the copied source include root and owner input path are replaced with their identical pinned original paths; generated include roots and all flags remain intact. Included files are enumerated by the compiler and individually hashed. AST output is streamed into a byte count and SHA256 with a 512 MiB limit; the receipt stores the first 64 KiB rather than a multi-hundred-megabyte AST. Every command records tool hash, argument vector, working directory, exit, diagnostic text, timestamps and limits.

Run from the product root after the verified portable tool is present:

```powershell
rtk proxy node evaluation/recall-coverage-v3/development-build-contexts/materialize.cjs configure
rtk proxy node evaluation/recall-coverage-v3/development-build-contexts/materialize.cjs prove
```

The generated `build-contexts.json` provides explicit original-TU `buildOptions` only for configured contexts, alongside proof status and command receipts. Runtime preconditions remain explicitly unvalidated. Product structural readiness records the 64 MiB transfer budget separately from the independent 512 MiB AST emission cap; neither a byte digest nor sampled stdout proves JSON parsing or namespace mapping. Finalization rechecks all include, response-file, generated-header, build-definition and compiler hashes, plus the full original snapshot inventories.
