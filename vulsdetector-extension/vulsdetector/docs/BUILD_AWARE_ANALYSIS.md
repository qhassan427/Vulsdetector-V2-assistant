# Build-Aware Analysis Guide

This guide explains how VulsDetector uses build configuration metadata to analyze C and C++ projects, how to generate and configure a compilation database, the supported compilers and capabilities, and how to diagnose configuration limitations.

## Current support

Run **VulsDetector: Check Setup Health** with a local C/C++ file open. The command validates settings for that file's resource scope and reads build metadata for that file only. It shows profile IDs, actual selection, original diagnostics and next actions in the Setup Health output. Unsaved changes are disclosed; metadata is checked against saved files on disk. With no C/C++ file open, it validates settings without inventing a build profile. The summary offers **Open build guide**, which opens this document from the installed extension.

`analysis.compileDatabasePaths` and `analysis.configurationIds` are wired to this setup check. Scan integration of the new G2 settings, including discovery limits and recovery budgets, is **pending**. These settings do not yet control the scanner pipeline. Existing S3 compiler callers retain their existing configuration path. A setup check is not a vulnerability scan or a measurement of recall.

---

## Overview

VulsDetector combines static analysis rules (Semgrep, Cppcheck, optional CodeQL) with build-aware context. When a compilation database (`compile_commands.json`) is available, VulsDetector can inspect compiler flags, include search paths, and preprocessor defines to improve preprocessing and syntax analysis.

### Key Principles

1. **Compiler and Scanner Readiness are Separate**: Missing build context limits compiler-assisted facts. Basic scanning depends on separately installed and enabled scanners; a build profile does not establish their availability.
2. **Scanner Readiness is Independent**: Having a valid build profile does not prove that Semgrep, Cppcheck, or CodeQL is installed or operational. Conversely, missing CodeQL is never a requirement for Semgrep.
3. **No Safety Inferences from Build Profiles**: A successfully resolved build profile does not mean the code is safe from vulnerabilities or that scanner coverage is complete.
4. **Metadata Inspection Does Not Build**: The build-profile resolver and new setup-guidance check do not run a compiler, build system or code generator, or install tools. The existing setup command separately probes tool versions and Ollama availability. The separate CodeQL database workflow can execute a project build command. All commands in this guide are manual examples.
5. **Partial Dependencies are Normal**: Transitive header dependencies that are not explicitly captured do not indicate scanner parse failures.

---

## Generating Compile Commands

<a id="generating-compile-commands"></a>

A compilation database (`compile_commands.json`) records the exact compiler executable, working directory, and command-line flags used to compile each source file in your project.

### CMake

With CMake **3.13+**, enable `CMAKE_EXPORT_COMPILE_COMMANDS` using a **Ninja or Makefile generator**. The `-S`/`-B` configure form requires 3.13 or later. Visual Studio generators ignore this export option and do not produce a database this way.

Preserve the project's compiler, toolchain, target and configuration options. If the existing build uses Ninja or Makefiles, enable export in that configuration. Otherwise, follow the project's instructions for a compatible analysis configuration; do not switch generators in an existing build directory. This manual example requires Ninja on PATH, a compatible project and its original compiler/toolchain options:

```bash
cmake -S . -B build-analysis -G Ninja -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
```

Use a new, user-chosen directory such as `build-analysis`, and append the same project-specific toolchain/configuration options used by your project. A successful configuration with a supported generator writes `compile_commands.json` there. Configure the setup check to locate it:

```json
"vulsdetector.analysis.compileDatabasePaths": [
  "build-analysis/compile_commands.json"
]
```

References: [CMake 3.31 command-line manual](https://cmake.org/cmake/help/v3.31/manual/cmake.1.html), [CMake 3.31 compilation-database export](https://cmake.org/cmake/help/v3.31/variable/CMAKE_EXPORT_COMPILE_COMMANDS.html).

### Ninja / Make / Other Build Systems

- Use your build system's documented compilation-database export or an approved compiler-command capture tool. Capture tools may execute the build; review that action separately. VulsDetector does not invoke these tools for setup guidance.

---

## Compilation Database Settings

<a id="compilation-database"></a>
<a id="database-size-limits"></a>
<a id="unindexed-files"></a>
<a id="build-commands"></a>

### Configuration Settings

- `vulsdetector.analysis.compileDatabasePaths`: Array of local database paths, absolute or relative to the owning workspace root, used by Check Setup Health. Paths outside the owning root remain blocked. Empty uses the resolver's root/build/ancestor discovery within that root.
- `vulsdetector.analysis.configurationIds`: IDs selected for this setup inspection. An empty array (`[]`) selects one stable, disclosed default profile; explicit IDs select matching profiles and a missing ID is reported.

### Size and Entry Limits

- Compilation databases larger than **16 MB** are rejected to prevent excessive memory consumption. For very large codebases, generate focused compilation databases targeting specific subdirectories or components.
- If a source file is not indexed, the resolver discloses fallback compiler options. These are not proof of the project build configuration. Basic scanning still requires an operational scanner.

---

## Supported Compilers and Capabilities

<a id="supported-compilers"></a>
<a id="compiler-requirements"></a>
<a id="compiler-security"></a>
<a id="compiler-flags"></a>

VulsDetector supports the following compiler drivers:

| Driver | Executable Examples | Preprocessing | Syntax Checking | JSON AST Facts |
|---|---|---|---|---|
| **Clang** | `clang`, `clang++`, `clang-18` | Supported | Supported | Supported |
| **clang-cl** | `clang-cl` | Supported | Supported | Supported |
| **GCC / G++** | `gcc`, `g++`, `x86_64-linux-gnu-gcc` | Supported | Supported | Not supported (GCC does not emit Clang JSON AST) |
| **MSVC** | `cl.exe` | Supported (driver translation) | Supported | Not supported |

> [!NOTE]
> The S3 receipt records installed Clang/GNU driver smoke probes on **Windows only**. Actual MSVC `cl.exe` execution was skipped because it was unavailable; Linux execution was not tested in that receipt. This table describes supported invocation generation, not universal runtime readiness.

### Compiler Security Policy

- Compilers are only executed if Workspace Trust has been granted.
- The compiler executable must resolve to a trusted system installation on `PATH` under the resolver's policy. `allowedCompilers` is an internal API option, not a contributed user setting. Database entries cannot authorize arbitrary executable paths. Keep the actual project compiler; do not substitute Clang merely to obtain JSON AST facts for a GCC/MSVC project.
- Command-line arguments that attempt linking (`-o`, `-c` overriding, `-shared`) or produce side-effect artifacts are filtered during analysis invocation.

---

## Workspace Trust and Security

<a id="workspace-trust"></a>
<a id="filesystem-support"></a>
<a id="workspace-roots"></a>
<a id="file-access"></a>

- **Workspace Trust**: Compiler-fact execution requires trust. Setup metadata inspection reports untrusted profiles without executing them. Scanner availability and trust support are checked independently.
- **Local Filesystem**: Analysis requires local filesystem paths. Remote URI schemes (`vscode-vfs://`, etc.) that do not map to local disk paths are not supported for compiler-assisted execution.
- **Workspace Roots**: Database and response-file reads stay inside the source file's owning workspace root under the resolver policy. A database in another workspace folder does not supply this file's build context.

---

## Headers, Dependencies, and Response Files

<a id="missing-headers"></a>
<a id="header-analysis"></a>
<a id="dependency-closure"></a>
<a id="dependency-limits"></a>
<a id="response-files"></a>

### Missing Generated Headers

If a project uses code generators (e.g. Protocol Buffers, Flex/Bison, configuration headers like `config.h`), missing headers will cause preprocessor warnings.
- **Remedy**: Run your project's documented build step (e.g. `cmake --build build --target generate_headers` or `make config.h`) before running analysis.
- **Caution**: Never fabricate mock header contents or modify source files solely to silence preprocessor errors.

### Header-Only Analysis

Headers often lack standalone commands in compilation databases. An ambiguous `.h` file without explicit language or owning translation-unit context reports `header-language-unknown` and blocks compiler invocation; the resolver does not guess its language. Extensions such as `.hpp` can identify C++ but still do not establish the project's full macro/include context.

The resolver accepts explicitly supplied owning translation-unit context through its internal API. Automatic owner discovery and user-facing header-owner/fallback-language settings are not integrated. Open an owning `.c` or `.cpp` file to inspect its build profile. Even with owner context, header-only AST facts remain withheld until source-origin filtering is implemented.

### Compiler Response Files (`@file`)

- Response files referenced in compilation databases are expanded up to a recursion depth of **8** and a total size of **256 KB**.
- Response files must reside within the owning workspace boundaries. Cycles (`@a` includes `@b` includes `@a`) are detected and reported as errors. Custom response-file roots exist only as an internal API option; no user-facing response-file-roots setting exists.

Declared forced/generated-header and response-file dependencies are recorded. Transitive include closure remains partial/unknown; that alone is not a Semgrep parse failure or proof of complete cache dependencies.

### Raw source, preprocessing and coverage

Raw scanning reads the original source and can retain findings even when some syntax cannot be parsed. Preprocessing expands macros and includes using one selected compiler profile. It exposes only the branches active under that profile's defines, target and include paths; it cannot establish coverage of other configurations.

A compiler source-location map is required to attribute expanded code to the original file and line. Rewritten/preprocessed findings must not be treated as exact original-source findings when that mapping is unavailable. Source-origin filtering, improved recovery coordination and transitive dependency capture remain Sol implementation work; this setup check does not implement them or certify full parsing.

For a local setup report, copy the **VulsDetector Setup Health** output into a local text file. It includes scope, selected IDs and original diagnostic reasons, and copying it does not upload code. Formal JSON/CSV/Markdown **coverage exports (G3) are pending**; the current setup output is not a campaign coverage report. Review local paths and diagnostics before sharing it.

---

## Configuration Selection and Profiles

<a id="configuration-selection"></a>

- With no requested IDs, one stable default is selected. With explicit IDs, matching profiles are selected; a missing requested ID can leave no selected profile. Check Setup Health lists actual available and selected IDs. It does not claim coverage of other configurations.
- Copy an ID from that output into `vulsdetector.analysis.configurationIds` for the owning folder. IDs are generated from profile content unless a database entry supplies a nonempty `configurationId`; arbitrary names such as `x64-Debug` are not inferred from target names. For an entry that explicitly supplies `configurationId: "release"`:
  ```json
  "vulsdetector.analysis.configurationIds": ["release"]
  ```

---

## Analysis Settings and Budgets

<a id="analysis-settings"></a>

All analysis settings are resource-scoped. Check Setup Health reads the active file's scope (or the first workspace folder if no editor is active). It validates all settings below; only database paths and configuration IDs affect this setup inspection. **Scanner wiring for these new settings is pending.** The other values describe planned controls, not current scanner behavior:

| Setting | Default | Range / Description |
|---|---|---|
| `vulsdetector.analysis.includePatterns` | `["**/*.{c,cc,cpp,cxx,h,hh,hpp,hxx}"]` | File patterns included in scanning. |
| `vulsdetector.analysis.excludePatterns` | Canonical exclusions | Patterns excluded from analysis (test dirs, build dirs, node_modules). |
| `vulsdetector.analysis.sourceAdmissionLimit` | `0` | Maximum source files admitted per scan. `0` = unlimited. |
| `vulsdetector.analysis.compileDatabasePaths` | `[]` | Workspace-root relative paths to `compile_commands.json`. |
| `vulsdetector.analysis.configurationIds` | `[]` | Selected build configuration profile IDs. |
| `vulsdetector.parseRecovery.mode` | `"project"` | Planned recovery mode: `"off"`, `"project"`, or `"save"`. |
| `vulsdetector.parseRecovery.perFileTimeoutMs` | `30000` | 1000–120000 ms per file budget for parse recovery. |
| `vulsdetector.parseRecovery.totalTimeoutMs` | `120000` | 1000–600000 ms total budget for parse recovery per scan. |
| `vulsdetector.parseRecovery.concurrency` | `2` | 1–4 concurrent parse recovery workers. |

### Validation and Clamping Rules

- Invalid values are replaced with documented defaults and reported under issue code `analysis-setting-invalid`.
- Budget values outside valid bounds are clamped into range and reported under `analysis-setting-clamped`.
- If `totalTimeoutMs` is less than `perFileTimeoutMs`, `perFileTimeoutMs` is clamped down to `totalTimeoutMs` and reported under `analysis-settings-inconsistent`. Saved settings are never modified on disk.

---

## Privacy and Offline Operation

The new metadata/guidance check reads local files and does not upload source, headers or build metadata. The existing setup command separately probes Ollama availability. Other extension features such as Explain have their own provider/privacy policy and may send source snippets or context when authorized; this guide does not promise that those flows are offline. Setup success does not establish scanner coverage, repair verification or improved recall.
