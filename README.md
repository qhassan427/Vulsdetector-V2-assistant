# VulsDetector

A VS Code extension for C/C++ vulnerability detection and repair, plus the
research pipeline behind it. Start here — this file is the map; the detail
lives in the files it points to.

**Read [FINDINGS.md](FINDINGS.md) first** if you want to understand what this
project actually shows, before touching any code. It is the single source of
truth for results — every number in it is reproducible from an artifact in
this repository. For the current release candidate state, default settings,
capability skips, and reproduction commands, see [docs/CURRENT_STATE.md](docs/CURRENT_STATE.md).

## What's in this repository

```
vulsdetector-extension/vulsdetector/   The VS Code extension (TypeScript) — the product
finetune_v2/                           Fine-tuning pipeline for the local models
corpus/, phase0-3/                     The research pipeline: labelled corpus, resolvers, ablation, repair
validation/batch_v1/                   Blind human-review batch (batch_v2's answer key stays sealed)
CYCLE6_PLAN.md .. CYCLE9_PLAN.md        Dated research cycles — each states what was measured before
                                        anything was built, and what the measurement decided
FINDINGS.md                            The actual results, written up
PROJECT_HANDOFF_NOTES.md               Recovery notes for restoring a working dev environment
```

The extension is a neuro-symbolic pipeline:

```
Semgrep + Cppcheck (+ optional CodeQL)
  -> candidate findings, all of them visible (nothing is pre-filtered)
  -> evidence-contract pipeline (src/evidenceContract.ts + property packs)
     -> resolves the missing fact deterministically, or abstains and says why
  -> optional advisory AI triage (supports/refutes/needs_context; can never hide a finding)
  -> explainer model -> JSON explanation, taint flow, suggested fix
  -> deterministic verifier -> gcc/g++ syntax check -> Apply Suggested Fix
```

There is no ML pre-filter: an earlier design ran a local GraphCodeBERT
classifier ahead of the evidence-contract pipeline to suppress obvious noise —
it measured at the base rate (FINDINGS.md's chance-rate result) and was
dropped. Every scanner finding stays visible; only the evidence-contract
outcome and the optional advisory AI triage affect ranking, never
suppression.

The model never supplies a fact — every value comes from a deterministic
resolver reading the real source with a `file:line` citation. The model
chooses which questions to ask; the index answers them. Abstention is a
first-class outcome, not a failure — see FINDINGS.md §2.

## Getting the extension running

For Antigravity in a Linux cloud workspace, follow the
[cloud setup and iteration handoff](docs/ANTIGRAVITY_CLOUD.md). It uses the
committed setup scripts and the corrected large-repository accuracy plan.

### 1. Install prerequisites

```
Node.js LTS + npm
VS Code
Python 3.12+ (for Semgrep)
Semgrep            (pip install semgrep — runs natively on Windows, no WSL needed)
Cppcheck           (this dev machine uses the MSYS64 build at C:\msys64\ucrt64\bin\cppcheck.exe)
Ollama             (needed unless you change explainerProvider away from its "ollama" default — see step 3)
CodeQL CLI         (optional — see "What's deliberately not in git" below)
```

**Correction to older notes:** `PROJECT_HANDOFF_NOTES.md` says to run Semgrep
through WSL. This machine has no WSL installed; Semgrep runs natively on
Windows here (`pip install semgrep`, invoked as a Python module — see the
committed `.vscode/settings.json` for the exact command). If you're on a
fresh machine, install Semgrep with `pip` and don't bother with WSL.

### 2. Clone and build

```bash
git clone https://github.com/i221581/Vulsdetector-V2.git
cd Vulsdetector-V2/vulsdetector-extension/vulsdetector
npm install
npm run compile
```

Successful compile runs `tsc --noEmit`, `eslint src`, then `esbuild.js`.

### 3. Set up the LLM providers

The extension needs at least one explainer provider. **Default is
`"explainerProvider": "ollama"`** (`package.json`'s configuration schema and
`getProvider()`'s fallback in `src/extension.ts` both default to it) — a
local Ollama server is expected unless you change this setting. `"auto"` is
available as an option, not the default: it tries **Groq, falling back to
Gemini** on failure (`src/extension.ts`'s `requestAiTriage` / `askExplainer`
— the order is Groq-first, not Gemini-first). Cloud keys (`GEMINI_SECRET_KEY`
/ `GROQ_SECRET_KEY`) are set through VS Code SecretStorage — never put a key
in a settings file or commit it:

```
Command Palette -> "VulsDetector: Set Groq API Key"
Command Palette -> "VulsDetector: Set Gemini API Key"
```

Recommended models (see `PROJECT_HANDOFF_NOTES.md` for the full list):
Groq `openai/gpt-oss-120b`, Gemini `gemini-3.1-flash-lite`.

**Correction to older notes:** `PROJECT_HANDOFF_NOTES.md` also describes a
`"vulsdetector.classifierProvider": "huggingface"` setting that ran a local
GraphCodeBERT model (`.venv-hf-classifier/`, `models/hf-graphcodebert-vuln-classifier/`)
ahead of the pipeline. That config key does not exist in the current
`package.json` — grep confirms zero live references to `classifierProvider`,
`hfClassifierModelPath`, or `GraphCodeBERT` anywhere in `src/` or `scripts/`.
It was tried and measured at the base rate (see FINDINGS.md), then dropped
in favor of the evidence-contract pipeline plus optional advisory AI triage
described above. Skip `.venv-hf-classifier/` and the model weights entirely
unless you're specifically reproducing that earlier, superseded result.

### 4. Run it

```
Open vulsdetector-extension/vulsdetector in VS Code
Press F5 (opens an Extension Development Host)
Open a .c / .cpp / .h file
Run: "VulsDetector: Scan File"
```

Quick test file: `vulsdetector-extension/vulsdetector/tests/` has fixtures;
`test_semgrep.cpp` and `test_cwe22.cpp` at the repo root are quick smoke tests.

### 5. Verify the whole pipeline

```bash
cd vulsdetector-extension/vulsdetector
npm run accuracy:gate
```

This compiles, then runs the curated suite of ~20 test scripts plus both
evaluation harnesses and the soundness audit that `package.json`'s
`accuracy:gate` chains together — not literally every `*:test` script in
`package.json` (there are 60+; the rest are narrower, single-module suites
you run individually while working on that module). It's what "green" means
in every cycle plan.

## What's deliberately not in git, and how to get it back

`.gitignore` documents these with reasons. All are either regenerable or
downloadable — none of it is original work that could be lost.

| Missing | Size | How to get it |
|---|---:|---|
| `codeql/` (CLI) + `codeql-bundle-win64.tar.gz` | ~1.9GB | Download the CodeQL CLI bundle for your platform from GitHub, extract to `codeql/`. Only needed if `vulsdetector.enableCodeQL` is on. |
| `.venv-hf-classifier/`, `models/hf-graphcodebert-vuln-classifier/` | ~1.3GB combined | **Not needed to run the extension** — this was the local-classifier design measured at the base rate and dropped (see "Set up the LLM providers" above and FINDINGS.md). Only reconstruct these if you're specifically reproducing that superseded result. |
| `unseen_evaluation/repos_c/{jansson,libpng,toybox}` | ~700MB | The exact pinned checkouts every unseen-repo scan (v1–v46) is measured against: |

```bash
git clone https://github.com/akheron/jansson.git   unseen_evaluation/repos_c/jansson
git -C unseen_evaluation/repos_c/jansson checkout 851a2145e3256f2e67e5dfe24b0e456bf198b741

git clone https://github.com/pnggroup/libpng.git    unseen_evaluation/repos_c/libpng
git -C unseen_evaluation/repos_c/libpng checkout d1d0abeffede1cc898ddc3d0e600839cf026d749

git clone https://github.com/landley/toybox.git     unseen_evaluation/repos_c/toybox
git -C unseen_evaluation/repos_c/toybox checkout b7ec52ac35e075caffca5d330995d44e8dbfc8c3
```

(Origins and commits read directly from
`evaluation/results/external-repository-scan-unseen-c-v46.json`, which
records exactly what every scan was run against.)

**After cloning, generate the build configuration** — a bare checkout has none,
and without it the scanner cannot preprocess libpng or jansson and silently
reads ~11 files as empty (PIPELINE_STATUS.md §10.8):

```bash
npm --prefix vulsdetector-extension/vulsdetector run evaluation:prepare-build-config -- unseen_evaluation/repos_c
```

This writes `compile_commands.json` and a `.vulsdetector-generated/` directory
into each repository — both git-ignored, and neither touches a tracked file, so
the pinned checkouts stay byte-identical to their commit. `-- --clean` removes
them. toybox is skipped deliberately: it needs a POSIX libc to preprocess and
does not need preprocessing at all.

| Missing | Size | How to get it |
|---|---:|---|
| `real-repo/`, `real-repos/`, `synthetic-repos/`* | up to 500MB each | Cloned/generated fixture repos used in earlier calibration rounds. Not required to reproduce the current cycle 7–9 results — only `unseen_evaluation/repos_c/*` above is. |
| `phase0/repos/`, `phase0/index/` | ~14GB | The Phase 0 repository substrate (118 repos, 3.7M functions indexed). Reproducible from `phase0/checkout_manifest.jsonl` and `phase0/fetch_status.jsonl`, which record every repo, commit, and file selected — but there is no one-command re-fetch script yet. See `phase0/PHASE0.md`. |
| `juliet_evaluation/`, `datasets/*.zip` | ~1.4GB combined | The public Juliet C/C++ Test Suite v1.3. Download from the NIST SARD project page. |
| `VulsDetector-github/` | 8.3MB | Was a separate clone of this same project's GitHub mirror; not needed — you're already looking at the canonical copy. |

## Reproducing a specific result

Every cycle plan (`CYCLE6_PLAN.md` .. `CYCLE9_PLAN.md`) has its own
`## Verification` section with the exact commands. In general:

```bash
cd vulsdetector-extension/vulsdetector
npm run compile-tests && npm run soundness:audit    # mutation audit, fixtures + generated counter-examples
npm run accuracy:gate                                # full gate: precision 1.00 both ways, 0 unsafe refutations
node scripts/evaluate_external_repositories.cjs <path-to-unseen_evaluation/repos_c> --tag=<new-tag>
```

Cycle plans compare scans **by finding location**, not by raw count — the
scan is not perfectly bit-reproducible run to run (§4.7's noise caveat), so a
±1 finding difference between runs is expected and not a regression.

## A note on how this project works

Read `FINDINGS.md` §9 ("What comes next") and the most recent cycle plan
before proposing new work. The standing rule, established the hard way across
several cycles: **measure the blocked population before building anything**,
and write the plan's own counter-fixtures into the sizing probe, not just into
the test file — a sizing probe that skips this can be wrong by 3x (see
`CYCLE8_PLAN.md`, which was declined entirely on this basis).
