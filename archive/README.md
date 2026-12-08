# Archive

Nothing here is needed to build, run, or reproduce the current results.
It is kept because parts of it are evidence for how earlier conclusions were
reached, not because anything still depends on it.

**Archived 2026-08-13.** Before moving anything, every folder was checked
against `FINDINGS.md`, the cycle plans, and the extension's `src/` and
`scripts/`. Only folders with **zero** references were moved. If you are
looking for something that used to be at the repo root, it is in one of the
four folders below.

## experiments/ — 36 folders

Output from calibration rounds, dataset pilots, and ranking evaluations run
between roughly Phase 1 and cycle 5. Each was a one-off measurement whose
conclusion is already written up in `FINDINGS.md`; none is an input to
anything that still runs.

```
alert_calibration_round1..3          counterexample_calibration_round1..3
alert_dataset_* (10 folders)         real_patch_* (5 folders)
alert_level_stratified_pilot*        ranking_evaluation_* (6 folders)
megavul_patch_dataset*               juliet_analyzer_pilot
fixed_cppcheck_review_pool_v1        juliet_codeql_pilot, _small
```

`juliet_codeql_pilot/` is the largest thing in here (~226MB). Its
`database/` subfolder is a CodeQL database — mostly a copied MinGW toolchain
— and is gitignored rather than tracked.

## fixtures/ — old test corpora and fixture repositories

Superseded by `unseen_evaluation/repos_c/{jansson,libpng,toybox}`, which is
what every scan from v1 to v46 actually measures against.

```
real-repo/          9 cloned demo/vulnerable repos (~503MB, each with its own .git)
real-repos/         2 more of the same (~116MB)
synthetic-repos/    5 hand-written vulnerable projects (~62MB)
test-corpus/        CVE samples, baselines, clean samples (~193MB)
test-hook-repo/     git-hook integration test fixture
vulsdetector-repo-fixture/   small workspace fixture
```

Note: `real-repo/`, `real-repos/`, and `test-hook-repo/` contain nested
`.git` directories, which is why they were never tracked — git can only add
those as broken gitlinks.

## superseded/ — replaced by something current

```
VulsDetector-github/       A clone of this project's own GitHub mirror. Redundant:
                           the canonical copy is the repository you are reading.
vulsdetector-explainer/    The older standalone explainer artifact. The *Ollama
                           model* still called `vulsdetector-explainer` is a
                           different thing and still works — see the note below.
clutter_archive/           A previous, smaller cleanup attempt. Folded in here.
codeql-dbs/                Generated CodeQL databases. Zero references anywhere.
```

## scratch/ — loose files that accumulated at the repo root

```
shared_codex_output.md, shared_gemini_output.md   Pasted model output, kept as notes
test_semgrep.cpp, cppcheck-one.sarif              One-off smoke-test leftovers
vulsdetector-embedded-rules.yaml                  Byte-identical stale duplicate of
                                                  vulsdetector-extension/vulsdetector/
                                                  rules/vulsdetector-embedded-rules.yaml,
                                                  which is the copy the extension loads
codeql-bundle-win64.tar.gz                        657MB installer for the CodeQL CLI,
                                                  already extracted to codeql/
```

## What was deliberately NOT archived, and why

Some things look outdated but are still load-bearing. These stayed at the root
on purpose:

- **`models/`** — contains `hf-graphcodebert-vuln-classifier/`, which is the
  **current** classifier (`"classifierProvider": "huggingface"`). The two
  Ollama `Modelfile`s beside it are for a fallback provider that is still
  ~87 live references in `src/extension.ts`; archiving them would remove a
  working feature, not clutter.
- **`finetune_v2/`** — cited in `FINDINGS.md`'s reproduction appendix
  (`python finetune_v2/build_corpus.py`, `code_missing_facts.py`).
- **`processed_v5/`, `nvd_cache/`, `megavul*.json`** — inputs to the
  fine-tuning and enrichment pipeline; referenced in 8, 2, and several files
  respectively.
- **`corpus/`, `phase0-3/`, `validation/`** — the research pipeline itself,
  cited throughout (`corpus` alone appears 47 times in the docs).
- **`vulsdetector-semgrep-rules-v2.yaml`** at the root — this one *is* live:
  `.vscode/settings.json` points `vulsdetector.semgrepRulesPath` directly at
  it. Only the `embedded-rules` duplicate was archived, not this.

## About "WSL stuff"

There was nothing to archive. `iris/` — the folder the old handoff notes
referenced for both the CodeQL binary and a Groq key file — **no longer
exists** on this machine. WSL itself is not installed either. That was purely
a documentation problem: `PROJECT_HANDOFF_NOTES.md` still described a
WSL-based setup that had already been replaced by native-Windows Semgrep and
CodeQL. Those sections are now corrected in place, with the original text kept
in collapsed blocks.
