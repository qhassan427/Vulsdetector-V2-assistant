# Alert Dataset Pilot

`build_alert_dataset.py` streams MegaVul vulnerable/fixed function pairs and
runs the project Semgrep rules and Cppcheck on both versions. It produces
conservative patch-derived true positives and a separate review queue.

On Windows systems where Application Control blocks Semgrep's generated EXE
shim, the script automatically invokes the installed Semgrep Python entry point.
No security-policy bypass is required.

`--extract-only` now also produces `patch_proxy_examples.jsonl`, so scalable
paired training data does not depend on Semgrep coverage. Semgrep alerts remain
an optional, more deployment-aligned layer.

## First run

From `D:\FYP\finetune_v2`:

```powershell
python .\build_alert_dataset.py --limit 100 \
  --semgrep-command "C:\Users\sfaiq\AppData\Local\Python\pythoncore-3.14-64\Scripts\semgrep.exe"
```

PowerShell uses the backtick rather than `\` for multiline commands, so the
simplest copy-paste form is:

```powershell
python .\build_alert_dataset.py --limit 100 --semgrep-command "C:\Users\sfaiq\AppData\Local\Python\pythoncore-3.14-64\Scripts\semgrep.exe"
```

For a more informative targeted pilot, select CWEs covered by the current
rules:

```powershell
python .\build_alert_dataset.py --limit 100 --cwe CWE-119 --cwe CWE-120 --cwe CWE-125 --cwe CWE-416 --cwe CWE-415 --cwe CWE-78 --cwe CWE-22 --cwe CWE-476 --force --semgrep-command "C:\Users\sfaiq\AppData\Local\Python\pythoncore-3.14-64\Scripts\semgrep.exe"
```

Add the official Semgrep Registry C/security-audit packs for broader discovery:

```powershell
python .\build_alert_dataset.py --limit 100 --cwe CWE-119 --cwe CWE-120 --cwe CWE-125 --cwe CWE-416 --cwe CWE-415 --cwe CWE-78 --cwe CWE-22 --cwe CWE-476 --semgrep-config p/c --semgrep-config p/security-audit --force --semgrep-command "C:\Users\sfaiq\AppData\Local\Python\pythoncore-3.14-64\Scripts\semgrep.exe"
```

The default output directory is `D:\FYP\alert_dataset_pilot`. Use `--force`
to replace a prior pilot or pass a different `--output` path.

## Outputs

- `stats.json`: small summary to share first.
- `pairs_manifest.jsonl`: pair metadata and patches without full source text.
- `before_alerts.jsonl` and `after_alerts.jsonl`: normalized raw findings.
- `auto_labelled.jsonl`: strict patch/CWE/location matched positives.
- `needs_review.jsonl`: ambiguous alerts; these are not silently labelled.
- `patch_proxy_examples.jsonl`: paired vulnerable/fixed target-CWE examples for
  representation training. These are marked `evaluation_eligible: false` and
  must never be used as the final alert-level benchmark.

An alert is automatically accepted only when its CWE matches MegaVul, it
overlaps changed vulnerable lines, and the rule disappears in the fixed
function. Persistent fixed-version alerts are retained as evidence but are not
automatically called false positives.

## Useful options

```text
--limit N                 Number of eligible pairs to process
--offset N                Continue with a later slice of MegaVul
--cwe CWE-N               Include only a target CWE; repeat as needed
--semgrep-config CONFIG    Add a local or Registry ruleset; repeat as needed
--cppcheck-command CMD     Override the Cppcheck executable or command prefix
--no-cppcheck              Disable Cppcheck and run Semgrep only
--max-per-repo N           Cap selected pairs from one repository
--extract-only            Test streaming/extraction without Semgrep
--keep-temporary-files    Retain generated function files
--force                   Replace output from a previous run
```

Start with 100 records. Share `stats.json` and a few lines from
`needs_review.jsonl`; those results will show whether rule coverage, CWE
mapping, or patch matching should be improved before scaling up.

## Current dual-analyzer labeling gate

Run this 250-pair, repository-capped pilot from PowerShell. It can take long
enough that it should be run directly by the user rather than inside an LLM
session:

```powershell
python D:\FYP\finetune_v2\build_alert_dataset.py --limit 250 --max-per-repo 30 --cwe CWE-119 --cwe CWE-120 --cwe CWE-121 --cwe CWE-122 --cwe CWE-125 --cwe CWE-190 --cwe CWE-191 --cwe CWE-415 --cwe CWE-416 --cwe CWE-476 --cwe CWE-78 --output D:\FYP\alert_dataset_dual_analyzer_pilot --force
```

After it completes, combine the real patch alerts with the Juliet pilot and
create a leakage-safe, repository/family-grouped review set:

```powershell
python D:\FYP\finetune_v2\build_stratified_alert_pilot.py --input D:\FYP\juliet_analyzer_pilot\normalized_alerts.jsonl --input D:\FYP\alert_dataset_dual_analyzer_pilot\auto_labelled.jsonl --input D:\FYP\alert_dataset_dual_analyzer_pilot\needs_review.jsonl --output D:\FYP\alert_level_stratified_pilot_v2 --target 250 --max-per-stratum 20 --force
```

## Full MegaVul export

Use the dedicated streaming exporter for the entire 2.67 GB file. It writes
bounded shards and does not retain the full dataset in memory:

```powershell
python .\export_megavul_patch_dataset.py --output D:\FYP\megavul_patch_dataset
```

Use `--force` only when intentionally replacing a previous export. A smaller
end-to-end test can be run with `--max-pairs 1000`.
