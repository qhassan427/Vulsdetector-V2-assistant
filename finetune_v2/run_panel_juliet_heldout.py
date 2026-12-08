"""Lock and run the paired comparison on the frozen Juliet held-out split."""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from freeze_panel_juliet import ARCHIVE_SHA256, ROOT, digest, json_document
from prepare_panel_juliet_development import COHORT, COHORT_DIGEST, prepare
from run_panel_juliet_development import RULES, scan

EXTENSION = RULES.parents[1]
SCORER = EXTENSION / "scripts/score_panel_juliet_development.cjs"
VARIANTS = ("original", "candidate")
HARNESS = [
    Path(__file__).resolve(),
    ROOT / "finetune_v2/freeze_panel_juliet.py",
    ROOT / "finetune_v2/juliet_inventory.py",
    ROOT / "finetune_v2/juliet_label_regions.py",
    ROOT / "finetune_v2/prepare_panel_juliet_development.py",
    ROOT / "finetune_v2/run_panel_juliet_development.py",
    SCORER,
    SCORER.with_name("score_panel_evaluation.cjs"),
    SCORER.with_name("score_published_benchmark.cjs"),
    SCORER.parent / "lib/probeRecord.cjs",
]


def read(path: Path) -> dict:
    return json.loads(path.read_bytes())


def file_hash(path: Path) -> str:
    return digest(path.read_bytes())


def write_new(path: Path, data: dict) -> None:
    with path.open("xb") as out:
        out.write(json_document(data))


def timestamp() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def build_identity() -> dict:
    modules = sorted((EXTENSION / "out").rglob("*.js"))
    if not modules:
        raise ValueError("The compiled evaluator is missing. Run npm run compile-tests.")
    files = {file.relative_to(ROOT).as_posix(): file_hash(file) for file in modules}
    return {
        "compiledModules": len(files), "compiledSha256": digest(json_document(files)),
        "harness": {file.relative_to(ROOT).as_posix(): file_hash(file) for file in HARNESS},
        "node": subprocess.check_output(["node", "--version"], timeout=30).decode().strip(),
    }


def scanner_versions() -> dict:
    env = {**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0"}
    raw = subprocess.check_output(["semgrep", "--version"], env=env, timeout=45).decode().strip()
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", raw):
        raise ValueError(f"Could not bind the Semgrep version: {raw!r}")
    return {
        "semgrep": "Semgrep " + raw,
        "cppcheck": subprocess.check_output(["cppcheck", "--version"], timeout=30).decode().strip(),
    }


def original_rules(ref: str, expected: str) -> bytes:
    if not re.fullmatch(r"[a-f0-9]{40}", ref):
        raise ValueError("Supply the full original Git commit ID.")
    blob = subprocess.check_output([
        "git", "--no-replace-objects", "show", f"{ref}:{RULES.relative_to(ROOT).as_posix()}"
    ], cwd=ROOT, timeout=30)
    crlf = blob.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    for data in (blob, crlf):
        if digest(data) == expected:
            return data
    raise ValueError("Original rule snapshot differs from its development scan.")


def lock(directory: Path, baseline_ref: str, original_dev: Path, candidate_dev: Path) -> None:
    dev = {"original": original_dev, "candidate": candidate_dev}
    receipts = {name: read(folder / "scanner-receipt.json") for name, folder in dev.items()}
    reports = {name: read(folder / "baseline.json") for name, folder in dev.items()}
    versions = scanner_versions()
    rules = {name: receipt["rulesSha256"] for name, receipt in receipts.items()}
    for name, receipt in receipts.items():
        report = reports[name]
        if (report["split"] != "development" or report["cohortSha256"] != COHORT_DIGEST
                or report["coverage"]["provisional"]
                or report["scannerReceiptSha256"] != file_hash(dev[name] / "scanner-receipt.json")
                or report["labelsSha256"] != receipt["labelSha256BeforeScan"]
                or set(receipt["scans"]) != set(versions)
                or any(scan["version"] != versions[engine] or scan["exit"] != 0
                       for engine, scan in receipt["scans"].items())):
            raise ValueError(f"{name} development evidence is inconsistent.")
    if (reports["original"]["labelsSha256"] != reports["candidate"]["labelsSha256"]
            or receipts["original"]["targetListSha256"] != receipts["candidate"]["targetListSha256"]
            or rules["candidate"] != file_hash(RULES) or rules["candidate"] == rules["original"]):
        raise ValueError("Lock requires the same development inputs and both tested rule snapshots.")
    data = {"original": original_rules(baseline_ref, rules["original"]), "candidate": RULES.read_bytes()}
    directory.mkdir(parents=True, exist_ok=False)
    for name, snapshot in data.items():
        (directory / f"{name}.yaml").write_bytes(snapshot)
    write_new(directory / "lock.json", {
        "schemaVersion": 1, "split": "heldOut", "lockedAt": timestamp(),
        "cohortSha256": COHORT_DIGEST, "cohortFileSha256": file_hash(COHORT), "archiveSha256": ARCHIVE_SHA256,
        "cases": 120, "originalRulesCommit": baseline_ref, "rules": rules, "build": build_identity(),
        "scanners": versions,
        "developmentReports": {name: file_hash(folder / "baseline.json") for name, folder in dev.items()},
        "protocol": {
            "design": "paired rule-bundle comparison with identical source, labels, scanner settings and scorer",
            "primaryMetric": "positive-region recall over all 120 published positive case regions",
            "secondaryMetrics": ["paired gains and losses", "compatible alerts in safe spans",
                                 "decisive coverage and precision", "unsafe refutations", "top-K true alert yield"],
            "coverageGate": "both scans complete with no unaccounted parse diagnostics",
        },
    })
    print(f"Locked both rule bundles: {file_hash(directory / 'lock.json')}", flush=True)


def check_lock(directory: Path, manifest: dict) -> None:
    if (manifest["schemaVersion"] != 1 or manifest["split"] != "heldOut"
            or manifest["cohortSha256"] != COHORT_DIGEST or manifest["cohortFileSha256"] != file_hash(COHORT)
            or manifest["archiveSha256"] != ARCHIVE_SHA256
            or manifest["build"] != build_identity()
            or set(manifest["rules"]) != set(VARIANTS)
            or any(file_hash(directory / f"{name}.yaml") != manifest["rules"][name] for name in VARIANTS)
            or manifest["scanners"] != scanner_versions()):
        raise ValueError("Implementation lock differs from the current study inputs.")


def paired(reports: dict) -> dict:
    original, candidate = (reports[name] for name in VARIANTS)
    matched_keys = ("cohortSha256", "labelsSha256", "input")
    if any(original[key] != candidate[key] for key in matched_keys) or any(
        report["coverage"]["provisional"] or report["input"]["cases"] != 120 for report in reports.values()
    ):
        raise ValueError("Held-out pair has differing inputs or incomplete scan coverage.")
    left, right = (
        {row["caseId"] for row in reports[name]["rows"] if row["status"] == "true"}
        for name in VARIANTS
    )
    return {
        "positiveRegionCases": 120, "both": len(left & right), "candidateOnly": len(right - left),
        "originalOnly": len(left - right), "neither": 120 - len(left | right),
        "variants": {
            name: {"detection": report["detection"], "coverage": report["coverage"],
                   "currentAssessment": report["arms"]["current"]["binary"],
                   "contextOffAssessment": report["arms"]["contextOff"]["binary"],
                   "topK": {key: arm["topK"] for key, arm in report["arms"].items()}}
            for name, report in reports.items()
        },
    }


def evaluate(directory: Path, archive: Path) -> None:
    path = directory / "lock.json"
    manifest = read(path)
    check_lock(directory, manifest)
    if not archive.is_file():
        raise ValueError("The pinned Juliet archive is unavailable.")
    lock_sha = file_hash(path)
    write_new(directory / "opened.json", {"lockSha256": lock_sha, "openedAt": timestamp()})
    original, candidate = (directory / name for name in VARIANTS)
    prepare(archive, original, "heldOut")
    shutil.copytree(original, candidate)
    reports = {}
    for name in VARIANTS:
        stage = directory / name
        receipt = scan(stage, directory / f"{name}.yaml", {"lockSha256": lock_sha, "variant": name})
        if receipt["rulesSha256"] != manifest["rules"][name] or any(
            scan["version"] != manifest["scanners"][key] for key, scan in receipt["scans"].items()
        ):
            raise ValueError(f"{name} scan differs from the implementation lock.")
        subprocess.run(["node", str(SCORER), str(stage), str(path)], cwd=ROOT, check=True, timeout=180)
        reports[name] = read(stage / "baseline.json")
    check_lock(directory, manifest)
    write_new(directory / "comparison.json", {
        "schemaVersion": 1, "split": "heldOut", "lockSha256": lock_sha,
        "completedAt": timestamp(),
        "reportSha256": {name: file_hash(directory / name / "baseline.json") for name in VARIANTS},
        **paired(reports),
    })
    print(f"Published paired held-out result: {directory / 'comparison.json'}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    freeze = commands.add_parser("lock")
    freeze.add_argument("directory", type=Path)
    freeze.add_argument("--baseline-ref", required=True)
    freeze.add_argument("--original-development", type=Path, required=True)
    freeze.add_argument("--candidate-development", type=Path, required=True)
    evaluation = commands.add_parser("evaluate")
    evaluation.add_argument("directory", type=Path)
    evaluation.add_argument("--archive", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "lock":
        lock(args.directory.resolve(), args.baseline_ref, args.original_development, args.candidate_development)
    else:
        evaluate(args.directory.resolve(), args.archive.resolve())


if __name__ == "__main__":
    main()
