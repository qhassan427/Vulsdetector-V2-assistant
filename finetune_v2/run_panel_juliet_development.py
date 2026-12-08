"""Run the static analyzers on a prepared Juliet development snapshot."""

from __future__ import annotations

import argparse
import datetime
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from freeze_panel_juliet import ROOT, digest, json_document
from prepare_panel_juliet_development import COHORT_DIGEST

RULES = ROOT / "vulsdetector-extension/vulsdetector/rules/vulsdetector-semgrep-rules-v2.yaml"


def run_scan(evidence: Path, engine: str, argv: list[str]) -> dict:
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    try:
        result = subprocess.run(argv, cwd=evidence, capture_output=True, timeout=240)
        exit_code, stdout, stderr = result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired as error:
        exit_code, stdout, stderr = 124, error.stdout or b"", error.stderr or b""
    except OSError as error:
        exit_code, stdout, stderr = 127, b"", str(error).encode("utf-8")
    (evidence / f"{engine}.stdout").write_bytes(stdout)
    (evidence / f"{engine}.stderr").write_bytes(stderr)
    version = None
    if exit_code == 0:
        if engine == "semgrep":
            version = "Semgrep " + json.loads(stdout)["version"]
        else:
            version = subprocess.check_output([engine, "--version"], cwd=evidence, timeout=20).decode().strip()
    print(f"{engine}: {version or 'version unavailable'}, exit {exit_code}")
    return {"version": version, "exit": exit_code, "startedAt": started, "command": argv,
            "stdoutSha256": digest(stdout), "stderrSha256": digest(stderr)}


def scan(evidence: Path, rules: Path, holdout: dict | None = None) -> dict:
    evidence = evidence.resolve()
    split = "heldOut" if holdout else "development"
    labels_bytes = (evidence / "labels.json").read_bytes()
    labels = json.loads(labels_bytes)
    targets_bytes = (evidence / "targets.txt").read_bytes()
    targets = targets_bytes.decode("utf-8").splitlines()
    if (labels["split"] != split or labels["cohortSha256"] != COHORT_DIGEST
            or targets != sorted(labels["files"])):
        raise ValueError(f"Expected a prepared {split} snapshot and matching target inventory.")
    for file, info in labels["files"].items():
        candidate = (evidence / file).resolve()
        if (not candidate.is_relative_to(evidence / "src")
                or digest(candidate.read_bytes()) != info["sha256"]):
            raise ValueError("Juliet source drift or invalid path.")
    if sorted(path.relative_to(evidence).as_posix() for path in (evidence / "src").rglob("*")
              if path.is_file()) != targets:
        raise ValueError("Unexpected files in the Juliet scan tree.")
    for name, expected in labels["supportHeaders"].items():
        if Path(name).name != name or digest((evidence / "include" / name).read_bytes()) != expected:
            raise ValueError("Publisher include digest mismatch.")
    if (evidence / "scanner-receipt.json").exists():
        raise ValueError("A scanner receipt already exists. Prepare a fresh evidence directory.")
    commands = {
        "semgrep": ["semgrep", "scan", "--config", str(rules.resolve()), "--json", "--no-git-ignore",
                    "--no-rewrite-rule-ids", "--metrics=off", "--disable-version-check", "--jobs=2", "src"],
        "cppcheck": ["cppcheck", "--output-format=sarif", "--enable=warning", "--inconclusive",
                     "--check-level=normal", "--inline-suppr", "--quiet", "-Iinclude", "--file-list=targets.txt"],
    }
    receipt = {"labelSha256BeforeScan": digest(labels_bytes), "rulesSha256": digest(rules.read_bytes()),
               "targetListSha256": digest(targets_bytes)}
    if holdout:
        receipt["heldOut"] = holdout
    with ThreadPoolExecutor(max_workers=2) as pool:
        scans = {key: pool.submit(run_scan, evidence, key, command) for key, command in commands.items()}
        receipt["scans"] = {key: job.result() for key, job in scans.items()}
    (evidence / "scanner-receipt.json").write_bytes(json_document(receipt))
    if any(scan["exit"] != 0 for scan in receipt["scans"].values()):
        raise SystemExit(1)
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    scan(parser.parse_args().evidence, RULES)


if __name__ == "__main__":
    main()
