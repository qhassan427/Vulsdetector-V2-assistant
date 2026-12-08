#!/usr/bin/env python3
"""
Split Integrity & Pilot Benchmark Validator for VulsDetector.

Enforces:
1. Manifest schema correctness & 40-character commit hash format.
2. Exact four-project pilot split allocation.
3. Checked-out workspace commit alignment and git origin matching.
4. Absence of VulsDetector ranking scores, tiers, or verdicts in blind packets.
5. Absolute separation of sealed test labels (libarchive).
6. Exact alert count sampling (10 alerts per project).
7. Alert ID uniqueness across the benchmark.
8. Sample metadata alignment with its project manifest.
"""

import json
import os
import sys
import re
import subprocess
import hashlib
import xml.etree.ElementTree as ET
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
MANIFESTS_DIR = BASE_DIR / "evaluation" / "manifests"
RAW_DIR = BASE_DIR / "evaluation" / "pilot" / "raw"
SAMPLED_DIR = BASE_DIR / "evaluation" / "pilot" / "sampled"
SEALED_DIR = BASE_DIR / "evaluation" / "datasets" / "sealed"
WORKSPACE_DIR = BASE_DIR / ".vulsdetector-tmp" / "evaluation-projects"
RULES_PATH = BASE_DIR / "rules" / "vulsdetector-semgrep-rules-v2.yaml"
REQUIRED_MANIFEST_FIELDS = {
    "schema_version", "project", "repository", "commit", "split", "language",
    "license", "local_directory", "target_alerts", "scanner_rules_sha256", "collection_status"
}
SUPPORTED_SECURITY_CWES = {
    "CWE-22", "CWE-78", "CWE-119", "CWE-120", "CWE-121", "CWE-122",
    "CWE-124", "CWE-125", "CWE-126", "CWE-127", "CWE-134", "CWE-170",
    "CWE-190", "CWE-191", "CWE-401", "CWE-415", "CWE-416", "CWE-467",
    "CWE-476", "CWE-787", "CWE-788", "CWE-798"
}
EXCLUDED_PARTS = {"test", "tests", "example", "examples", "third_party", "vendor", "build", "cmake", "fuzz", "fuzzing"}
EXPECTED_PROJECT_COUNT = 4
EXPECTED_TOTAL_ALERTS = 40
EXPECTED_SPLIT_COUNTS = {"development": 2, "validation": 1, "sealed_test": 1}


def log_pass(msg: str):
    print(f"[PASS] {msg}")


def log_fail(msg: str):
    print(f"[FAIL] {msg}")


def validate_manifests():
    errors = []
    projects = set()
    split_counts = {}
    manifest_files = list(MANIFESTS_DIR.glob("*.json"))
    manifest_files = [f for f in manifest_files if f.name != "schema.json"]

    if not manifest_files:
        errors.append("No manifest files found in evaluation/manifests/")
        return errors

    for manifest_path in manifest_files:
        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception as e:
            errors.append(f"Failed to parse {manifest_path.name}: {e}")
            continue

        proj = data.get("project")
        commit = data.get("commit", "")
        split = data.get("split")
        target_alerts = data.get("target_alerts")

        missing = REQUIRED_MANIFEST_FIELDS - set(data)
        if missing:
            errors.append(f"{manifest_path.name}: Missing required fields: {sorted(missing)}")

        if data.get("schema_version") != 1:
            errors.append(f"{manifest_path.name}: schema_version must be 1")
        if not str(data.get("repository", "")).startswith("https://github.com/"):
            errors.append(f"{manifest_path.name}: repository must be a pinned GitHub HTTPS origin")

        if not proj:
            errors.append(f"{manifest_path.name}: Missing 'project' field")
        elif proj in projects:
            errors.append(f"Project '{proj}' appears in multiple manifest files")
        else:
            projects.add(proj)

        if not re.match(r"^[0-9a-fA-F]{40}$", str(commit)):
            errors.append(f"{manifest_path.name}: Commit '{commit}' is not a valid 40-character hex hash")

        if split not in ["development", "validation", "sealed_test", "expanded"]:
            errors.append(f"{manifest_path.name}: Invalid split '{split}'")
        else:
            split_counts[split] = split_counts.get(split, 0) + 1

        if target_alerts != 10:
            errors.append(f"{manifest_path.name}: Expected target_alerts=10, got {target_alerts}")

        expected_rules_hash = hashlib.sha256(RULES_PATH.read_bytes()).hexdigest()
        if data.get("scanner_rules_sha256") != expected_rules_hash:
            errors.append(f"{manifest_path.name}: scanner rules hash does not match production rules")

    if len(manifest_files) != EXPECTED_PROJECT_COUNT:
        errors.append(
            f"Pilot must contain exactly {EXPECTED_PROJECT_COUNT} project manifests, found {len(manifest_files)}"
        )
    if split_counts != EXPECTED_SPLIT_COUNTS:
        errors.append(
            f"Pilot split allocation must be {EXPECTED_SPLIT_COUNTS}, found {split_counts}"
        )

    if not errors:
        log_pass(f"Validated {len(manifest_files)} manifest schemas and commit formats.")
    return errors


def validate_checkouts():
    errors = []
    manifest_files = [f for f in MANIFESTS_DIR.glob("*.json") if f.name != "schema.json"]

    for manifest_path in manifest_files:
        with open(manifest_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        local_dir = WORKSPACE_DIR / data.get("local_directory", "")
        expected_commit = data.get("commit", "").lower()
        expected_repo = data.get("repository", "").lower()

        if local_dir.exists() and (local_dir / ".git").exists():
            try:
                actual_commit = subprocess.check_output(
                    ["git", "rev-parse", "HEAD"], cwd=local_dir, text=True
                ).strip().lower()
                if actual_commit != expected_commit:
                    errors.append(
                        f"Project '{data['project']}': Checked-out commit ({actual_commit}) does not match manifest commit ({expected_commit})"
                    )

                actual_origin = subprocess.check_output(
                    ["git", "config", "--get", "remote.origin.url"], cwd=local_dir, text=True
                ).strip().lower()

                def normalize_origin(value):
                    value = value.rstrip("/")
                    return value[:-4] if value.endswith(".git") else value

                if normalize_origin(actual_origin) != normalize_origin(expected_repo):
                    errors.append(
                        f"Project '{data['project']}': Checked-out origin ({actual_origin}) does not match manifest repository ({expected_repo})"
                    )
            except Exception as e:
                errors.append(f"Failed git check for '{data['project']}': {e}")
        else:
            if data.get("collection_status") != "pending":
                errors.append(f"Project '{data['project']}': checkout missing despite status {data.get('collection_status')}")

    if not errors:
        log_pass("Validated checkout commit and origin alignment for cloned repositories.")
    return errors


def validate_raw_scans():
    errors = []
    manifests = [f for f in MANIFESTS_DIR.glob("*.json") if f.name != "schema.json"]
    for manifest_path in manifests:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        project = data["project"]
        semgrep_path = RAW_DIR / f"{project}-semgrep.json"
        cppcheck_path = RAW_DIR / f"{project}-cppcheck.xml"
        metadata_path = RAW_DIR / f"{project}-scan-metadata.json"
        if not semgrep_path.exists():
            errors.append(f"{project}: missing raw Semgrep inventory")
        else:
            try:
                semgrep = json.loads(semgrep_path.read_text(encoding="utf-8"))
                if not isinstance(semgrep.get("results"), list):
                    errors.append(f"{project}: Semgrep inventory has no results array")
            except Exception as exc:
                errors.append(f"{project}: invalid Semgrep JSON: {exc}")
        if not cppcheck_path.exists():
            errors.append(f"{project}: missing raw Cppcheck inventory")
        else:
            try:
                ET.parse(cppcheck_path)
            except Exception as exc:
                errors.append(f"{project}: invalid Cppcheck XML: {exc}")
        if not metadata_path.exists():
            errors.append(f"{project}: missing scan metadata")
        else:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            if metadata.get("commit") != data.get("commit"):
                errors.append(f"{project}: scan metadata commit mismatch")
            if metadata.get("scanner_rules_sha256") != data.get("scanner_rules_sha256"):
                errors.append(f"{project}: scan metadata rules hash mismatch")
    if not errors:
        log_pass("Validated raw Semgrep/Cppcheck inventories and scanner metadata.")
    return errors


def validate_sampled_and_blind_packets():
    errors = []
    forbidden_keys = {
        "score",
        "ranking_score",
        "confidence_tier",
        "tier",
        "validator_verdict",
        "semantic_verdict",
        "explanation",
        "suggested_fix",
        "ground_truth_label",
        "label"
    }

    alert_ids = set()
    manifests = [f for f in MANIFESTS_DIR.glob("*.json") if f.name != "schema.json"]
    manifest_by_project = {
        data["project"]: data
        for data in (json.loads(f.read_text(encoding="utf-8")) for f in manifests)
    }
    expected_sample_files = {
        SAMPLED_DIR / f"{project}-sample.json" for project in manifest_by_project
    }
    actual_sample_files = set(SAMPLED_DIR.glob("*-sample.json"))
    missing_samples = expected_sample_files - actual_sample_files
    extra_samples = actual_sample_files - expected_sample_files
    for sample_file in sorted(missing_samples):
        errors.append(f"Missing sampled packet: {sample_file.name}")
    for sample_file in sorted(extra_samples):
        errors.append(f"Unexpected sampled packet not represented by a manifest: {sample_file.name}")

    total_alerts = 0
    for sample_file in sorted(expected_sample_files & actual_sample_files):
        try:
            with open(sample_file, "r", encoding="utf-8") as f:
                packet_data = json.load(f)
        except Exception as e:
            errors.append(f"Failed to parse sampled file {sample_file.name}: {e}")
            continue

        project = sample_file.name.removesuffix("-sample.json")
        manifest = manifest_by_project[project]
        alerts = packet_data.get("alerts", [])
        total_alerts += len(alerts)
        if len(alerts) != 10:
            errors.append(f"{sample_file.name}: Sampled packet must contain exactly 10 alerts, found {len(alerts)}")
        if packet_data.get("project") != project:
            errors.append(f"{sample_file.name}: top-level project does not match filename")
        if packet_data.get("commit") != manifest.get("commit"):
            errors.append(f"{sample_file.name}: top-level commit does not match manifest")
        if packet_data.get("split") != manifest.get("split"):
            errors.append(f"{sample_file.name}: top-level split does not match manifest")
        if packet_data.get("alerts_sampled") != len(alerts):
            errors.append(f"{sample_file.name}: alerts_sampled does not match alerts array length")

        for alert in alerts:
            alert_id = alert.get("id") or alert.get("anonymous_review_id")
            if not alert_id:
                errors.append(f"{sample_file.name}: Alert missing unique ID")
            elif alert_id in alert_ids:
                errors.append(f"Duplicate alert ID found across benchmark: {alert_id}")
            else:
                alert_ids.add(alert_id)

            if alert.get("project") != project:
                errors.append(f"{sample_file.name} alert {alert_id}: project does not match packet")
            if alert.get("commit") != manifest.get("commit"):
                errors.append(f"{sample_file.name} alert {alert_id}: commit does not match manifest")

            for key in alert.keys():
                if key.lower() in forbidden_keys:
                    errors.append(f"{sample_file.name} alert {alert_id}: Contaminated with ranking field '{key}'")

            if alert.get("cwe") not in SUPPORTED_SECURITY_CWES:
                errors.append(f"{sample_file.name} alert {alert_id}: Unsupported or non-security CWE {alert.get('cwe')}")
            parts = {part.lower() for part in Path(str(alert.get("file", "")).replace("\\", "/")).parts}
            if parts & EXCLUDED_PARTS or any("fuzz" in part for part in parts):
                errors.append(f"{sample_file.name} alert {alert_id}: Source path is excluded from production sampling")
            code_slice = str(alert.get("code_slice", "")).strip()
            if not code_slice:
                errors.append(f"{sample_file.name} alert {alert_id}: Missing source context")
            elif code_slice.lower() == "requires login":
                errors.append(
                    f"{sample_file.name} alert {alert_id}: Source context is a scanner login placeholder"
                )

    if total_alerts != EXPECTED_TOTAL_ALERTS:
        errors.append(
            f"Pilot must contain exactly {EXPECTED_TOTAL_ALERTS} sampled alerts, found {total_alerts}"
        )
    if len(alert_ids) != EXPECTED_TOTAL_ALERTS:
        errors.append(
            f"Pilot must contain exactly {EXPECTED_TOTAL_ALERTS} unique alert IDs, found {len(alert_ids)}"
        )

    if not errors:
        log_pass(
            f"Validated {total_alerts} blind alerts, ranking-neutrality, metadata alignment, and ID uniqueness."
        )
    return errors


def main():
    print("=== VulsDetector Pilot Benchmark Integrity Validator ===")
    all_errors = []

    all_errors.extend(validate_manifests())
    all_errors.extend(validate_checkouts())
    all_errors.extend(validate_raw_scans())
    all_errors.extend(validate_sampled_and_blind_packets())

    if all_errors:
        print("\n=== VALIDATION FAILED ===")
        for err in all_errors:
            log_fail(err)
        sys.exit(1)
    else:
        print("\n=== VALIDATION SUCCESSFUL: All pilot integrity checks passed ===")
        sys.exit(0)


if __name__ == "__main__":
    main()
