#!/usr/bin/env python3
"""
Staged Pilot Benchmark Setup Script for VulsDetector.

Stages:
  clone  - Clone repositories into .vulsdetector-tmp/evaluation-projects/ and checkout pinned commits.
  scan   - Execute Semgrep and Cppcheck scanners, saving raw inventories in evaluation/pilot/raw/.
  sample - Deduplicate, group, and deterministically sample 10 alerts per project without ranking bias.
  blind  - Create blind review packets and isolate sealed test labels (libarchive).
"""

import argparse
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
MANIFESTS_DIR = BASE_DIR / "evaluation" / "manifests"
RAW_DIR = BASE_DIR / "evaluation" / "pilot" / "raw"
SAMPLED_DIR = BASE_DIR / "evaluation" / "pilot" / "sampled"
PREFLIGHT_DIR = BASE_DIR / "evaluation" / "pilot" / "preflight"
SEALED_DIR = BASE_DIR / "evaluation" / "datasets" / "sealed"
WORKSPACE_DIR = BASE_DIR / ".vulsdetector-tmp" / "evaluation-projects"
SEMGREP_RULES_PATH = BASE_DIR / "rules" / "vulsdetector-semgrep-rules-v2.yaml"

CANDIDATE_POOL = {
    "libssh2": {"repo": "https://github.com/libssh2/libssh2.git", "language": "C"},
    "memcached": {"repo": "https://github.com/memcached/memcached.git", "language": "C"},
    "assimp": {"repo": "https://github.com/assimp/assimp.git", "language": "C++"},
    "botan": {"repo": "https://github.com/randombit/botan.git", "language": "C++"},
    "ArduinoJson": {"repo": "https://github.com/bblanchon/ArduinoJson.git", "language": "C++"},
    "nginx": {"repo": "https://github.com/nginx/nginx.git", "language": "C"},
    "hiredis": {"repo": "https://github.com/redis/hiredis.git", "language": "C"},
    "jsoncpp": {"repo": "https://github.com/open-source-parsers/jsoncpp.git", "language": "C++"},
    "leveldb": {"repo": "https://github.com/google/leveldb.git", "language": "C++"},
    "libwebsockets": {"repo": "https://github.com/warmcat/libwebsockets.git", "language": "C"},
    "mosquitto": {"repo": "https://github.com/eclipse-mosquitto/mosquitto.git", "language": "C"},
}

EXCLUDED_PARTS = {
    ".git", "build", "cmake", "doc", "docs", "example", "examples",
    "fuzz", "fuzzing", "test", "tests", "third_party", "vendor"
}
SUPPORTED_SECURITY_CWES = {
    "CWE-22", "CWE-78", "CWE-119", "CWE-120", "CWE-121", "CWE-122",
    "CWE-124", "CWE-125", "CWE-126", "CWE-127", "CWE-134", "CWE-170",
    "CWE-190", "CWE-191", "CWE-401", "CWE-415", "CWE-416", "CWE-467",
    "CWE-476", "CWE-787", "CWE-788", "CWE-798"
}

DEFAULT_SEED = 42


def is_excluded_path(path_value):
    normalized = Path(str(path_value).replace("\\", "/"))
    parts = [part.lower() for part in normalized.parts]
    directory_parts = parts[:-1]
    if any(
        part in EXCLUDED_PARTS
        or "fuzz" in part
        or re.match(r"^(?:test|tests|demo|example|examples|sample|samples)(?:[-_].*)?$", part)
        for part in directory_parts
    ):
        return True
    basename = normalized.name.lower()
    return (
        re.search(r"(?:^|[-_.])(test|tests|demo|example|sample)(?:[-_.]|$)", basename) is not None
        or basename.endswith("test.cpp")
        or basename.endswith("tests.cpp")
    )


def ensure_directories():
    MANIFESTS_DIR.mkdir(parents=True, exist_ok=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    SAMPLED_DIR.mkdir(parents=True, exist_ok=True)
    PREFLIGHT_DIR.mkdir(parents=True, exist_ok=True)
    SEALED_DIR.mkdir(parents=True, exist_ok=True)
    WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)


def get_manifests():
    manifests = []
    for manifest_path in MANIFESTS_DIR.glob("*.json"):
        if manifest_path.name == "schema.json":
            continue
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifests.append((manifest_path, json.load(f)))
    return manifests


def update_manifest(manifest_path, data):
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def stage_clone():
    print("=== Stage: CLONE ===")
    ensure_directories()
    manifests = get_manifests()

    for manifest_path, manifest in manifests:
        proj = manifest["project"]
        repo = manifest["repository"]
        commit = manifest["commit"]
        local_dir_name = manifest["local_directory"]
        target_dir = WORKSPACE_DIR / local_dir_name

        print(f"\nProcessing project: {proj}")
        if not target_dir.exists():
            print(f"Cloning {repo} into {target_dir}...")
            subprocess.run(["git", "clone", repo, str(target_dir)], check=True)
        else:
            print(f"Directory {target_dir} already exists.")

        print(f"Checking out pinned commit: {commit}")
        subprocess.run(["git", "checkout", commit], cwd=target_dir, check=True)

        manifest["collection_status"] = "cloned"
        update_manifest(manifest_path, manifest)
        print(f"[OK] {proj} checked out at {commit}")


def collect_source_files(target_dir):
    extensions = {".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".hh", ".hxx"}
    files = []
    for p in target_dir.rglob("*"):
        if p.is_file() and p.suffix.lower() in extensions:
            rel = p.relative_to(target_dir)
            if is_excluded_path(rel):
                continue
            files.append(str(rel))
    return sorted(files)


def tool_version(command):
    result = subprocess.run(
        [command, "--version"], capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=False
    )
    return (result.stdout or result.stderr).strip().splitlines()[0]


def stage_scan():
    print("=== Stage: SCAN ===")
    ensure_directories()
    manifests = get_manifests()

    for manifest_path, manifest in manifests:
        proj = manifest["project"]
        local_dir_name = manifest["local_directory"]
        target_dir = WORKSPACE_DIR / local_dir_name

        if not target_dir.exists():
            print(f"[SKIP] Directory for {proj} does not exist. Run clone first.")
            continue

        raw_cppcheck_xml_path = RAW_DIR / f"{proj}-cppcheck.xml"
        raw_semgrep_path = RAW_DIR / f"{proj}-semgrep.json"
        metadata_path = RAW_DIR / f"{proj}-scan-metadata.json"

        print(f"\nScanning {proj}...")
        timestamp = datetime.now(timezone.utc).isoformat()

        source_files = collect_source_files(target_dir)
        print(f"Found {len(source_files)} C/C++ source files in {proj}.")

        # Match the extension's security-oriented Cppcheck mode. Feed paths via
        # stdin to avoid Windows command-line limits and arbitrary file caps.
        cppcheck_cmd = [
            "cppcheck", "-j4", "--enable=warning", "--inconclusive", "--check-level=normal",
            "--xml", "--xml-version=2", "--file-list=-"
        ]

        if raw_cppcheck_xml_path.exists() and raw_cppcheck_xml_path.stat().st_size > 100:
            print(f"[REUSE] Using existing Cppcheck XML for {proj} ({raw_cppcheck_xml_path.name})")
        else:
            print(f"Executing Cppcheck scan on {target_dir}...")
            try:
                res = subprocess.run(
                    cppcheck_cmd, cwd=target_dir, input="\n".join(source_files) + "\n",
                    capture_output=True, text=True, encoding="utf-8", errors="replace", check=False
                )
                xml_content = res.stderr or res.stdout
                if not xml_content or "<results" not in xml_content:
                    raise RuntimeError(f"Cppcheck produced no XML (exit {res.returncode}): {res.stderr[-500:]}")
                with open(raw_cppcheck_xml_path, "w", encoding="utf-8") as f:
                    f.write(xml_content)
                print(f"Saved Cppcheck XML to {raw_cppcheck_xml_path.name} ({len(xml_content)} bytes)")
            except Exception as e:
                raise RuntimeError(f"Cppcheck scan error for {proj}: {e}") from e

        if raw_semgrep_path.exists() and raw_semgrep_path.stat().st_size > 100:
            print(f"[REUSE] Using existing Semgrep JSON for {proj} ({raw_semgrep_path.name})")
        else:
            print(f"Executing Semgrep scan on {target_dir}...")
            semgrep_prefix = (
                [sys.executable, "-c", "from semgrep.console_scripts.pysemgrep import main; main()"]
                if os.name == "nt" else ["semgrep"]
            )
            combined_results = []
            combined_errors = []
            scanned_paths = []
            batch_size = 75
            for start in range(0, len(source_files), batch_size):
                batch = [f.replace("\\", "/") for f in source_files[start:start + batch_size]]
                semgrep_cmd = semgrep_prefix + [
                    "--config", str(SEMGREP_RULES_PATH).replace("\\", "/"), "--json", "--quiet"
                ] + batch
                semgrep = subprocess.run(
                    semgrep_cmd, cwd=target_dir, capture_output=True, text=True,
                    encoding="utf-8", errors="replace", check=False
                )
                try:
                    batch_json = json.loads(semgrep.stdout)
                except json.JSONDecodeError as exc:
                    raise RuntimeError(
                        f"Semgrep batch produced invalid JSON (exit {semgrep.returncode}): {semgrep.stderr[-1000:]}"
                    ) from exc
                if semgrep.returncode not in (0, 1):
                    raise RuntimeError(
                        f"Semgrep batch failed with exit {semgrep.returncode}: "
                        f"{json.dumps(batch_json.get('errors', []))[-1000:]} {(semgrep.stderr or '')[-500:]}"
                    )
                combined_results.extend(batch_json.get("results", []))
                combined_errors.extend(batch_json.get("errors", []))
                scanned_paths.extend(batch_json.get("paths", {}).get("scanned", []))
            semgrep_json = {
                "version": tool_version("semgrep"),
                "results": combined_results,
                "errors": combined_errors,
                "paths": {"scanned": sorted(set(scanned_paths))}
            }
            with open(raw_semgrep_path, "w", encoding="utf-8") as f:
                json.dump(semgrep_json, f, indent=2)
            print(f"Saved Semgrep JSON to {raw_semgrep_path.name} ({len(semgrep_json.get('results', []))} findings)")

        rules_hash = hashlib.sha256(SEMGREP_RULES_PATH.read_bytes()).hexdigest()
        metadata = {
            "project": proj,
            "commit": manifest["commit"],
            "timestamp": timestamp,
            "source_files": len(source_files),
            "semgrep_version": tool_version("semgrep"),
            "cppcheck_version": tool_version("cppcheck"),
            "scanner_rules_sha256": rules_hash,
            "excluded_directory_names": sorted(EXCLUDED_PARTS)
        }
        with open(metadata_path, "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2)

        manifest["collection_status"] = "scanned"
        manifest["collection_timestamp"] = timestamp
        manifest["scanner_rules_sha256"] = rules_hash
        update_manifest(manifest_path, manifest)


def parse_cppcheck_xml(xml_path, proj):
    findings = []
    if not xml_path.exists():
        return findings
    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
        ignored_ids = {"missingIncludeSystem", "checkersReport", "toomanyconfigs", "missingInclude"}

        for error in root.findall(".//error"):
            err_id = error.get("id", "")
            if err_id in ignored_ids:
                continue

            msg = error.get("msg", "")
            verbose = error.get("verbose", msg)
            cwe = error.get("cwe", "CWE-UNKNOWN")
            if cwe != "CWE-UNKNOWN":
                cwe = f"CWE-{cwe}"
            if cwe not in SUPPORTED_SECURITY_CWES:
                continue
            rule_id = f"cppcheck/{err_id}"

            location = error.find("location")
            if location is not None:
                file_path = location.get("file", "")
                try:
                    line = int(location.get("line", 1))
                except ValueError:
                    line = 1

                findings.append({
                    "project": proj,
                    "engine": "cppcheck",
                    "rule_id": rule_id,
                    "cwe": cwe,
                    "file": file_path,
                    "start_line": line,
                    "end_line": line,
                    "message": verbose,
                    "lines": ""
                })
    except Exception as e:
        print(f"Failed parsing Cppcheck XML for {proj}: {e}")
    return findings


def normalize_cwe(value):
    values = value if isinstance(value, list) else [value]
    for item in values:
        match = re.search(r"CWE[-_ ]?(\d+)", str(item), re.IGNORECASE)
        if match:
            return f"CWE-{match.group(1)}"
    return "CWE-UNKNOWN"


def stage_sample():
    print("=== Stage: SAMPLE ===")
    ensure_directories()
    manifests = get_manifests()
    random.seed(DEFAULT_SEED)

    for manifest_path, manifest in manifests:
        proj = manifest["project"]
        target_alerts = manifest.get("target_alerts", 10)
        raw_semgrep_path = RAW_DIR / f"{proj}-semgrep.json"
        raw_cppcheck_xml_path = RAW_DIR / f"{proj}-cppcheck.xml"

        findings = []

        # Parse Semgrep
        if raw_semgrep_path.exists():
            try:
                with open(raw_semgrep_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for item in data.get("results", []):
                        rel_path = item.get("path")
                        start_line = item.get("start", {}).get("line", 1)
                        rule_id = item.get("check_id", "semgrep-rule")
                        normalized_rule = re.search(r"(cwe-\d+-.+)$", rule_id, re.IGNORECASE)
                        if normalized_rule:
                            rule_id = normalized_rule.group(1)
                        cwe_str = normalize_cwe(item.get("extra", {}).get("metadata", {}).get("cwe", "CWE-UNKNOWN"))
                        if cwe_str not in SUPPORTED_SECURITY_CWES:
                            continue
                        if is_excluded_path(rel_path):
                            continue

                        findings.append({
                            "project": proj,
                            "engine": "semgrep",
                            "rule_id": rule_id,
                            "cwe": cwe_str,
                            "file": rel_path,
                            "start_line": start_line,
                            "end_line": item.get("end", {}).get("line", start_line),
                            "message": item.get("extra", {}).get("message", ""),
                            "lines": item.get("extra", {}).get("lines", "")
                        })
            except Exception as e:
                print(f"Failed loading Semgrep raw findings for {proj}: {e}")

        # Parse Cppcheck
        cppcheck_findings = parse_cppcheck_xml(raw_cppcheck_xml_path, proj)
        findings.extend(finding for finding in cppcheck_findings if not is_excluded_path(finding["file"]))

        # Deduplicate only same-location, same-CWE reports. Different security
        # properties on one line remain distinct alerts.
        location_map = {}
        for f in findings:
            normalized_file = str(f["file"]).replace("\\", "/").lstrip("./")
            key = f"{normalized_file.lower()}:{f['start_line']}:{f['cwe']}"
            if key not in location_map:
                location_map[key] = {
                    "fingerprint": hashlib.sha256(key.encode()).hexdigest()[:16],
                    "project": proj,
                    "engines": [f["engine"]],
                    "engine_agreement": False,
                    "cwe": f["cwe"],
                    "rule_id": f["rule_id"],
                    "file": normalized_file,
                    "start_line": f["start_line"],
                    "end_line": f["end_line"],
                    "message": f["message"],
                    "lines": f["lines"],
                    "all_rule_ids": [f["rule_id"]]
                }
            else:
                if f["engine"] not in location_map[key]["engines"]:
                    location_map[key]["engines"].append(f["engine"])
                    location_map[key]["engine_agreement"] = True
                if f["rule_id"] not in location_map[key]["all_rule_ids"]:
                    location_map[key]["all_rule_ids"].append(f["rule_id"])

        candidates = sorted(
            location_map.values(),
            key=lambda item: (item["cwe"], item["rule_id"], item["file"], item["start_line"])
        )
        print(f"{proj}: {len(candidates)} candidate locations after deduplication.")

        # Group by rule ID and cap at max 3 per rule
        rule_counts = {}
        rule_capped = []
        for cand in candidates:
            rid = cand["rule_id"]
            if rule_counts.get(rid, 0) < 3:
                rule_counts[rid] = rule_counts.get(rid, 0) + 1
                rule_capped.append(cand)

        # Deterministic, project-local sampling avoids manifest iteration order
        # affecting another project's sample.
        project_random = random.Random(f"{DEFAULT_SEED}:{proj}")
        project_random.shuffle(rule_capped)
        sampled = rule_capped[:target_alerts]

        if len(sampled) < target_alerts:
            print(f"[WARNING] {proj}: Produced only {len(sampled)} alerts (target: {target_alerts}). Shortfall recorded.")

        sampled_output_path = SAMPLED_DIR / f"{proj}-sample.json"
        with open(sampled_output_path, "w", encoding="utf-8") as f:
            json.dump({
                "project": proj,
                "commit": manifest["commit"],
                "split": manifest["split"],
                "seed": DEFAULT_SEED,
                "eligible_candidates": len(candidates),
                "alerts_sampled": len(sampled),
                "alerts": sampled
            }, f, indent=2)

        manifest["eligible_candidates"] = len(candidates)
        manifest["sampled_alerts"] = len(sampled)
        manifest["collection_status"] = "sampled" if len(sampled) == target_alerts else "shortfall"
        update_manifest(manifest_path, manifest)
        print(f"[OK] Sampled {len(sampled)} alerts for {proj} -> {sampled_output_path.name}")


def detect_license(target_dir):
    for pattern in ["LICENSE*", "COPYING*", "README*"]:
        for p in target_dir.glob(pattern):
            if p.is_file():
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                    if "Apache" in text:
                        return "Apache-2.0"
                    elif "BSD" in text:
                        return "BSD-3-Clause" if "3-Clause" in text or "three clause" in text.lower() else "BSD-2-Clause"
                    elif "MIT" in text:
                        return "MIT"
                    elif "GNU" in text or "GPL" in text:
                        return "GPL-2.0-or-later"
                    elif "Boost" in text:
                        return "BSL-1.0"
                except Exception:
                    pass
    return "Open Source"


def run_preflight_for_project(proj, repo_url, target_dir):
    ensure_directories()
    start_time = datetime.now(timezone.utc)
    print(f"\n==========================================")
    print(f"PREFLIGHT: {proj} ({repo_url})")
    print(f"==========================================")

    if not target_dir.exists():
        print(f"Cloning {repo_url} into {target_dir}...")
        subprocess.run(["git", "clone", repo_url, str(target_dir)], check=True)
    else:
        print(f"Directory {target_dir} already exists.")

    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=target_dir, text=True).strip()
    origin = subprocess.check_output(["git", "config", "--get", "remote.origin.url"], cwd=target_dir, text=True).strip()
    lic = detect_license(target_dir)

    print(f"Commit: {commit}")
    print(f"Origin: {origin}")
    print(f"License: {lic}")

    source_files = collect_source_files(target_dir)
    print(f"Eligible production C/C++ source files: {len(source_files)}")

    # 1. Run Cppcheck
    cppcheck_cmd = [
        "cppcheck", "--enable=warning", "--inconclusive", "--check-level=normal",
        "--xml", "--xml-version=2", "--file-list=-"
    ]
    cppcheck_raw_xml = ""
    scanner_parse_errors = []
    print(f"Running Cppcheck scan on {len(source_files)} files...")
    try:
        res = subprocess.run(
            cppcheck_cmd, cwd=target_dir, input="\n".join(source_files) + "\n",
            capture_output=True, text=True, encoding="utf-8", errors="replace", check=False
        )
        cppcheck_raw_xml = res.stderr or res.stdout
    except Exception as e:
        scanner_parse_errors.append(f"Cppcheck error: {e}")

    # 2. Run Semgrep
    semgrep_prefix = (
        [sys.executable, "-c", "from semgrep.console_scripts.pysemgrep import main; main()"]
        if os.name == "nt" else ["semgrep"]
    )
    combined_semgrep_results = []
    batch_size = 75
    print(f"Running Semgrep scan on {len(source_files)} files in batches of {batch_size}...")
    for start in range(0, len(source_files), batch_size):
        batch = [f.replace("\\", "/") for f in source_files[start:start + batch_size]]
        semgrep_cmd = semgrep_prefix + [
            "--config", str(SEMGREP_RULES_PATH).replace("\\", "/"), "--json", "--quiet"
        ] + batch
        semgrep = subprocess.run(
            semgrep_cmd, cwd=target_dir, capture_output=True, text=True,
            encoding="utf-8", errors="replace", check=False
        )
        try:
            batch_json = json.loads(semgrep.stdout)
            combined_semgrep_results.extend(batch_json.get("results", []))
            if batch_json.get("errors"):
                scanner_parse_errors.extend(str(err) for err in batch_json.get("errors", []))
        except Exception as exc:
            scanner_parse_errors.append(f"Semgrep batch JSON decode error: {exc}")

    # Process and filter findings
    raw_findings = []
    excluded_path_counts = 0

    # Parse Semgrep
    for item in combined_semgrep_results:
        rel_path = item.get("path")
        if is_excluded_path(rel_path):
            excluded_path_counts += 1
            continue
        cwe_str = normalize_cwe(item.get("extra", {}).get("metadata", {}).get("cwe", "CWE-UNKNOWN"))
        if cwe_str not in SUPPORTED_SECURITY_CWES:
            continue
        rule_id = item.get("check_id", "semgrep-rule")
        normalized_rule = re.search(r"(cwe-\d+-.+)$", rule_id, re.IGNORECASE)
        if normalized_rule:
            rule_id = normalized_rule.group(1)
        raw_findings.append({
            "engine": "semgrep",
            "rule_id": rule_id,
            "cwe": cwe_str,
            "file": rel_path,
            "start_line": item.get("start", {}).get("line", 1),
            "end_line": item.get("end", {}).get("line", 1),
            "message": item.get("extra", {}).get("message", ""),
            "lines": item.get("extra", {}).get("lines", "")
        })

    # Parse Cppcheck
    if cppcheck_raw_xml and "<results" in cppcheck_raw_xml:
        try:
            root = ET.fromstring(cppcheck_raw_xml)
            ignored_ids = {"missingIncludeSystem", "checkersReport", "toomanyconfigs", "missingInclude"}
            for error in root.findall(".//error"):
                err_id = error.get("id", "")
                if err_id in ignored_ids:
                    continue
                cwe = error.get("cwe", "CWE-UNKNOWN")
                if cwe != "CWE-UNKNOWN":
                    cwe = f"CWE-{cwe}"
                if cwe not in SUPPORTED_SECURITY_CWES:
                    continue
                location = error.find("location")
                if location is not None:
                    file_path = location.get("file", "")
                    if is_excluded_path(file_path):
                        excluded_path_counts += 1
                        continue
                    try:
                        line = int(location.get("line", 1))
                    except ValueError:
                        line = 1
                    raw_findings.append({
                        "engine": "cppcheck",
                        "rule_id": f"cppcheck/{err_id}",
                        "cwe": cwe,
                        "file": file_path,
                        "start_line": line,
                        "end_line": line,
                        "message": error.get("verbose", error.get("msg", "")),
                        "lines": ""
                    })
        except Exception as exc:
            scanner_parse_errors.append(f"Cppcheck XML parse error: {exc}")

    # Deduplicate same location / same CWE
    location_map = {}
    for f in raw_findings:
        normalized_file = str(f["file"]).replace("\\", "/").lstrip("./")
        key = f"{normalized_file.lower()}:{f['start_line']}:{f['cwe']}"
        if key not in location_map:
            location_map[key] = {
                "fingerprint": hashlib.sha256(key.encode()).hexdigest()[:16],
                "project": proj,
                "engines": [f["engine"]],
                "engine_agreement": False,
                "cwe": f["cwe"],
                "rule_id": f["rule_id"],
                "file": normalized_file,
                "start_line": f["start_line"],
                "end_line": f["end_line"],
                "message": f["message"],
                "all_rule_ids": [f["rule_id"]]
            }
        else:
            if f["engine"] not in location_map[key]["engines"]:
                location_map[key]["engines"].append(f["engine"])
                location_map[key]["engine_agreement"] = True
            if f["rule_id"] not in location_map[key]["all_rule_ids"]:
                location_map[key]["all_rule_ids"].append(f["rule_id"])

    candidates = sorted(
        location_map.values(),
        key=lambda item: (item["cwe"], item["rule_id"], item["file"], item["start_line"])
    )

    # Count by engine
    semgrep_count = sum(1 for c in candidates if "semgrep" in c["engines"])
    cppcheck_count = sum(1 for c in candidates if "cppcheck" in c["engines"])

    # Count by CWE
    cwe_counts = {}
    for c in candidates:
        cwe_counts[c["cwe"]] = cwe_counts.get(c["cwe"], 0) + 1

    # Count by rule
    rule_counts = {}
    for c in candidates:
        rule_counts[c["rule_id"]] = rule_counts.get(c["rule_id"], 0) + 1

    # Capped at 3 per rule
    rule_usage = {}
    capped_candidates = []
    for c in candidates:
        rid = c["rule_id"]
        if rule_usage.get(rid, 0) < 3:
            rule_usage[rid] = rule_usage.get(rid, 0) + 1
            capped_candidates.append(c)

    duration = (datetime.now(timezone.utc) - start_time).total_seconds()

    gate_pass = (
        len(candidates) >= 10 and
        len(capped_candidates) >= 10 and
        len(cwe_counts) >= 3 and
        all(cwe in SUPPORTED_SECURITY_CWES for cwe in cwe_counts)
    )

    summary = {
        "project": proj,
        "repository": origin or repo_url,
        "commit": commit,
        "license": lic,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scan_duration_seconds": round(duration, 2),
        "eligible_source_files": len(source_files),
        "raw_security_findings": len(raw_findings),
        "deduped_candidate_locations": len(candidates),
        "after_three_per_rule_cap": len(capped_candidates),
        "semgrep_candidates": semgrep_count,
        "cppcheck_candidates": cppcheck_count,
        "cwe_families_count": len(cwe_counts),
        "cwe_counts": cwe_counts,
        "rule_counts": rule_counts,
        "excluded_path_counts": excluded_path_counts,
        "scanner_parse_errors": scanner_parse_errors,
        "gate_pass": gate_pass
    }

    summary_path = PREFLIGHT_DIR / f"{proj}-summary.json"
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print(f"\n--- Preflight Results for {proj} ---")
    print(f"Eligible Files: {len(source_files)}")
    print(f"Raw Findings: {len(raw_findings)} | Deduped: {len(candidates)} | After 3-per-rule Cap: {len(capped_candidates)}")
    print(f"Semgrep: {semgrep_count} | Cppcheck: {cppcheck_count}")
    print(f"CWE Families ({len(cwe_counts)}): {cwe_counts}")
    print(f"Gate Pass: {'[PASS]' if gate_pass else '[FAIL]'}")
    print(f"Saved summary to {summary_path.relative_to(BASE_DIR)}")

    return summary


def stage_preflight(target_project=None):
    ensure_directories()
    print("=== Stage: PREFLIGHT ===")

    projects_to_run = {}
    if target_project and target_project.lower() != "all":
        if target_project in CANDIDATE_POOL:
            projects_to_run[target_project] = CANDIDATE_POOL[target_project]
        else:
            # Check existing manifests or assume git repo
            manifest_match = [m for _, m in get_manifests() if m["project"] == target_project]
            if manifest_match:
                m = manifest_match[0]
                projects_to_run[target_project] = {"repo": m["repository"], "language": m["language"]}
            else:
                repo_url = target_project if target_project.startswith("http") else f"https://github.com/{target_project}.git"
                proj_name = target_project.split("/")[-1].replace(".git", "")
                projects_to_run[proj_name] = {"repo": repo_url, "language": "C/C++"}
    else:
        projects_to_run = CANDIDATE_POOL

    results = []
    for proj_name, info in projects_to_run.items():
        target_dir = WORKSPACE_DIR / proj_name
        res = run_preflight_for_project(proj_name, info["repo"], target_dir)
        results.append(res)

    print("\n" + "=" * 90)
    print("PREFLIGHT CANDIDATE COMPARISON SUMMARY")
    print("=" * 90)
    print(f"{'Candidate':<15} | {'Eligible Files':<14} | {'Semgrep':<8} | {'Cppcheck':<8} | {'CWE Families':<12} | {'After Cap':<10} | {'Gate'}")
    print("-" * 90)
    for r in results:
        gate_str = "PASS" if r["gate_pass"] else "FAIL"
        print(f"{r['project']:<15} | {r['eligible_source_files']:<14} | {r['semgrep_candidates']:<8} | {r['cppcheck_candidates']:<8} | {r['cwe_families_count']:<12} | {r['after_three_per_rule_cap']:<10} | {gate_str}")
    print("=" * 90)


def stage_clone(target_project=None):
    print("=== Stage: CLONE ===")
    ensure_directories()
    manifests = get_manifests()

    for manifest_path, manifest in manifests:
        proj = manifest["project"]
        if target_project and target_project != proj:
            continue
        repo = manifest["repository"]
        commit = manifest["commit"]
        local_dir_name = manifest["local_directory"]
        target_dir = WORKSPACE_DIR / local_dir_name

        print(f"\nProcessing project: {proj}")
        if not target_dir.exists():
            print(f"Cloning {repo} into {target_dir}...")
            subprocess.run(["git", "clone", repo, str(target_dir)], check=True)
        else:
            print(f"Directory {target_dir} already exists.")

        print(f"Checking out pinned commit: {commit}")
        subprocess.run(["git", "checkout", commit], cwd=target_dir, check=True)

        manifest["collection_status"] = "cloned"
        update_manifest(manifest_path, manifest)
        print(f"[OK] {proj} checked out at {commit}")


def stage_scan(target_project=None):
    print("=== Stage: SCAN ===")
    ensure_directories()
    manifests = get_manifests()

    for manifest_path, manifest in manifests:
        proj = manifest["project"]
        if target_project and target_project != proj:
            continue
        local_dir_name = manifest["local_directory"]
        target_dir = WORKSPACE_DIR / local_dir_name

        if not target_dir.exists():
            print(f"[SKIP] Directory for {proj} does not exist. Run clone first.")
            continue

        raw_cppcheck_xml_path = RAW_DIR / f"{proj}-cppcheck.xml"
        raw_semgrep_path = RAW_DIR / f"{proj}-semgrep.json"
        metadata_path = RAW_DIR / f"{proj}-scan-metadata.json"

        print(f"\nScanning {proj}...")
        timestamp = datetime.now(timezone.utc).isoformat()

        source_files = collect_source_files(target_dir)
        print(f"Found {len(source_files)} C/C++ source files in {proj}.")

        # Match the extension's security-oriented Cppcheck mode. Feed paths via
        # stdin to avoid Windows command-line limits and arbitrary file caps.
        cppcheck_cmd = [
            "cppcheck", "--enable=warning", "--inconclusive", "--check-level=normal",
            "--xml", "--xml-version=2", "--file-list=-"
        ]

        print(f"Executing Cppcheck scan on {target_dir}...")
        try:
            res = subprocess.run(
                cppcheck_cmd, cwd=target_dir, input="\n".join(source_files) + "\n",
                capture_output=True, text=True, encoding="utf-8", errors="replace", check=False
            )
            xml_content = res.stderr or res.stdout
            if not xml_content or "<results" not in xml_content:
                raise RuntimeError(f"Cppcheck produced no XML (exit {res.returncode}): {res.stderr[-500:]}")
            with open(raw_cppcheck_xml_path, "w", encoding="utf-8") as f:
                f.write(xml_content)
            print(f"Saved Cppcheck XML to {raw_cppcheck_xml_path.name} ({len(xml_content)} bytes)")
        except Exception as e:
            raise RuntimeError(f"Cppcheck scan error for {proj}: {e}") from e

        print(f"Executing Semgrep scan on {target_dir}...")
        semgrep_prefix = (
            [sys.executable, "-c", "from semgrep.console_scripts.pysemgrep import main; main()"]
            if os.name == "nt" else ["semgrep"]
        )
        combined_results = []
        combined_errors = []
        scanned_paths = []
        batch_size = 75
        for start in range(0, len(source_files), batch_size):
            batch = source_files[start:start + batch_size]
            semgrep_cmd = semgrep_prefix + [
                "--config", str(SEMGREP_RULES_PATH), "--json", "--metrics=off",
                "--no-git-ignore"
            ] + batch
            semgrep = subprocess.run(
                semgrep_cmd, cwd=target_dir, capture_output=True, text=True,
                encoding="utf-8", errors="replace", check=False
            )
            try:
                batch_json = json.loads(semgrep.stdout)
            except json.JSONDecodeError as exc:
                raise RuntimeError(
                    f"Semgrep batch produced invalid JSON (exit {semgrep.returncode}): {semgrep.stderr[-1000:]}"
                ) from exc
            if semgrep.returncode not in (0, 1):
                raise RuntimeError(
                    f"Semgrep batch failed with exit {semgrep.returncode}: "
                    f"{json.dumps(batch_json.get('errors', []))[-1000:]} {(semgrep.stderr or '')[-500:]}"
                )
            combined_results.extend(batch_json.get("results", []))
            combined_errors.extend(batch_json.get("errors", []))
            scanned_paths.extend(batch_json.get("paths", {}).get("scanned", []))
        semgrep_json = {
            "version": tool_version("semgrep"),
            "results": combined_results,
            "errors": combined_errors,
            "paths": {"scanned": sorted(set(scanned_paths))}
        }
        with open(raw_semgrep_path, "w", encoding="utf-8") as f:
            json.dump(semgrep_json, f, indent=2)
        print(f"Saved Semgrep JSON to {raw_semgrep_path.name} ({len(semgrep_json.get('results', []))} findings)")

        rules_hash = hashlib.sha256(SEMGREP_RULES_PATH.read_bytes()).hexdigest()
        metadata = {
            "project": proj,
            "commit": manifest["commit"],
            "timestamp": timestamp,
            "source_files": len(source_files),
            "semgrep_version": tool_version("semgrep"),
            "cppcheck_version": tool_version("cppcheck"),
            "scanner_rules_sha256": rules_hash,
            "excluded_directory_names": sorted(EXCLUDED_PARTS)
        }
        with open(metadata_path, "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2)

        manifest["collection_status"] = "scanned"
        manifest["collection_timestamp"] = timestamp
        manifest["scanner_rules_sha256"] = rules_hash
        update_manifest(manifest_path, manifest)


def stage_sample(target_project=None):
    print("=== Stage: SAMPLE ===")
    ensure_directories()
    manifests = get_manifests()
    random.seed(DEFAULT_SEED)

    for manifest_path, manifest in manifests:
        proj = manifest["project"]
        if target_project and target_project != proj:
            continue
        target_alerts = manifest.get("target_alerts", 10)
        raw_semgrep_path = RAW_DIR / f"{proj}-semgrep.json"
        raw_cppcheck_xml_path = RAW_DIR / f"{proj}-cppcheck.xml"

        findings = []

        # Parse Semgrep
        if raw_semgrep_path.exists():
            try:
                with open(raw_semgrep_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for item in data.get("results", []):
                        rel_path = item.get("path")
                        start_line = item.get("start", {}).get("line", 1)
                        rule_id = item.get("check_id", "semgrep-rule")
                        normalized_rule = re.search(r"(cwe-\d+-.+)$", rule_id, re.IGNORECASE)
                        if normalized_rule:
                            rule_id = normalized_rule.group(1)
                        cwe_str = normalize_cwe(item.get("extra", {}).get("metadata", {}).get("cwe", "CWE-UNKNOWN"))
                        if cwe_str not in SUPPORTED_SECURITY_CWES:
                            continue
                        if is_excluded_path(rel_path):
                            continue

                        findings.append({
                            "project": proj,
                            "engine": "semgrep",
                            "rule_id": rule_id,
                            "cwe": cwe_str,
                            "file": rel_path,
                            "start_line": start_line,
                            "end_line": item.get("end", {}).get("line", start_line),
                            "message": item.get("extra", {}).get("message", ""),
                            "lines": item.get("extra", {}).get("lines", "")
                        })
            except Exception as e:
                print(f"Failed loading Semgrep raw findings for {proj}: {e}")

        # Parse Cppcheck
        cppcheck_findings = parse_cppcheck_xml(raw_cppcheck_xml_path, proj)
        findings.extend(finding for finding in cppcheck_findings if not is_excluded_path(finding["file"]))

        # Deduplicate only same-location, same-CWE reports.
        location_map = {}
        for f in findings:
            normalized_file = str(f["file"]).replace("\\", "/").lstrip("./")
            key = f"{normalized_file.lower()}:{f['start_line']}:{f['cwe']}"
            if key not in location_map:
                location_map[key] = {
                    "fingerprint": hashlib.sha256(key.encode()).hexdigest()[:16],
                    "project": proj,
                    "engines": [f["engine"]],
                    "engine_agreement": False,
                    "cwe": f["cwe"],
                    "rule_id": f["rule_id"],
                    "file": normalized_file,
                    "start_line": f["start_line"],
                    "end_line": f["end_line"],
                    "message": f["message"],
                    "lines": f["lines"],
                    "all_rule_ids": [f["rule_id"]]
                }
            else:
                if f["engine"] not in location_map[key]["engines"]:
                    location_map[key]["engines"].append(f["engine"])
                    location_map[key]["engine_agreement"] = True
                if f["rule_id"] not in location_map[key]["all_rule_ids"]:
                    location_map[key]["all_rule_ids"].append(f["rule_id"])

        candidates = sorted(
            location_map.values(),
            key=lambda item: (item["cwe"], item["rule_id"], item["file"], item["start_line"])
        )
        print(f"{proj}: {len(candidates)} candidate locations after deduplication.")

        # Group by rule ID and cap at max 3 per rule
        rule_counts = {}
        rule_capped = []
        for cand in candidates:
            rid = cand["rule_id"]
            if rule_counts.get(rid, 0) < 3:
                rule_counts[rid] = rule_counts.get(rid, 0) + 1
                rule_capped.append(cand)

        # Deterministic, project-local sampling
        project_random = random.Random(f"{DEFAULT_SEED}:{proj}")
        project_random.shuffle(rule_capped)
        sampled = rule_capped[:target_alerts]

        if len(sampled) < target_alerts:
            print(f"[WARNING] {proj}: Produced only {len(sampled)} alerts (target: {target_alerts}). Shortfall recorded.")

        sampled_output_path = SAMPLED_DIR / f"{proj}-sample.json"
        with open(sampled_output_path, "w", encoding="utf-8") as f:
            json.dump({
                "project": proj,
                "commit": manifest["commit"],
                "split": manifest["split"],
                "seed": DEFAULT_SEED,
                "eligible_candidates": len(candidates),
                "alerts_sampled": len(sampled),
                "alerts": sampled
            }, f, indent=2)

        manifest["eligible_candidates"] = len(candidates)
        manifest["sampled_alerts"] = len(sampled)
        manifest["collection_status"] = "sampled" if len(sampled) == target_alerts else "shortfall"
        update_manifest(manifest_path, manifest)
        print(f"[OK] Sampled {len(sampled)} alerts for {proj} -> {sampled_output_path.name}")


def read_source_slice(proj, local_dir_name, rel_file_path, start_line, context_lines=5):
    target_path = WORKSPACE_DIR / local_dir_name / rel_file_path
    if not target_path.exists():
        return ""
    try:
        lines = target_path.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(0, start_line - 1 - context_lines)
        end = min(len(lines), start_line + context_lines)
        return "\n".join(lines[start:end])
    except Exception:
        return ""


def stage_blind(target_project=None):
    print("=== Stage: BLIND ===")
    ensure_directories()
    manifests = get_manifests()

    for manifest_path, manifest in manifests:
        proj = manifest["project"]
        if target_project and target_project != proj:
            continue
        split = manifest["split"]
        local_dir_name = manifest["local_directory"]
        sample_path = SAMPLED_DIR / f"{proj}-sample.json"

        if not sample_path.exists():
            print(f"[SKIP] Sample file for {proj} does not exist. Run sample first.")
            continue

        with open(sample_path, "r", encoding="utf-8") as f:
            sample_data = json.load(f)

        blind_alerts = []
        labels = []

        for idx, alert in enumerate(sample_data.get("alerts", [])):
            review_id = f"{proj.upper()}-{idx+1:03d}-{alert['fingerprint']}"
            # Semgrep Community Edition can emit the literal text
            # "requires login" in result.extra.lines. Review packets must use
            # the pinned local checkout as their source of truth, with scanner
            # text only as a last-resort fallback.
            code_slice = read_source_slice(
                proj, local_dir_name, alert["file"], alert["start_line"]
            )
            if not code_slice:
                scanner_context = alert.get("lines") or alert.get("code_slice") or ""
                if str(scanner_context).strip().lower() != "requires login":
                    code_slice = scanner_context

            blind_packet = {
                "anonymous_review_id": review_id,
                "project": proj,
                "commit": manifest["commit"],
                "engine": alert["engines"][0] if alert.get("engines") else "cppcheck",
                "engines": alert.get("engines", []),
                "engine_agreement": alert.get("engine_agreement", False),
                "rule_id": alert["rule_id"],
                "cwe": alert["cwe"],
                "file": alert["file"],
                "start_line": alert["start_line"],
                "end_line": alert["end_line"],
                "message": alert["message"],
                "code_slice": code_slice,
                "reviewer_decision": alert.get("reviewer_decision", None),
                "reviewer_notes": alert.get("reviewer_notes", None)
            }
            blind_alerts.append(blind_packet)

            labels.append({
                "anonymous_review_id": review_id,
                "project": proj,
                "cwe": alert["cwe"],
                "ground_truth_label": "UNREVIEWED"
            })

        # Save blind packet to SAMPLED_DIR / f"{proj}-sample.json"
        with open(sample_path, "w", encoding="utf-8") as f:
            json.dump({
                "project": proj,
                "commit": manifest["commit"],
                "split": split,
                "eligible_candidates": sample_data.get("eligible_candidates", len(blind_alerts)),
                "alerts_sampled": len(blind_alerts),
                "alerts": blind_alerts
            }, f, indent=2)

        # Handle sealed test split separately (preserve existing sealed labels if present)
        if split == "sealed_test":
            sealed_labels_path = SEALED_DIR / f"{proj}_labels.sealed.json"
            if sealed_labels_path.exists():
                print(f"[SEALED] Preserving existing sealed labels for {proj} -> {sealed_labels_path.name}")
            else:
                with open(sealed_labels_path, "w", encoding="utf-8") as f:
                    json.dump({
                        "project": proj,
                        "split": "sealed_test",
                        "status": "SEALED",
                        "labels": labels
                    }, f, indent=2)
                print(f"[SEALED] Created isolated sealed labels for {proj} -> {sealed_labels_path.name}")

        if len(blind_alerts) == manifest.get("target_alerts", 10):
            manifest["collection_status"] = "completed"
        else:
            manifest["collection_status"] = "shortfall"
        update_manifest(manifest_path, manifest)
        print(f"[OK] Blind packets created for {proj}")


def main():
    parser = argparse.ArgumentParser(description="VulsDetector Staged Pilot Benchmark Tool")
    parser.add_argument("stage", choices=["preflight", "clone", "scan", "sample", "blind"], help="Stage to execute")
    parser.add_argument("--project", default=None, help="Target specific project or 'all'")
    args = parser.parse_args()

    if args.stage == "preflight":
        stage_preflight(args.project)
    elif args.stage == "clone":
        stage_clone(args.project)
    elif args.stage == "scan":
        stage_scan(args.project)
    elif args.stage == "sample":
        stage_sample(args.project)
    elif args.stage == "blind":
        stage_blind(args.project)


if __name__ == "__main__":
    main()
