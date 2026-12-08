#!/usr/bin/env python3
import sys
import json
from pathlib import Path

def print_summary(report_path):
    path = Path(report_path)
    if not path.exists():
        print(f"Error: File not found: {report_path}", file=sys.stderr)
        sys.exit(1)

    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"Error: Failed to parse JSON report: {e}", file=sys.stderr)
        sys.exit(1)

    title = data.get("title", "VulsDetector Results")
    summary = data.get("summary", {})
    dashboard = data.get("dashboard", {})

    print("=" * 60)
    print(f" {title} ")
    print("=" * 60)

    # Scanned location / info
    target = summary.get("scanTarget", "Unknown")
    files_scanned = summary.get("scannedFiles", 0)
    semgrep_raw = summary.get("semgrepCount", 0)
    codeql_status = summary.get("codeqlStatus", "disabled")
    codeql_additional = summary.get("codeqlAdditionalCount", 0)
    classifier_label = summary.get("classifierLabel", "Unknown")
    explainer_label = summary.get("explainerLabel", "Unknown")

    findings = data.get("findings", [])
    total_findings = len(findings)
    confirmed_findings = [f for f in findings if not f.get("filteredByClassifier")]
    confirmed_count = len(confirmed_findings)
    filtered_count = total_findings - confirmed_count

    explained_count = sum(1 for f in confirmed_findings if f.get("explanation"))

    print(f"Target: {target}")
    print(f"Files scanned: {files_scanned}")
    print(f"Semgrep: {semgrep_raw} raw findings")
    print(f"CodeQL: {codeql_status}")
    print(f"Deduplicated total: {total_findings}")
    print(f"Classifier: {classifier_label}")
    print(f"Explainer: {explainer_label}")
    print(f"CodeQL-only findings added: {codeql_additional}")
    print("-" * 60)

    print("Status Breakdown:")
    print(f"  Confirmed: {confirmed_count}")
    print(f"  Filtered:  {filtered_count}")
    print(f"  Explained: {explained_count}")
    print("-" * 60)

    # CWE counts
    print("CWE Counts:")
    cwe_counts = dashboard.get("cweCounts", [])
    if cwe_counts:
        for c in cwe_counts:
            print(f"  {c.get('label', 'CWE-unknown')}: {c.get('count', 0)}")
    else:
        # compute dynamically if dashboard is empty
        dynamic_cwe = {}
        for f in findings:
            cwe = f.get("cwe") or "CWE-unknown"
            dynamic_cwe[cwe] = dynamic_cwe.get(cwe, 0) + 1
        for cwe, count in sorted(dynamic_cwe.items(), key=lambda x: x[1], reverse=True):
            print(f"  {cwe}: {count}")
    print("-" * 60)

    # Engines
    print("Engine Counts (Before deduplication overlap resolution):")
    engine_counts = dashboard.get("engineCounts", [])
    if engine_counts:
        for e in engine_counts:
            print(f"  {e.get('label', 'unknown')}: {e.get('count', 0)}")
    else:
        # compute dynamically
        dynamic_eng = {}
        for f in findings:
            eng = f.get("engine") or "unknown"
            dynamic_eng[eng] = dynamic_eng.get(eng, 0) + 1
        for eng, count in sorted(dynamic_eng.items(), key=lambda x: x[1], reverse=True):
            print(f"  {eng}: {count}")
    print("-" * 60)

    # Top Files
    print("Top Files (Confirmed / Total):")
    top_files = dashboard.get("topFiles", [])
    if top_files:
        for tf in top_files:
            file_name = tf.get("file", "")
            # show shorter relative path
            short_file = Path(file_name).name
            print(f"  {short_file}: {tf.get('confirmed', 0)}/{tf.get('total', 0)}")
    print("-" * 60)

    # CodeQL-only findings (first 10)
    co_findings = dashboard.get("codeqlOnlyFindings", [])
    if co_findings:
        print(f"CodeQL-Only Findings (showing up to 10 of {len(co_findings)}):")
        for i, co in enumerate(co_findings[:10]):
            f_path = Path(co.get("file", "")).name
            print(f"  {co.get('cwe', 'CWE-unknown')} {f_path}:{co.get('line', 1)} [{co.get('status', 'filtered')}]")
    print("=" * 60)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python evaluate_export.py <path_to_report.json>", file=sys.stderr)
        sys.exit(1)
    print_summary(sys.argv[1])
