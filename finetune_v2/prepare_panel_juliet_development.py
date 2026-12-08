"""Bind published Juliet labels and stage only the frozen development sources."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import zipfile
from pathlib import Path, PurePosixPath

from freeze_panel_juliet import ARCHIVE_SHA256, PROTOCOL, ROOT, digest, json_document
from juliet_label_regions import merge_line_labels

COHORT = ROOT / "vulsdetector-extension/vulsdetector/evaluation/panel-evaluation/juliet-sard116-frozen-v1.json"
COHORT_DIGEST = "be6b76dc01508c3a788773488def208c208c201881180dc2b2801ded9d7865d6"
DIRECTIVE = re.compile(r"^\s*#\s*(\w+)\s*(.*)$")
SCANNER_CWES = {
    "CWE-126": ["CWE-126", "CWE-125"],
    "CWE-467": ["CWE-467"],
    "CWE-690": ["CWE-690", "CWE-476"],
    "CWE-789": ["CWE-789"],
}


def safe_regions(source: str) -> list[dict]:
    labels: list[str | None] = []
    guards: list[str | None] = []
    for line in source.splitlines():
        match = DIRECTIVE.match(line)
        if match is None:
            labels.append("good" if "OMITGOOD" in guards and "ambiguous" not in guards else None)
            continue
        directive, body = match.groups()
        body = re.split(r"//|/\*", body, maxsplit=1)[0].strip()
        if directive in {"if", "ifdef", "ifndef"}:
            # The publisher uses exactly this opt-out guard for the good side.
            good = directive == "ifndef" and body == "OMITGOOD"
            mentions_label = bool(re.search(r"\bOMIT(?:GOOD|BAD)\b", body))
            guards.append("OMITGOOD" if good else "ambiguous" if mentions_label else None)
        elif directive in {"else", "elif"} and guards:
            if guards[-1] is not None or re.search(r"\bOMIT(?:GOOD|BAD)\b", body):
                guards[-1] = "ambiguous"
        elif directive == "endif" and guards:
            guards.pop()
        labels.append(None)
    if not labels:
        return []
    return [
        {"startLine": span["start_line"], "endLine": span["end_line"]}
        for span in merge_line_labels(labels, ["publisher_omitgood_guard"] * len(labels))
    ]


def prepare(archive_path: Path, out: Path, split: str) -> None:
    cohort = json.loads(COHORT.read_bytes())
    claimed = cohort.pop("contentSha256")
    if claimed != COHORT_DIGEST or digest(json_document(cohort)) != claimed or cohort["protocol"] != PROTOCOL:
        raise ValueError("Frozen Juliet manifest digest mismatch.")
    with archive_path.open("rb") as archive:
        if hashlib.file_digest(archive, "sha256").hexdigest() != ARCHIVE_SHA256:
            raise ValueError("Publisher archive digest mismatch.")
    out.mkdir(parents=True, exist_ok=False)
    files = {}
    cases = []
    support_files = {}
    with zipfile.ZipFile(archive_path) as bundle:
        for case in cohort["splits"][split]:
            case_id = case["sardId"]
            base = case["manifest"].split("/", 1)[0]
            positives = {row["file"]: row for row in case["publishedPositiveRegions"]}
            if len(positives) != 1:
                raise ValueError(f"Expected one positive in Juliet case {case_id}.")
            cases.append({"caseId": case_id, "cwe": case["cwe"], "compatible": SCANNER_CWES[case["cwe"]]})
            # Provide ordinary analyzer headers in a separate, unscored include directory.
            for header in ("std_testcase.h", "std_thread.h"):
                bundled_header = f"{base}/src/testcasesupport/{header}"
                if bundled_header in bundle.NameToInfo:
                    raw_header = bundle.read(bundled_header)
                    sha = digest(raw_header)
                    if header in support_files and support_files[header] != sha:
                        raise ValueError(f"Inconsistent publisher support header: {header}")
                    support_files[header] = sha
                    include = out / "include"
                    include.mkdir(exist_ok=True)
                    (include / header).write_bytes(raw_header)
            for item in case["source"]:
                data = bundle.read(item["path"])
                if digest(data) != item["sha256"]:
                    raise ValueError(f"Source digest mismatch in Juliet case {case_id}.")
                text = data.decode("utf-8")
                regions = safe_regions(text)
                published = positives.get(item["path"])
                positive = None if published is None else {k: published[k] for k in ("startLine", "endLine")}
                if positive and any(r["startLine"] <= positive["endLine"] and positive["startLine"] <= r["endLine"]
                                    for r in regions):
                    raise ValueError(f"Publisher good guard overlaps the positive in case {case_id}.")
                local = f"src/{case_id}/{PurePosixPath(item['path']).name}"
                if local in files:
                    raise ValueError(f"Duplicate translation-unit path in case {case_id}.")
                target = out / local
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_bytes(data)
                files[local] = {"caseId": case_id, "sha256": item["sha256"], "lines": len(text.splitlines()),
                                "positive": positive, "safeRegions": regions}
    report = {"schemaVersion": 1, "split": split, "cohortSha256": claimed,
              "archiveSha256": ARCHIVE_SHA256, "cases": cases, "files": files, "supportHeaders": support_files}
    (out / "labels.json").write_bytes(json_document(report))
    (out / "targets.txt").write_text("\n".join(sorted(files)) + "\n", encoding="utf-8")
    report_safe = sum(len(row["safeRegions"]) for row in files.values())
    print(f"Prepared {len(cases)} {split} cases, {len(files)} files, {report_safe} safe regions.", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.archive, args.out, "development")


if __name__ == "__main__":
    main()
