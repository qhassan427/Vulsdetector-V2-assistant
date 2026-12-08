"""Freeze a published Juliet cohort using metadata and source digests only."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import zipfile
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath

from juliet_inventory import artifacts, first_run, ground_truth_locations, manifest_cwes

ROOT = Path(__file__).resolve().parents[1]
EVALUATION = ROOT / "vulsdetector-extension" / "vulsdetector" / "evaluation"
ARCHIVE_SHA256 = "331b288f17ea95076d76e7bcc1d0e307f9e78241b16e744340213c8e2986919a"
PROTOCOL = "panel-juliet-sard116-v1"
SCOPED_CWES = frozenset(
    f"CWE-{n}" for n in (119, 120, 121, 122, 125, 126, 131, 134, 170, 190,
                         191, 415, 416, 467, 476, 686, 690, 787, 788, 789)
)
SOURCE_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx"}
PRIOR_MANIFESTS = (
    "juliet-static-tools-manifest.json",
    "juliet-accuracy-partitions.json",
    "juliet-accuracy-partitions-v2.json",
)
TARGETS = {"development": 15, "heldOut": 30}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stable_key(value: str) -> str:
    return digest(f"{PROTOCOL}\n{value}".encode())


def json_document(value: object) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=True, sort_keys=True) + "\n").encode()


def template(path: str) -> str:
    # The basename survives source directory changes between Juliet packages.
    # Strip both the numbered flow variant and its optional translation-unit suffix.
    return re.sub(r"_\d{2}[a-z]?$", "", PurePosixPath(path).stem, flags=re.I).lower()


def is_primary(path: str) -> bool:
    file = PurePosixPath(path)
    return file.suffix.lower() in SOURCE_EXTENSIONS and bool(re.match(r"^CWE\d+_.*__", file.name, re.I))


def read_exposure(prior: Path) -> tuple[set[int], set[str], set[str], dict]:
    cases: set[int] = set()
    groups: set[str] = set()
    hashes: set[str] = set()
    references = {}
    for name, local in [
        *[(name, EVALUATION / name) for name in PRIOR_MANIFESTS],
        ("prior-archive-manifest.jsonl", prior / "manifest.jsonl"),
        ("prior-archive-source-index.jsonl", prior / "source_index.jsonl"),
    ]:
        data = local.read_bytes().replace(b"\r\n", b"\n")
        references[name] = digest(data)
        if name.endswith(".jsonl"):
            for line in data.splitlines():
                row = json.loads(line)
                if "sard_id" in row:
                    cases.add(row["sard_id"])
                elif is_primary(row["artifact_path"]):
                    groups.add(template(row["artifact_path"]))
                    hashes.add(row["actual_sha256"])
        else:
            doc = json.loads(data)
            rows = (
                [row for family in doc["families"] for row in family["selectedFiles"]]
                if "families" in doc
                else [row for subset in doc["splits"].values() for row in subset]
            )
            groups.update(template(row["path"]) for row in rows)
            hashes.update(row["sha256"] for row in rows)
    return cases, groups, hashes, references


def inventory(bundle: zipfile.ZipFile, prior_cases: set, prior_groups: set, prior_hashes: set):
    rows = []
    exclusions: Counter[str] = Counter()
    for name in sorted(n for n in bundle.namelist() if n.endswith("/manifest.sarif")):
        run = first_run(json.loads(bundle.read(name)))
        props = run.get("properties", {})
        if props.get("status") != "accepted" or not SCOPED_CWES.intersection(manifest_cwes(run)):
            exclusions["outsideAcceptedScope"] += 1
            continue
        sard_id, version = props["id"], props["version"]
        if sard_id in prior_cases:
            exclusions["previouslyInventoriedCaseId"] += 1
            continue
        base = name.removesuffix("/manifest.sarif")
        source = {a["path"]: a["sha256"] for a in artifacts(run) if a["path"] and is_primary(a["path"])}
        groups = {template(file) for file in source}
        if groups & prior_groups:
            exclusions["priorTemplate"] += 1
            continue
        if set(source.values()) & prior_hashes:
            exclusions["priorSourceHash"] += 1
            continue
        regions = sorted({
            (loc["cwe"], loc["path"], loc["start_line"], loc["end_line"])
            for loc in ground_truth_locations(run)
            if loc["cwe"] in SCOPED_CWES and loc["path"] in source
            and isinstance(loc["start_line"], int) and loc["start_line"] > 0
            and isinstance(loc["end_line"], int) and loc["end_line"] >= loc["start_line"]
        })
        cwes = {region[0] for region in regions}
        if (props.get("state") != "mixed" or len(groups) != 1 or len(cwes) != 1
                or not all(isinstance(h, str) and re.fullmatch(r"[a-f0-9]{64}", h) for h in source.values())):
            exclusions["ambiguousOrMissingPrimaryLabel"] += 1
            continue
        rows.append({
            "sardId": sard_id, "version": version, "manifest": name, "caseState": props["state"],
            "template": next(iter(groups)), "cwe": next(iter(cwes)),
            "source": [{"path": f"{base}/{file}", "sha256": h} for file, h in sorted(source.items())],
            "publishedPositiveRegions": [
                {"file": f"{base}/{file}", "startLine": start, "endLine": end}
                for _, file, start, end in regions
            ],
        })
    if len({r["sardId"] for r in rows}) != len(rows):
        raise ValueError("Eligible pool contains duplicate SARD case IDs.")
    return rows, exclusions


def allocate(rows: list[dict]) -> dict[str, list[dict]]:
    by_cwe = defaultdict(lambda: defaultdict(list))
    for row in rows:
        by_cwe[row["cwe"]][row["template"]].append(row)
    splits: dict[str, list[dict]] = {name: [] for name in TARGETS}
    for cwe, templates in sorted(by_cwe.items()):
        ordered = sorted(templates, key=stable_key)
        if len(ordered) < 2:
            raise ValueError(f"{cwe} has too few eligible templates for two independent splits.")
        cut = max(1, len(ordered) // 3)
        for split, group_names in (("development", ordered[:cut]), ("heldOut", ordered[cut:])):
            ranked = []
            for group in group_names:
                cases = sorted(templates[group], key=lambda row: stable_key(row["manifest"]))
                ranked.extend((rank, stable_key(row["manifest"]), row) for rank, row in enumerate(cases))
            if len(ranked) < TARGETS[split]:
                raise ValueError(f"{cwe} has {len(ranked)} {split} cases for target {TARGETS[split]}.")
            splits[split].extend(row for _, _, row in sorted(ranked)[:TARGETS[split]])
    return splits


def verify_sources(bundle: zipfile.ZipFile, splits: dict, previous: tuple[set, set, set]) -> None:
    case_ids, groups, hashes = (set(values) for values in previous)
    for split, rows in splits.items():
        split_ids = {row["sardId"] for row in rows}
        split_groups = {row["template"] for row in rows}
        split_hashes = {file["sha256"] for row in rows for file in row["source"]}
        if case_ids & split_ids or groups & split_groups or hashes & split_hashes:
            raise ValueError(f"{split} overlaps prior inputs or the other split.")
        case_ids.update(split_ids)
        groups.update(split_groups)
        hashes.update(split_hashes)
        for row in rows:
            line_counts = {}
            for file in row["source"]:
                data = bundle.read(file["path"])
                if digest(data) != file["sha256"]:
                    raise ValueError(f"Publisher source digest mismatch in SARD case {row['sardId']}.")
                line_counts[file["path"]] = len(data.splitlines())
            for region in row["publishedPositiveRegions"]:
                if region["endLine"] > line_counts[region["file"]]:
                    raise ValueError(f"Published label out of range in SARD case {row['sardId']}.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--prior-exposure", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with args.archive.open("rb") as archive_file:
        archive_sha256 = hashlib.file_digest(archive_file, "sha256").hexdigest()
    if archive_sha256 != ARCHIVE_SHA256:
        raise ValueError("Archive hash differs from NIST SARD suite 116.")
    cases, groups, hashes, references = read_exposure(args.prior_exposure)
    with zipfile.ZipFile(args.archive) as bundle:
        inventory_rows, exclusions = inventory(bundle, cases, groups, hashes)
        splits = allocate(inventory_rows)
        verify_sources(bundle, splits, (cases, groups, hashes))
    counts = {
        name: {"cases": len(rows), "templates": len({row["template"] for row in rows}),
               "positiveRegions": sum(len(row["publishedPositiveRegions"]) for row in rows),
               "negativeRegions": None, "byCwe": dict(Counter(row["cwe"] for row in rows))}
        for name, rows in splits.items()
    }
    manifest = {
        "schemaVersion": 1, "protocol": PROTOCOL,
        "publisher": "NIST SARD", "suite": 116, "version": "1.3.1", "archiveSha256": archive_sha256,
        "status": "membership_and_published_positive_regions_frozen",
        "unit": "published positive source region within a mixed Juliet case",
        "negativeLabelStatus": "pending_separate_source_region_mapping",
        "priorExposure": {"caseIds": len(cases), "templates": len(groups), "sourceHashes": len(hashes),
                          "normalizedInputDigests": references},
        "scopeCwes": sorted(SCOPED_CWES),
        "eligiblePool": {"cases": len(inventory_rows), "byCwe": dict(Counter(r["cwe"] for r in inventory_rows)),
                         "templates": len({row["template"] for row in inventory_rows})},
        "excluded": dict(exclusions), "counts": counts, "splits": splits,
        "scorerOutcomesUsedInSelection": False,
    }
    manifest["contentSha256"] = digest(json_document(manifest))
    with args.out.open("xb") as out:
        out.write(json_document(manifest))
    print(json.dumps({"eligible": manifest["eligiblePool"], "counts": counts, "excluded": exclusions,
                      "contentSha256": manifest["contentSha256"]}, sort_keys=True))


if __name__ == "__main__":
    main()
