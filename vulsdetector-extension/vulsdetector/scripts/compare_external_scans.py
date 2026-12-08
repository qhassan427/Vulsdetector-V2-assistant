"""Compare two external scan tags; optionally save every observation with --churn-json."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sys

DECISIVE = {"violation-supported", "bounded-safety-evidenced"}
KEY_FIELDS = ("repository", "origin", "commit", "file", "startLine", "endLine",
              "startColumn", "endColumn", "ruleId", "engine")


def scan_path(tag):
    return Path("evaluation/results") / f"external-repository-scan-{tag}.json"


def load_scan(path):
    raw = path.read_bytes()
    data = json.loads(raw)
    groups = defaultdict(list)
    receipts = []
    if not isinstance(data.get("repositories"), list) or not data["repositories"]:
        raise ValueError(f"{path}: expected a list of scanned repositories")
    for repo in data["repositories"]:
        if not isinstance(repo.get("findings"), list):
            raise ValueError(f"{path}: missing per-repository findings")
        repo_key = tuple(repo.get(name) for name in KEY_FIELDS[:3])
        if not all(isinstance(value, str) and value.strip() for value in repo_key):
            raise ValueError(f"{path}: missing repository identity or revision")
        errors = repo.get("scannerErrors")
        receipt = dict(zip(KEY_FIELDS[:3], repo_key))
        if isinstance(errors, dict):
            receipt["scannerErrors"] = {engine: len(messages) for engine, messages in errors.items()}
        else:
            receipt["scannerErrors"] = None
        receipts.append(receipt)
        for index, item in enumerate(repo["findings"]):
            start = item.get("startLine")
            if (not all(isinstance(item.get(name), str) and item[name].strip()
                        for name in ("file", "engine", "ruleId", "evidenceOutcome"))
                    or type(start) is not int or start < 1):
                raise ValueError(f"{path}: incomplete observation {repo_key[0]}[{index}]")
            end = item.get("endLine", start)
            key = (*repo_key, item["file"].replace(chr(92), "/"), start, end,
                   item.get("startColumn"), item.get("endColumn"), item["ruleId"], item["engine"])
            observation = dict(item, reportIndex=index)
            groups[key].append(observation)
    count = sum(map(len, groups.values()))
    if data["summary"]["findings"] != count:
        raise ValueError(f"{path}: summary total disagrees with observations ({count})")
    metadata = {"inputSha256": hashlib.sha256(raw).hexdigest(), "observations": count,
                "repositories": receipts, "tools": data.get("tools"), "selection": data.get("selection")}
    return data["summary"], groups, metadata


def compare_group(before, after):
    if not before:
        return "added"
    if not after:
        return "removed"
    if len(before) != 1 or len(after) != 1:
        return "ambiguous"
    old, new = before[0], after[0]
    if old["evidenceOutcome"] != new["evidenceOutcome"]:
        return "outcome_changed"
    if old.get("propertyPack") != new.get("propertyPack"):
        return "evidence_changed"
    if old.get("evidenceSha256") != new.get("evidenceSha256"):
        return "evidence_changed"
    return "same_outcome"


def scan_issue_status(receipts, key, side):
    for receipt in receipts:
        if (receipt["repository"], receipt["origin"], receipt["commit"]) != key[:3]:
            continue
        errors = receipt["scannerErrors"]
        if errors is None:
            return f"not_seen_{side}_coverage_unknown"
        if errors.get(key[-1], 0):
            return f"not_seen_{side}_scanner_issues"
    return None


def compare(old_groups, new_groups, old_meta, new_meta):
    rows = []
    for key in sorted(old_groups.keys() | new_groups.keys(), key=lambda k: json.dumps(k)):
        before, after = old_groups.get(key, []), new_groups.get(key, [])
        status = compare_group(before, after)
        if status == "added":
            status = scan_issue_status(old_meta["repositories"], key, "before") or status
        elif status == "removed":
            status = scan_issue_status(new_meta["repositories"], key, "after") or status
        rows.append({"identity": dict(zip(KEY_FIELDS, key)), "status": status,
                     "before": before, "after": after})
    return rows


def print_summary(old, new, old_meta, new_meta, groups):
    print("== summary ==")
    for label, summary, metadata in (("before", old, old_meta), ("after", new, new_meta)):
        count = summary["findings"]
        coverage = summary["decisiveEvidenceCoverage"]
        print(f"{label:7} findings={count:5} decisive={round(coverage*count)} "
              f"coverage={coverage:.4f} outcomes={summary['evidenceOutcomes']}")
        for repo in metadata["repositories"]:
            errors = repo["scannerErrors"]
            if errors is None:
                print(f"  {repo['repository']}: scanner coverage unknown")
            elif any(errors.values()):
                issues = ", ".join(f"{engine}={n}" for engine, n in errors.items() if n)
                print(f"  {repo['repository']} scanner issues: {issues}")
    print("\n== property packs ==")
    before, after = old["propertyPacks"], new["propertyPacks"]
    for pack in sorted(before.keys() | after.keys()):
        a, b = before.get(pack, 0), after.get(pack, 0)
        print(f"  {pack:24} {a:5} -> {b:5}  ({b-a:+d})")

    print("\n== observation groups ==")
    for status, count in sorted(Counter(row["status"] for row in groups).items()):
        print(f"  {status}: {count}")
    transitions, gained, lost = Counter(), [], []
    for row in groups:
        if row["status"] != "outcome_changed":
            continue
        a, b = row["before"][0]["evidenceOutcome"], row["after"][0]["evidenceOutcome"]
        transitions[a, b] += 1
        if a not in DECISIVE and b in DECISIVE:
            gained.append(row)
        if a in DECISIVE and b not in DECISIVE:
            lost.append(row)
    print("\n== outcome transitions over uniquely matched findings ==")
    for (a, b), count in transitions.most_common():
        print(f"  {a:26} -> {b:26} {count}")
    if not transitions:
        print("  (none)")
    print("\n== newly decisive, by pack and rule ==")
    by_rule = Counter((r["after"][0].get("propertyPack", ""), r["identity"]["ruleId"],
                       r["after"][0]["evidenceOutcome"]) for r in gained)
    for (pack, rule, outcome), count in by_rule.most_common(20):
        print(f"  {pack:22} {rule[:34]:34} {outcome:26} {count}")
    print(f"  total newly decisive: {len(gained)}\n  total withdrawn: {len(lost)}")
    for row in lost[:10] + gained[:8]:
        ident = row["identity"]
        print(f"  {ident['repository']} {ident['file']}:{ident['startLine']} [{ident['ruleId']}] "
              f"{row['before'][0]['evidenceOutcome']} -> {row['after'][0]['evidenceOutcome']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--churn-json", type=Path, help="write all groups, scan identities and error counts")
    options = parser.parse_args()
    inputs = [scan_path(tag) for tag in (options.before, options.after)]
    if options.churn_json and options.churn_json.resolve() in {p.resolve() for p in inputs}:
        parser.error("the output must differ from both input scans")
    old, old_groups, old_meta = load_scan(inputs[0])
    new, new_groups, new_meta = load_scan(inputs[1])
    rows = compare(old_groups, new_groups, old_meta, new_meta)
    print_summary(old, new, old_meta, new_meta, rows)
    if options.churn_json:
        doc = {"schemaVersion": 1, "before": old_meta, "after": new_meta, "groups": rows}
        options.churn_json.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(str(error))
