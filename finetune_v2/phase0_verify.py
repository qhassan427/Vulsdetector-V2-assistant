"""Phase 0 step 4 — the success criterion.

Phase 0 succeeds only if each reviewed alert can be put back where it came from:
the recorded file exists at the pre-patch commit, the containing function is in
the symbol index, and the exact body the reviewer read is present in that file.

Anything short of that means a resolver would be reasoning about different code
than the reviewer saw, so the comparison to their abstention would be invalid.

Checks per alert, strictest first:
    file_present      the recorded path exists in the fetched tree
    function_indexed  a function of that name is indexed in that file
    body_exact        the reviewed body appears verbatim (whitespace-normalised)
    body_whitespace   appears ignoring all whitespace (formatting drift only)

Outputs phase0/verification.jsonl and phase0/verification_report.json.

Run:  python finetune_v2/phase0_verify.py
"""

from __future__ import annotations

import collections
import json
import os
import re
import sqlite3
from typing import Any, Iterable

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PHASE0 = os.path.join(ROOT, "phase0")
INDEX_DIR = os.path.join(PHASE0, "index")


def read_jsonl(path: str) -> Iterable[dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def norm_lines(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.replace("\r\n", "\n").splitlines()).strip()


def strip_ws(text: str) -> str:
    return re.sub(r"\s+", "", text)


def main() -> None:
    targets = list(read_jsonl(os.path.join(PHASE0, "targets.jsonl")))
    manifest = {m["checkout_id"]: m for m in read_jsonl(os.path.join(PHASE0, "checkout_manifest.jsonl"))}
    fetched = {
        row["checkout_id"]: row
        for row in read_jsonl(os.path.join(PHASE0, "fetch_status.jsonl"))
        if row["status"] in {"ok", "partial", "cached"} and row.get("path")
    }
    alerts = {a["record_id"]: a for a in read_jsonl(os.path.join(ROOT, "corpus", "alerts.jsonl"))}

    record_to_checkout: dict[str, str] = {}
    for checkout_id, entry in manifest.items():
        for record_id in entry["record_ids"]:
            record_to_checkout[record_id] = checkout_id

    results: list[dict[str, Any]] = []
    db_cache: dict[str, sqlite3.Connection | None] = {}

    for target in targets:
        record_id = target["record_id"]
        checkout_id = record_to_checkout.get(record_id)
        row: dict[str, Any] = {
            "record_id": record_id,
            "role": target["role"],
            "checkout_id": checkout_id,
            "repo_name": target["repo_name"],
            "file_path": target["file_path"],
            "func_name": target["func_name"],
            "status": "not_fetched",
            "file_present": False,
            "function_indexed": False,
            "body_exact": False,
            "body_whitespace": False,
        }

        if not checkout_id or checkout_id not in fetched:
            results.append(row)
            continue

        tree_root = fetched[checkout_id]["path"]
        file_path = target["file_path"] or ""
        full = os.path.join(tree_root, file_path.replace("/", os.sep))
        row["status"] = "checked"

        if os.path.isfile(full):
            row["file_present"] = True
            try:
                source = open(full, "rb").read().decode("utf-8", "replace")
            except OSError:
                source = ""
            body = alerts[record_id]["context"]
            if body:
                if norm_lines(body) in norm_lines(source):
                    row["body_exact"] = True
                    row["body_whitespace"] = True
                elif strip_ws(body) in strip_ws(source):
                    row["body_whitespace"] = True

        if checkout_id not in db_cache:
            db_path = os.path.join(INDEX_DIR, checkout_id.replace("/", "_") + ".db")
            db_cache[checkout_id] = sqlite3.connect(db_path) if os.path.exists(db_path) else None
        conn = db_cache[checkout_id]
        if conn is not None and target["func_name"]:
            hit = conn.execute(
                "SELECT COUNT(*) FROM functions fn JOIN files f ON f.id=fn.file_id"
                " WHERE fn.name=? AND f.path=?",
                (target["func_name"], file_path),
            ).fetchone()
            if hit and hit[0]:
                row["function_indexed"] = True
            else:
                anywhere = conn.execute(
                    "SELECT COUNT(*) FROM functions WHERE name=?", (target["func_name"],)
                ).fetchone()
                row["function_elsewhere"] = bool(anywhere and anywhere[0])
        results.append(row)

    checked = [r for r in results if r["status"] == "checked"]
    by_role: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
    for row in results:
        counter = by_role[row["role"]]
        counter["total"] += 1
        if row["status"] != "checked":
            counter["not_fetched"] += 1
            continue
        counter["checked"] += 1
        for key in ("file_present", "function_indexed", "body_exact", "body_whitespace"):
            if row[key]:
                counter[key] += 1
        if row["file_present"] and row["body_whitespace"] and row["function_indexed"]:
            counter["fully_rematerialized"] += 1

    report = {
        "alerts_total": len(results),
        "checked": len(checked),
        "by_role": {role: dict(counter) for role, counter in sorted(by_role.items())},
        "failures": {
            "file_missing": [r["record_id"] for r in checked if not r["file_present"]][:25],
            "body_not_found": [
                r["record_id"] for r in checked if r["file_present"] and not r["body_whitespace"]
            ][:25],
            "function_not_indexed": [
                r["record_id"] for r in checked if r["file_present"] and not r["function_indexed"]
            ][:25],
        },
    }

    with open(os.path.join(PHASE0, "verification.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for row in results:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    with open(os.path.join(PHASE0, "verification_report.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False, sort_keys=True)

    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
