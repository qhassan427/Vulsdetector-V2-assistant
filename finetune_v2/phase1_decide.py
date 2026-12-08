"""Phase 1 — a deliberately narrow deterministic decision rule, plus its control.

Evidence recovery says a fact was retrieved. It does not say the alert was
answered. This module asks the stricter question: when resolution yields *both*
a concrete destination capacity and a concrete write length, does comparing them
agree with the reviewers' gold labels?

The rule fires only when both quantities are constants:

    length <= capacity  ->  false_positive   (the write fits)
    length >  capacity  ->  true_positive    (the write does not fit)

Everything else abstains. No heuristics, no scoring, no partial credit.

Run on both populations:
    control  133 gold-labelled alerts -> measures accuracy
    target   110 abstentions          -> measures how many it could settle

Outputs phase1/decisions.jsonl and phase1/decision_report.json.
"""

from __future__ import annotations

import collections
import json
import os
import re
from typing import Any, Iterable

from phase1_resolve import attempt, read_jsonl, sink_args
from resolvers import RepoIndex, open_index

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PHASE0 = os.path.join(ROOT, "phase0")
PHASE1 = os.path.join(ROOT, "phase1")
INDEX_DIR = os.path.join(PHASE0, "index")

# argument index holding the number of bytes written, per sink
LENGTH_ARG = {"memcpy": 2, "memmove": 2, "memset": 2, "strncpy": 2, "bcopy": 2}

# A length-versus-capacity comparison only answers alerts that actually ask
# whether an access exceeds a buffer. Rules about other properties of the same
# call must abstain: `terminatestrncpy`, for instance, asks whether strncpy
# NUL-terminates, and a copy that fits comfortably can still fail to terminate.
BOUNDS_CWES = {"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-787", "CWE-788"}
NON_BOUNDS_RULES = {
    "terminatestrncpy", "bufferaccessoutofbounds",  # termination / cppcheck-specific
    "invalidscanf", "uninitvar", "uninitstructmember", "doublefree", "memleak",
    "nullpointer", "dangeroustypecast", "allocacalled", "bitwiseonboolean",
}


def rule_asks_about_bounds(rule_id: str, cwes: list[str]) -> bool:
    if (rule_id or "").split(":")[-1].lower() in NON_BOUNDS_RULES:
        return False
    return bool(set(cwes or []) & BOUNDS_CWES)
STRING_LITERAL = re.compile(r'^\s*"((?:[^"\\]|\\.)*)"\s*$')


def literal_length(expr: str) -> int | None:
    """Byte length of a string literal argument, including its terminator."""
    match = STRING_LITERAL.match(expr or "")
    if not match:
        return None
    body = match.group(1)
    body = re.sub(r"\\x[0-9a-fA-F]{2}", "X", body)
    body = re.sub(r"\\[0-7]{1,3}", "X", body)
    body = re.sub(r"\\.", "X", body)
    return len(body) + 1


def concrete_capacity(result: dict[str, Any]) -> int | None:
    if not result.get("recovered"):
        return None
    if isinstance(result.get("capacity"), int):
        return result["capacity"]
    # A caller-supplied buffer is only safe if the *smallest* one is.
    if isinstance(result.get("min_capacity"), int):
        return result["min_capacity"]
    return None


def write_length(callee: str | None, flagged: str, index: RepoIndex) -> tuple[int | None, str]:
    from resolvers import first_call

    _, args = first_call(flagged)
    if not callee or not args:
        return None, "no call parsed"

    if callee in LENGTH_ARG:
        position = LENGTH_ARG[callee]
        if position >= len(args):
            return None, "length argument absent"
        expr = args[position]
        value, _ = index.eval_size_expression(expr)
        return (value, "constant length") if value is not None else (None, f"length '{expr}' not constant")

    if callee in {"strcpy", "strcat"} and len(args) > 1:
        length = literal_length(args[1])
        if length is None:
            return None, "source is not a string literal"
        # strcat appends to unknown existing content, so its total is unbounded
        # by this evidence alone.
        return (length, "string literal") if callee == "strcpy" else (None, "strcat: prior content unknown")

    return None, f"no length rule for {callee}"


def decide(alert: dict[str, Any], target: dict[str, Any], index: RepoIndex) -> dict[str, Any]:
    flagged = alert["flagged_line"]
    callee, _, _ = sink_args(flagged)

    if not rule_asks_about_bounds(alert["rule_id"], alert.get("reported_cwes") or []):
        return {"callee": callee, "verdict": "abstain",
                "reason": "rule does not ask a bounds question",
                "capacity": None, "length": None}

    capacity_result = attempt("dst_capacity_unknown", alert, target, index)
    capacity = concrete_capacity(capacity_result)
    length, length_note = write_length(callee, flagged, index)

    row: dict[str, Any] = {
        "callee": callee,
        "capacity": capacity,
        "capacity_via": capacity_result.get("via", "declaration") if capacity is not None else None,
        "capacity_evidence": capacity_result.get("evidence"),
        "length": length,
        "length_note": length_note,
    }
    if capacity is None or length is None:
        row["verdict"] = "abstain"
        row["reason"] = ("capacity unresolved" if capacity is None else length_note)
        return row

    row["verdict"] = "false_positive" if length <= capacity else "true_positive"
    row["reason"] = f"length {length} {'<=' if length <= capacity else '>'} capacity {capacity}"
    return row


def main() -> None:
    os.makedirs(PHASE1, exist_ok=True)
    alerts = {a["record_id"]: a for a in read_jsonl(os.path.join(ROOT, "corpus", "alerts.jsonl"))}
    targets = list(read_jsonl(os.path.join(PHASE0, "targets.jsonl")))
    verification = {v["record_id"]: v for v in read_jsonl(os.path.join(PHASE0, "verification.jsonl"))}
    tree_root = {
        row["checkout_id"]: row["path"]
        for row in read_jsonl(os.path.join(PHASE0, "fetch_status.jsonl"))
        if row.get("path")
    }

    index_cache: dict[str, RepoIndex | None] = {}
    rows: list[dict[str, Any]] = []

    for target in targets:
        record_id = target["record_id"]
        checkout_id = verification.get(record_id, {}).get("checkout_id")
        if not checkout_id:
            continue
        if checkout_id not in index_cache:
            index_cache[checkout_id] = open_index(INDEX_DIR, checkout_id)
        index = index_cache[checkout_id]
        if index is None:
            continue

        root = tree_root.get(checkout_id)
        source = ""
        if root and target.get("file_path"):
            full = os.path.join(root, target["file_path"].replace("/", os.sep))
            if os.path.isfile(full):
                source = open(full, "rb").read().decode("utf-8", "replace")

        alert = alerts[record_id]
        try:
            result = decide(alert, {**target, "_source": source}, index)
        except Exception as exc:
            result = {"verdict": "abstain", "reason": f"error: {type(exc).__name__}: {exc}"[:160]}

        rows.append({
            "record_id": record_id,
            "role": target["role"],
            "gold_label": target["label"],
            "engine": alert["engine"],
            "rule_id": alert["rule_id"],
            "repo_name": target["repo_name"],
            "flagged_line": alert["flagged_line"],
            **result,
        })

    def summarise(role: str) -> dict[str, Any]:
        subset = [r for r in rows if r["role"] == role]
        decided = [r for r in subset if r["verdict"] != "abstain"]
        result: dict[str, Any] = {
            "alerts": len(subset),
            "decided": len(decided),
            "abstained": len(subset) - len(decided),
            "coverage": round(len(decided) / len(subset), 4) if subset else 0.0,
            "verdicts": dict(collections.Counter(r["verdict"] for r in decided)),
            "abstain_reasons": dict(collections.Counter(r["reason"] for r in subset
                                                        if r["verdict"] == "abstain").most_common(6)),
        }
        if role == "control":
            scored = [r for r in decided if r["gold_label"]]
            correct = [r for r in scored if r["verdict"] == r["gold_label"]]
            result["scored"] = len(scored)
            result["correct"] = len(correct)
            result["accuracy"] = round(len(correct) / len(scored), 4) if scored else None
            result["errors"] = [
                {"record_id": r["record_id"], "gold": r["gold_label"], "said": r["verdict"],
                 "reason": r["reason"], "evidence": r["capacity_evidence"]}
                for r in scored if r["verdict"] != r["gold_label"]
            ][:10]
        return result

    report = {"control": summarise("control"), "target": summarise("target")}

    with open(os.path.join(PHASE1, "decisions.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    with open(os.path.join(PHASE1, "decision_report.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False, sort_keys=True)

    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
