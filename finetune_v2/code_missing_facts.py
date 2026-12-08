"""Code every `uncertain` review reason into a missing-fact taxonomy.

When a reviewer abstained they wrote *which fact the packet did not contain*.
That free text is the most direct available evidence of what a context-resolution
layer would have to fetch, so the resolver set is derived from it rather than
guessed.

Multi-label by design: a single abstention often needs two facts (e.g. a macro
value *and* a callee contract) before it becomes decidable.

Outputs:
    corpus/uncertain_coded.jsonl      per-record categories + candidate resolvers
    corpus/missing_fact_taxonomy.json category counts, resolver demand, coverage

Run:  python finetune_v2/code_missing_facts.py
"""

from __future__ import annotations

import collections
import json
import os
import re
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "corpus")

# Each category maps to the resolver that would supply the missing fact, and to
# whether a cloned-and-parsed source tree is enough to answer it.
CATEGORIES: dict[str, dict[str, Any]] = {
    "dst_capacity_unknown": {
        "description": "Destination buffer capacity or declaration is not in the packet.",
        "resolver": "resolve_declaration + resolve_allocation_site",
        "parse_only_sufficient": True,
        "patterns": [
            r"destination(?:'s)? (?:capacity|bound|size)",
            r"capacity (?:of|for) (?:the )?destination",
            r"destination bounds?",
            r"(?:local-array|datum-)capacity",
            r"output-buffer contract",
            r"allocated element count",
            r"capacity of [\w>.\-]+",
            r"declarations? and capacity",
            r"definitions? and capacity",
            r"allocated [\w\-]+ (?:count|slot)",
            r"[\w\-]+ array capacity",
            r"stack-capacity contract",
            r"declarations of the source and destination",
            r"allocation behind",
            r"capac\w+ .{0,25}(?:supplied|provided|available)",
        ],
    },
    "src_extent_unknown": {
        "description": "Source object's readable extent is not in the packet.",
        "resolver": "resolve_declaration + resolve_allocation_site",
        "parse_only_sufficient": True,
        "patterns": [
            r"source (?:object|capacity|bound|extent)",
            r"source(?:'s)? (?:capacity|extent)",
            r"readable (?:range|bytes)",
            r"source bounds?",
            r"source argument range",
        ],
    },
    "macro_or_constant_unknown": {
        "description": "A macro expansion or named constant's value is unavailable.",
        "resolver": "resolve_macro",
        "parse_only_sufficient": True,
        "patterns": [
            r"\bmacro\b",
            r"\bexpansions?\b",
            r"#define",
            r"definition or runtime value of [A-Z_][A-Z0-9_]{2,}",
            r"value of [A-Z_][A-Z0-9_]{3,}",
        ],
    },
    "callee_contract_unknown": {
        "description": "A called helper's return/allocation contract or body is absent.",
        "resolver": "resolve_function_definition",
        "parse_only_sufficient": True,
        "patterns": [
            r"helper(?:'s)?(?: contract| implementation)?",
            r"contract (?:of|for) \w+",
            r"return contract",
            r"implementation (?:is|are) absent",
            r"contracts? .{0,40}(?:absent|unavailable|missing|not (?:supplied|provided))",
            r"omits the [\w]+ contract",
            r"[\w]+ contract and implementation",
            r"(?:alignment|row_stride) contracts?",
            r"(?:supply|supplies|provide|provides|omits) the [\w/]+ contract",
            r"return-value contract",
            r"nonlocal-control-flow contract",
            r"function declaration",
            # Generic "<callee> contract", minus the phrases that belong to the
            # caller / destination-capacity categories instead.
            r"\b(?!caller|stack|output|structure|frame|datum)[\w/]+[- ]contract\b",
        ],
    },
    "caller_contract_unknown": {
        "description": "Caller-supplied argument bounds or invariants are absent.",
        "resolver": "find_callers",
        "parse_only_sufficient": True,
        "patterns": [
            r"caller-(?:provided|owned|supplied)",
            r"caller contract",
            r"no caller contract",
            r"frame(?:/function)? (?:contracts|invariants)",
            r"caller invariant",
        ],
    },
    "type_size_or_range_unknown": {
        "description": "A type definition, sizeof, or integer range is unavailable.",
        "resolver": "resolve_type_definition",
        "parse_only_sufficient": True,
        "patterns": [
            r"type (?:and|or) (?:possible )?range",
            r"type(?:'s)? and storage size",
            r"definitions? and sizes",
            r"storage size",
            r"\bsizeof\b .{0,30}(?:absent|unavailable|missing)",
            r"return type and range",
            r"type and (?:the )?range",
            r"(?:type|types) .{0,30}(?:are|is) (?:absent|unavailable|missing)",
            r"definitions? and resulting sizes",
            r"resulting sizes of",
            r"declared type and attainable range",
            r"member's declared type",
            r"definitions? and layout",
            r"either type definition",
            r"type definition or",
        ],
    },
    "struct_field_invariant_unknown": {
        "description": "A pointer/length pairing invariant inside a struct is absent.",
        "resolver": "resolve_type_definition + scan_field_uses",
        "parse_only_sufficient": True,
        "patterns": [
            r"structure/caller invariant",
            r"contract tying that pointer",
            r"pointer to its length",
            r"struct(?:ure)? invariant",
        ],
    },
    "reachability_unknown": {
        "description": "Whether the flagged path is reachable cannot be established.",
        "resolver": "resolve_global_or_const + guard_dominates",
        "parse_only_sufficient": True,
        "patterns": [
            r"reachab\w+",
            r"control flow cannot be determined",
            r"path .{0,30}(?:is|are) reachable",
        ],
    },
    "context_window_truncated": {
        "description": (
            "The extracted code window starts or ends inside unmatched blocks, so the "
            "enclosing control flow is missing. Distinct from the other categories: the "
            "fact exists in the same function, the packet just cut it off."
        ),
        "resolver": "re_extract_full_function",
        "parse_only_sufficient": True,
        "patterns": [
            r"unmatched enclosing blocks",
            r"context begins inside",
            r"truncated context",
        ],
    },
    "platform_model_unknown": {
        "description": "Result depends on the target data model / build configuration.",
        "resolver": "build_configuration (NOT answerable by parsing alone)",
        "parse_only_sufficient": False,
        "patterns": [
            r"data model",
            r"32-bit .{0,20}64-bit",
            r"platform-dependent",
            r"size_t width",
            r"platform widths",
            r"compilation target",
            r"target .{0,20}width",
        ],
    },
}

COMPILED = {
    name: [re.compile(p, re.IGNORECASE) for p in spec["patterns"]]
    for name, spec in CATEGORIES.items()
}


def read_jsonl(path: str):
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def classify(reason: str) -> list[str]:
    # Reviewers wrap identifiers in backticks, which breaks \w+ adjacency.
    text = reason.replace("`", "")
    return sorted(
        name for name, regexes in COMPILED.items() if any(r.search(text) for r in regexes)
    )


def main() -> None:
    labels = {row["record_id"]: row for row in read_jsonl(os.path.join(CORPUS, "labels.jsonl"))}
    alerts = {row["record_id"]: row for row in read_jsonl(os.path.join(CORPUS, "alerts.jsonl"))}

    # One abstention reason per uncertain record: prefer the primary reviewer's.
    reasons: dict[str, dict[str, Any]] = {}
    for review in read_jsonl(os.path.join(CORPUS, "reviews.jsonl")):
        rid = review["record_id"]
        label = labels.get(rid)
        if not label or label["tier"] != "uncertain" or label["gate_status"] == "retracted":
            continue
        if review["decision"] in {"true_positive", "false_positive"}:
            continue
        if not (review.get("reason") or "").strip():
            continue
        if rid not in reasons or review["role"] == "primary":
            reasons[rid] = review

    coded: list[dict[str, Any]] = []
    cat_counts: collections.Counter[str] = collections.Counter()
    resolver_demand: collections.Counter[str] = collections.Counter()
    per_engine: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
    combo_counts: collections.Counter[str] = collections.Counter()
    unclassified: list[dict[str, str]] = []

    for rid in sorted(reasons):
        review = reasons[rid]
        alert = alerts[rid]
        label = labels[rid]
        reason = review["reason"] or ""
        cats = classify(reason)

        if not cats:
            unclassified.append({"record_id": rid, "reason": reason})
        for cat in cats:
            cat_counts[cat] += 1
            resolver_demand[CATEGORIES[cat]["resolver"]] += 1
            per_engine[alert["engine"]][cat] += 1
        combo_counts["+".join(cats) if cats else "UNCLASSIFIED"] += 1

        provenance = alert["provenance"]
        coded.append(
            {
                "record_id": rid,
                "engine": alert["engine"],
                "rule_id": alert["rule_id"],
                "reported_cwes": alert["reported_cwes"],
                "missing_facts": cats,
                "resolvers": sorted({CATEGORIES[c]["resolver"] for c in cats}),
                "parse_only_sufficient": bool(cats)
                and all(CATEGORIES[c]["parse_only_sufficient"] for c in cats),
                "checkout_ready": bool(provenance.get("repo_name") and provenance.get("commit_hash")),
                "repo_name": provenance.get("repo_name"),
                "commit_hash": provenance.get("commit_hash"),
                "file_path": provenance.get("file_path"),
                "gate_status": label["gate_status"],
                "reason": reason,
            }
        )

    total = len(coded)
    resolvable = [c for c in coded if c["parse_only_sufficient"] and c["checkout_ready"]]
    summary = {
        "uncertain_records_coded": total,
        "unclassified": len(unclassified),
        "classified_rate": round(1 - len(unclassified) / total, 4) if total else 0.0,
        "addressable_by_clone_and_parse": len(resolvable),
        "addressable_rate": round(len(resolvable) / total, 4) if total else 0.0,
        "category_counts": dict(cat_counts.most_common()),
        "resolver_demand": dict(resolver_demand.most_common()),
        "categories_per_record": dict(
            collections.Counter(len(c["missing_facts"]) for c in coded)
        ),
        "top_combinations": dict(combo_counts.most_common(12)),
        "per_engine": {e: dict(c.most_common()) for e, c in sorted(per_engine.items())},
        "category_reference": {
            name: {
                "description": spec["description"],
                "resolver": spec["resolver"],
                "parse_only_sufficient": spec["parse_only_sufficient"],
            }
            for name, spec in CATEGORIES.items()
        },
        "unclassified_samples": unclassified[:15],
    }

    with open(os.path.join(CORPUS, "uncertain_coded.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for row in coded:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    with open(os.path.join(CORPUS, "missing_fact_taxonomy.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(summary, fh, indent=2, ensure_ascii=False, sort_keys=True)

    print(json.dumps({k: v for k, v in summary.items() if k not in
                      {"category_reference", "unclassified_samples"}}, indent=2))
    if unclassified:
        print("\n--- UNCLASSIFIED ---")
        for row in unclassified[:15]:
            print(" ", row["reason"][:220].replace("\n", " "))


if __name__ == "__main__":
    main()
