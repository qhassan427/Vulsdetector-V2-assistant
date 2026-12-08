"""Phase 1 — can deterministic resolution supply the facts reviewers lacked?

Phase 1 deliberately measures *evidence recovery*, not decidability. Deciding an
alert requires a judgement; recovering a named fact does not. Because every
abstention states which fact was missing (corpus/uncertain_coded.jsonl), we can
check objectively whether a resolver retrieved that fact — with no new
judgement, no LLM, and no re-review.

For each alert and each missing-fact category it was coded with, the matching
resolver runs and the result is recorded as recovered / not recovered, always
with the file:line the answer came from.

Outputs:
    phase1/resolution.jsonl   per alert, per demanded fact
    phase1/report.json        recovery rates overall, per category, per engine

Run:  python finetune_v2/phase1_resolve.py
"""

from __future__ import annotations

import collections
import json
import os
import re
from typing import Any, Iterable

from tree_sitter import Language, Parser
import tree_sitter_c as ts_c

from resolvers import (
    C_KEYWORDS,
    SINK_ARGS,
    RepoIndex,
    base_symbol,
    find_alias_in_source,
    find_allocation_in_source,
    first_call,
    identifiers,
    open_index,
    param_index,
    split_args,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PHASE0 = os.path.join(ROOT, "phase0")
PHASE1 = os.path.join(ROOT, "phase1")
INDEX_DIR = os.path.join(PHASE0, "index")

C_LANG = Language(ts_c.language())

# Library functions whose contract is standard; resolving their bodies is not
# what a reviewer meant by "the helper's contract is absent".
STDLIB = {
    "memcpy", "memmove", "memset", "strcpy", "strncpy", "strcat", "strncat",
    "sprintf", "snprintf", "vsprintf", "vsnprintf", "printf", "fprintf", "sscanf",
    "malloc", "calloc", "realloc", "free", "strlen", "sizeof", "alloca", "abort",
    "exit", "assert", "memcmp", "strcmp", "strncmp", "fread", "fwrite", "fopen",
    "fclose", "puts", "putchar", "toupper", "tolower", "isdigit", "isalpha",
}


def read_jsonl(path: str) -> Iterable[dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def calls_in(text: str) -> list[str]:
    """Every callee name appearing in a code fragment, in order."""
    try:
        tree = Parser(C_LANG).parse(text.encode("utf-8", "replace"))
    except Exception:
        return []
    src = text.encode("utf-8", "replace")
    found: list[str] = []
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None and fn.type == "identifier":
                name = src[fn.start_byte:fn.end_byte].decode("utf-8", "replace")
                if name not in found:
                    found.append(name)
        stack.extend(reversed(node.children))
    return found


def macro_candidates(text: str) -> list[str]:
    """Identifiers shaped like macros: ALL_CAPS with at least three characters."""
    return [n for n in identifiers(text)
            if len(n) >= 3 and n.isupper() and n not in C_KEYWORDS]


def sink_args(flagged_line: str) -> tuple[str | None, str | None, str | None]:
    """(callee, destination expression, source expression) for the flagged sink."""
    callee, args = first_call(flagged_line)
    if not callee or not args:
        return callee, None, None
    dst_i, src_i = SINK_ARGS.get(callee, (0, 1 if len(args) > 1 else None))
    dst = args[dst_i] if dst_i is not None and dst_i < len(args) else None
    src = args[src_i] if src_i is not None and src_i < len(args) else None
    return callee, dst, src


# --------------------------------------------------------------------------
# one attempt per missing-fact category
# --------------------------------------------------------------------------
def attempt(category: str, alert: dict[str, Any], target: dict[str, Any],
            index: RepoIndex) -> dict[str, Any]:
    flagged = alert["flagged_line"]
    context = alert["context"]
    scope = target.get("func_name")
    # MegaVul stores "requires login" when it could not extract the matched
    # code. Only the categories that read the flagged line are affected; the
    # ones that read the whole function context still work.
    flagged_unusable = (flagged.strip() in {"requires login", ""}
                        or len(flagged.strip()) < 6)
    callee, dst, src = sink_args(flagged) if not flagged_unusable else (None, None, None)

    if category in {"dst_capacity_unknown", "src_extent_unknown"}:
        if flagged_unusable:
            return {"recovered": False, "unusable_alert": True,
                    "reason": "flagged line unavailable in source dataset "
                              "(MegaVul placeholder)"}
        expr = dst if category == "dst_capacity_unknown" else src
        if not expr:
            # cppcheck alerts often flag a non-call line; fall back to the
            # first identifier on the line.
            names = identifiers(flagged)
            expr = names[0] if names else None
        if not expr:
            return {"recovered": False, "reason": "no destination expression on flagged line"}
        result = index.resolve_capacity(expr, scope)
        if result["found"]:
            return {"recovered": True, "capacity": result["capacity"],
                    "symbol": result["symbol"],
                    "size_expression": result["size_expression"],
                    "evidence": (result.get("declaration") or {}).get("evidence")
                                or result.get("evidence"),
                    "macro_chain": result["macro_chain"]}
        # A pointer has no intrinsic capacity. Its size is established either
        # where it was allocated, or by whoever passed it in. Both are exactly
        # the cross-function facts a snippet cannot contain.
        symbol = base_symbol(expr)
        if not symbol:
            return {"recovered": False, "reason": result.get("reason")}

        source = target.get("_source", "")
        if source:
            alloc = find_allocation_in_source(source, symbol)
            if alloc["found"]:
                return {"recovered": True, "via": "allocation_site",
                        "symbol": symbol, "allocator": alloc["allocator"],
                        "size_expression": alloc["size_expression"],
                        "evidence": f"{target['file_path']}:{alloc['line']}"}

            # A local pointer may simply alias a sized object; follow one hop.
            alias = find_alias_in_source(source, symbol)
            if alias["found"]:
                aliased = index.resolve_capacity(alias["expression"], scope)
                if aliased["found"]:
                    return {"recovered": True, "via": "pointer_alias",
                            "symbol": symbol, "aliases": alias["expression"],
                            "capacity": aliased["capacity"],
                            "size_expression": aliased["size_expression"],
                            "macro_chain": aliased["macro_chain"],
                            "evidence": [f"{target['file_path']}:{alias['line']}",
                                         (aliased.get("declaration") or {}).get("evidence")
                                         or aliased.get("evidence")]}

        decl = index.resolve_declaration(symbol, scope)
        if decl.get("found") and decl.get("kind") == "param" and scope:
            fn = index.resolve_function_definition(scope)
            position = param_index(fn.get("params", ""), symbol) if fn["found"] else None
            if position is not None:
                callers = index.find_callers(scope)
                supplied = []
                for site in callers["call_sites"]:
                    args = split_args(site["args"])
                    if position >= len(args):
                        continue
                    passed = args[position]
                    capacity = index.resolve_capacity(passed, site["caller"])
                    supplied.append({
                        "caller": site["caller"], "argument": passed,
                        "capacity": capacity.get("capacity"),
                        "evidence": site["evidence"],
                    })
                concrete = [s for s in supplied if s["capacity"] is not None]
                if concrete:
                    return {"recovered": True, "via": "caller_supplied_buffer",
                            "symbol": symbol, "param_index": position,
                            "capacities": sorted({s["capacity"] for s in concrete}),
                            "min_capacity": min(s["capacity"] for s in concrete),
                            "call_sites_examined": len(supplied),
                            "call_site_total": callers["call_site_count"],
                            "evidence": [s["evidence"] for s in concrete][:4]}
                if supplied:
                    return {"recovered": False, "via": "caller_supplied_buffer",
                            "reason": "callers found but none pass a sized buffer",
                            "symbol": symbol, "call_sites_examined": len(supplied)}

        return {"recovered": False, "reason": result.get("reason"),
                "symbol": symbol,
                "declaration_found": decl.get("found", False),
                "declaration_kind": decl.get("kind") if decl.get("found") else None,
                "declared_type": decl.get("type") if decl.get("found") else None,
                "evidence": decl.get("evidence") if decl.get("found") else None}

    if category == "macro_or_constant_unknown":
        resolved, unresolved = [], []
        for name in macro_candidates(flagged) or macro_candidates(context):
            macro = index.resolve_macro(name)
            if macro["found"]:
                resolved.append({"name": name, "value": macro["value"],
                                 "numeric": macro["numeric"],
                                 "evidence": macro["evidence"],
                                 "ambiguous": macro["conflicting_definitions"]})
            else:
                unresolved.append(name)
        return {"recovered": bool(resolved), "resolved": resolved[:6],
                "unresolved": unresolved[:6],
                "reason": None if resolved else "no macro identifiers resolved"}

    if category == "callee_contract_unknown":
        wanted = [c for c in calls_in(context) if c not in STDLIB and c != scope]
        resolved, unresolved = [], []
        for name in wanted[:12]:
            fn = index.resolve_function_definition(name)
            (resolved if fn["found"] else unresolved).append(
                {"name": name, "signature": fn.get("signature"),
                 "evidence": fn.get("evidence")} if fn["found"] else name
            )
        return {"recovered": bool(resolved), "resolved": resolved[:6],
                "unresolved": unresolved[:6], "callees_considered": len(wanted),
                "reason": None if resolved else "no non-stdlib callee definitions found"}

    if category == "caller_contract_unknown":
        if not scope:
            return {"recovered": False, "reason": "enclosing function unknown"}
        callers = index.find_callers(scope)
        return {"recovered": callers["found"],
                "call_site_count": callers["call_site_count"],
                "call_sites": callers["call_sites"][:5],
                "reason": None if callers["found"] else "no call sites in this repository"}

    if category in {"type_size_or_range_unknown", "struct_field_invariant_unknown"}:
        symbol = base_symbol(dst or flagged)
        decl = index.resolve_declaration(symbol, scope) if symbol else {"found": False}
        type_name = None
        if decl.get("found"):
            match = re.search(r"[A-Za-z_]\w*", (decl.get("type") or ""))
            type_name = match.group(0) if match else None
        type_def = index.resolve_type_definition(type_name) if type_name else {"found": False}
        recovered = bool(decl.get("found") and (type_def["found"] or decl.get("type")))
        return {"recovered": recovered,
                "declared_type": decl.get("type"),
                "type_definition_found": type_def["found"],
                "evidence": type_def.get("evidence") or decl.get("evidence"),
                "reason": None if recovered else "declaration/type not found"}

    if category == "reachability_unknown":
        resolved = []
        for name in macro_candidates(context)[:8]:
            macro = index.resolve_macro(name)
            if macro["found"]:
                resolved.append({"name": name, "value": macro["value"],
                                 "evidence": macro["evidence"]})
        return {"recovered": bool(resolved), "resolved": resolved[:5],
                "reason": None if resolved else "no controlling constant resolved"}

    if category == "context_window_truncated":
        fn = index.resolve_function_definition(scope) if scope else {"found": False}
        return {"recovered": fn["found"], "evidence": fn.get("evidence"),
                "reason": None if fn["found"] else "function not indexed"}

    if category == "platform_model_unknown":
        return {"recovered": False, "reason": "requires build configuration; "
                                              "not answerable by parsing (expected)"}

    return {"recovered": False, "reason": f"no resolver for category {category}"}


def main() -> None:
    os.makedirs(PHASE1, exist_ok=True)

    alerts = {a["record_id"]: a for a in read_jsonl(os.path.join(ROOT, "corpus", "alerts.jsonl"))}
    targets = list(read_jsonl(os.path.join(PHASE0, "targets.jsonl")))
    coded = {c["record_id"]: c for c in read_jsonl(os.path.join(ROOT, "corpus", "uncertain_coded.jsonl"))}
    verification = {v["record_id"]: v for v in read_jsonl(os.path.join(PHASE0, "verification.jsonl"))}

    tree_root = {
        row["checkout_id"]: row["path"]
        for row in read_jsonl(os.path.join(PHASE0, "fetch_status.jsonl"))
        if row.get("path")
    }

    index_cache: dict[str, RepoIndex | None] = {}
    rows: list[dict[str, Any]] = []

    for target in targets:
        if target["role"] != "target":
            continue
        record_id = target["record_id"]
        checkout_id = verification.get(record_id, {}).get("checkout_id")
        if not checkout_id:
            continue
        if checkout_id not in index_cache:
            index_cache[checkout_id] = open_index(INDEX_DIR, checkout_id,
                                                  tree_root.get(checkout_id))
        index = index_cache[checkout_id]
        if index is None:
            continue

        alert = alerts[record_id]
        # The whole file backing this alert, for facts the index does not hold
        # (notably which allocation assigned a pointer).
        root = tree_root.get(checkout_id)
        source = ""
        if root and target.get("file_path"):
            full = os.path.join(root, target["file_path"].replace("/", os.sep))
            if os.path.isfile(full):
                source = open(full, "rb").read().decode("utf-8", "replace")
        target = {**target, "_source": source}

        facts = coded.get(record_id, {}).get("missing_facts", [])
        attempts = {}
        for category in facts:
            try:
                attempts[category] = attempt(category, alert, target, index)
            except Exception as exc:
                attempts[category] = {"recovered": False,
                                      "reason": f"resolver error: {type(exc).__name__}: {exc}"[:200]}

        recovered = [c for c, r in attempts.items() if r["recovered"]]
        rows.append({
            "record_id": record_id,
            "engine": alert["engine"],
            "rule_id": alert["rule_id"],
            "repo_name": target["repo_name"],
            "func_name": target["func_name"],
            "flagged_line": alert["flagged_line"],
            "missing_facts": facts,
            "attempts": attempts,
            "facts_recovered": sorted(recovered),
            "facts_total": len(facts),
            "all_recovered": bool(facts) and len(recovered) == len(facts),
            "any_recovered": bool(recovered),
        })

    # ---- aggregate --------------------------------------------------------
    per_category = collections.defaultdict(lambda: {"demanded": 0, "recovered": 0})
    per_engine = collections.defaultdict(lambda: {"alerts": 0, "all": 0, "any": 0})
    fail_reasons = collections.Counter()

    for row in rows:
        engine = per_engine[row["engine"]]
        engine["alerts"] += 1
        engine["all"] += int(row["all_recovered"])
        engine["any"] += int(row["any_recovered"])
        for category, result in row["attempts"].items():
            per_category[category]["demanded"] += 1
            if result["recovered"]:
                per_category[category]["recovered"] += 1
            else:
                fail_reasons[f"{category}: {result.get('reason')}"] += 1

    demanded = sum(v["demanded"] for v in per_category.values())
    recovered = sum(v["recovered"] for v in per_category.values())
    answerable = {c: v for c, v in per_category.items() if c != "platform_model_unknown"}
    answerable_demanded = sum(v["demanded"] for v in answerable.values())
    answerable_recovered = sum(v["recovered"] for v in answerable.values())

    report = {
        "alerts_processed": len(rows),
        "fact_instances_demanded": demanded,
        "fact_instances_recovered": recovered,
        "fact_recovery_rate": round(recovered / demanded, 4) if demanded else 0.0,
        "fact_recovery_rate_excluding_unanswerable": (
            round(answerable_recovered / answerable_demanded, 4) if answerable_demanded else 0.0
        ),
        "alerts_all_facts_recovered": sum(1 for r in rows if r["all_recovered"]),
        "alerts_any_fact_recovered": sum(1 for r in rows if r["any_recovered"]),
        "alerts_no_fact_recovered": sum(1 for r in rows if not r["any_recovered"]),
        "per_category": {
            c: {**v, "rate": round(v["recovered"] / v["demanded"], 4) if v["demanded"] else 0.0}
            for c, v in sorted(per_category.items(), key=lambda kv: -kv[1]["demanded"])
        },
        "per_engine": {
            e: {**v, "all_rate": round(v["all"] / v["alerts"], 4) if v["alerts"] else 0.0}
            for e, v in sorted(per_engine.items())
        },
        "top_failure_reasons": dict(fail_reasons.most_common(12)),
    }

    with open(os.path.join(PHASE1, "resolution.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    with open(os.path.join(PHASE1, "report.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False, sort_keys=True)

    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
