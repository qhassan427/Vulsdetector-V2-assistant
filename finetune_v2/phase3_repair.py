"""Phase 3 — grounded repair with deterministic verification.

Phase 2 showed that resolved context makes an alert *decidable*. Phase 3 asks
the next question: does that same context make the resulting *fix* better?

For each alert whose rule reproduces on the unmodified function, the model is
asked to rewrite the function. Two conditions, identical otherwise:

    grounded    the evidence packet is supplied — the buffer capacities, macro
                values, callee signatures and caller arguments that Phase 1/2
                retrieved from the repository, each with a file:line
    ungrounded  the function and the alert message only

Every patch is then verified by machinery, not by the model:

    parses          the rewritten function still parses as valid C/C++
    alert_removed   the originating rule no longer fires
    no_new_alerts   no rule fires that was not already firing before
    changed         the model actually modified the code

`verified` requires all four. Removing an alert by deleting the code, or by
emitting something that no longer parses, does not count.

The real developer patch is recorded alongside each result where available (94
of 94 eligible alerts have one), so fixes can later be compared against what
maintainers actually did.

Run:
    python finetune_v2/phase3_repair.py --condition grounded
    python finetune_v2/phase3_repair.py --condition ungrounded
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
from typing import Any, Iterable

from llm_client import FallbackClient, build_client, probe
from resolvers import open_index
from phase1_decide import rule_asks_about_bounds
from phase3_rescan import parses_cleanly, scan
from phase3_baseline import rule_matches

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "corpus")
PHASE2 = os.path.join(ROOT, "phase2")
PHASE3 = os.path.join(ROOT, "phase3")

# Code inside a JSON string requires every newline to be escaped, and models
# reliably emit raw newlines instead — the reply then fails to parse and a
# perfectly good patch is lost. Tag delimiters avoid the escaping problem
# entirely.
SYSTEM_PROMPT = """\
You repair C/C++ security defects.

You are given one function and one static-analysis alert against it. Rewrite the
function so the reported defect is fixed.

RULES
1. Return the COMPLETE rewritten function, not a diff and not a fragment.
2. Change as little as possible. Do not reformat, rename, or restructure code
   that is unrelated to the defect.
3. Do NOT fix the alert by deleting the functionality. A bounds problem is fixed
   by bounding the access, not by removing the write.
4. Preserve the function's signature and its observable behaviour on inputs that
   were already safe.
5. If you cannot fix it from the information given, leave the PATCH section
   empty and say why in EXPLANATION. Saying so is better than guessing.

REPLY IN EXACTLY THIS FORMAT, with no other text:

<PATCH>
the complete rewritten function, as plain code
</PATCH>
<EXPLANATION>
what the defect was and why this fix addresses it, two or three sentences
</EXPLANATION>
<CHANGES>
- one line per edit you made
</CHANGES>
"""


def read_jsonl(path: str) -> Iterable[dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def evidence_packet(alert: dict[str, Any], target: dict[str, Any],
                    index: Any, source: str) -> list[str]:
    """Build the grounding packet by running the resolvers for this alert.

    Deriving it from Phase 2's transcript would make grounding depend on which
    tools that run happened to call — 41 of 133 control alerts called none at
    all. Running the resolvers directly gives every alert the same treatment.

    Every line carries the file:line it came from, so the model is quoting the
    repository rather than assuming.
    """
    if index is None:
        return []
    from phase1_resolve import STDLIB, calls_in, macro_candidates, sink_args
    from resolvers import base_symbol, find_alias_in_source, find_allocation_in_source

    scope = target.get("func_name")
    flagged = alert["flagged_line"]
    lines: list[str] = []

    _, dst, src = sink_args(flagged)
    for role, expr in (("destination", dst), ("source", src)):
        if not expr:
            continue
        cap = index.resolve_capacity(expr, scope)
        if cap.get("found"):
            cite = (cap.get("declaration") or {}).get("evidence") or cap.get("evidence") or ""
            lines.append(f"{role} `{expr}` has capacity {cap['capacity']} "
                         f"(declared {cap.get('size_expression')})  [{cite}]")
            continue
        symbol = base_symbol(expr)
        if symbol and source:
            alloc = find_allocation_in_source(source, symbol)
            if alloc.get("found"):
                lines.append(f"{role} `{symbol}` allocated by {alloc['allocator']}"
                             f"({alloc['size_expression']})  "
                             f"[{target.get('file_path')}:{alloc['line']}]")
                continue
            alias = find_alias_in_source(source, symbol)
            if alias.get("found"):
                lines.append(f"{role} `{symbol}` aliases `{alias['expression']}`  "
                             f"[{target.get('file_path')}:{alias['line']}]")

    for name in macro_candidates(flagged)[:6]:
        macro = index.resolve_macro(name)
        if macro.get("found"):
            value = macro.get("numeric") if macro.get("numeric") is not None else macro.get("value")
            lines.append(f"{name} = {value}  [{macro.get('evidence')}]")

    for callee in [c for c in calls_in(alert["context"]) if c not in STDLIB and c != scope][:6]:
        fn = index.resolve_function_definition(callee)
        if fn.get("found"):
            lines.append(f"{fn.get('signature')}  [{fn.get('evidence')}]")

    if scope:
        callers = index.find_callers(scope, limit=4)
        for site in callers.get("call_sites", [])[:3]:
            lines.append(f"caller {site.get('caller')} calls {scope}{site.get('args')}  "
                         f"[{site.get('evidence')}]")

    seen, unique = set(), []
    for line in lines:
        if line not in seen:
            seen.add(line)
            unique.append(line)
    return unique[:14]


def build_prompt(alert: dict[str, Any], row: dict[str, Any], facts: list[str],
                 grounded: bool) -> str:
    bounds = rule_asks_about_bounds(alert["rule_id"], alert.get("reported_cwes") or [])
    question = ("This rule is about an access exceeding its buffer."
                if bounds else
                "Read the message carefully — this rule is NOT about buffer bounds. "
                "Fix the property the message actually describes.")
    block = ""
    if grounded:
        block = ("\nVERIFIED FACTS FROM THE REPOSITORY\n"
                 "Each was retrieved from the real source tree; the citation is where it\n"
                 "was found. Use these instead of assuming values.\n\n"
                 + ("\n".join(f"  - {f}" for f in facts) if facts
                    else "  (no additional facts could be resolved for this alert)")
                 + "\n")
    return f"""\
ALERT
  analyzer : {alert['engine']}
  rule     : {alert['rule_id']}
  CWE      : {', '.join(alert.get('reported_cwes') or []) or 'unspecified'}
  message  : {(alert.get('message') or '').strip()}

WHAT THIS RULE ASKS
  {question}

FLAGGED LINE
  {alert['flagged_line']}
{block}
FUNCTION TO REPAIR
```c
{alert['context']}
```

Return the complete repaired function as JSON.
"""


def _section(text: str, tag: str) -> str:
    match = re.search(rf"<{tag}>(.*?)</{tag}>", text, re.DOTALL | re.IGNORECASE)
    if not match:
        return ""
    body = match.group(1).strip()
    # Models often wrap the code in a fence anyway; strip it.
    body = re.sub(r"^```[a-zA-Z+]*\s*", "", body)
    body = re.sub(r"\s*```$", "", body)
    return body.strip()


def parse_reply(text: str) -> dict[str, Any] | None:
    if not text:
        return None
    cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL)
    patch = _section(cleaned, "PATCH")
    explanation = _section(cleaned, "EXPLANATION")
    changes = [ln.strip(" -\t") for ln in _section(cleaned, "CHANGES").splitlines()
               if ln.strip(" -\t")]

    if not patch and not explanation:
        # Tags missing entirely: fall back to the first fenced code block, so a
        # usable patch is not discarded over formatting.
        fence = re.search(r"```[a-zA-Z+]*\s*(.*?)```", cleaned, re.DOTALL)
        if not fence:
            return None
        patch = fence.group(1).strip()
    return {"patched_function": patch, "explanation": explanation, "changes": changes}


def verify(original: str, patched: str, alert: dict[str, Any],
           baseline_other: list[str], cpp: bool) -> dict[str, Any]:
    """Machine verification. The model's own claims are not consulted."""
    result: dict[str, Any] = {
        "changed": bool(patched.strip()) and patched.strip() != original.strip(),
        "parses": False, "alert_removed": False, "no_new_alerts": False,
        "verified": False, "new_alerts": [], "remaining_alerts": [],
    }
    if not patched.strip():
        result["reason"] = "model returned no patch"
        return result
    if not result["changed"]:
        result["reason"] = "patch identical to the original"
        return result

    result["parses"] = parses_cleanly(patched, cpp)
    found = scan(patched, alert["engine"], cpp)
    result["remaining_alerts"] = sorted({f["rule_id"] for f in found})
    result["alert_removed"] = not any(rule_matches(f["rule_id"], alert["rule_id"])
                                      for f in found)
    baseline = set(baseline_other) | {alert["rule_id"].split(":")[-1].lower()}
    new = [r for r in result["remaining_alerts"]
           if not any(rule_matches(r, b) for b in baseline)]
    result["new_alerts"] = new
    result["no_new_alerts"] = not new
    result["verified"] = (result["parses"] and result["alert_removed"]
                          and result["no_new_alerts"] and result["changed"])
    if not result["verified"] and "reason" not in result:
        result["reason"] = ("does not parse" if not result["parses"]
                            else "alert still fires" if not result["alert_removed"]
                            else f"introduced {len(new)} new alert(s)")
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--condition", choices=["grounded", "ungrounded"], required=True)
    parser.add_argument("--provider", default="gemini")
    parser.add_argument("--model", default=None)
    parser.add_argument("--fallback", default="groq")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--abort-after-errors", type=int, default=5)
    args = parser.parse_args()

    primary = probe(args.provider, args.model)
    secondary = probe(args.fallback) if args.fallback else None
    if not primary["ok"] and not (secondary and secondary["ok"]):
        print(json.dumps({"primary": primary, "fallback": secondary}, indent=2))
        raise SystemExit(1)
    if not primary["ok"]:
        print(f"primary unavailable, swapping to {args.fallback}")
        args.provider, args.fallback = args.fallback, args.provider
        args.model = None
    client = build_client(args.provider, args.model)
    if args.fallback:
        client = FallbackClient(client, build_client(args.fallback))
    print(f"provider: {client.provider}\n")

    os.makedirs(PHASE3, exist_ok=True)
    alerts = {a["record_id"]: a for a in read_jsonl(os.path.join(CORPUS, "alerts.jsonl"))}
    eligible = [r for r in read_jsonl(os.path.join(PHASE3, "reproducible.jsonl"))
                if r["reproduces"]]
    targets = {t["record_id"]: t for t in
               read_jsonl(os.path.join(ROOT, "phase0", "targets.jsonl"))}
    verification = {v["record_id"]: v for v in
                    read_jsonl(os.path.join(ROOT, "phase0", "verification.jsonl"))}
    tree_root = {r["checkout_id"]: r["path"] for r in
                 read_jsonl(os.path.join(ROOT, "phase0", "fetch_status.jsonl"))
                 if r.get("path")}
    index_dir = os.path.join(ROOT, "phase0", "index")
    index_cache: dict[str, Any] = {}

    out_path = os.path.join(PHASE3, f"repairs_{args.condition}.jsonl")
    done = set()
    if os.path.exists(out_path):
        done = {r["record_id"] for r in read_jsonl(out_path) if r.get("status") != "error"}
        print(f"resuming: {len(done)} already done\n")

    todo = [r for r in eligible if r["record_id"] not in done]
    if args.limit:
        todo = todo[: args.limit]

    handle = open(out_path, "a", encoding="utf-8", newline="\n")
    consecutive_errors = 0

    for i, row in enumerate(todo, 1):
        record_id = row["record_id"]
        alert = alerts[record_id]
        target = targets.get(record_id, {})
        checkout = verification.get(record_id, {}).get("checkout_id")
        if checkout and checkout not in index_cache:
            index_cache[checkout] = open_index(index_dir, checkout, tree_root.get(checkout))
        index = index_cache.get(checkout)

        source = ""
        root = tree_root.get(checkout or "")
        if root and target.get("file_path"):
            full = os.path.join(root, target["file_path"].replace("/", os.sep))
            if os.path.isfile(full):
                source = open(full, "rb").read().decode("utf-8", "replace")

        facts = (evidence_packet(alert, target, index, source)
                 if args.condition == "grounded" else [])
        prompt = build_prompt(alert, row, facts, args.condition == "grounded")

        try:
            reply = client.chat(
                [{"role": "system", "content": SYSTEM_PROMPT},
                 {"role": "user", "content": prompt}],
                temperature=0.0, max_tokens=3000)
            consecutive_errors = 0
        except Exception as exc:
            consecutive_errors += 1
            handle.write(json.dumps({"record_id": record_id, "condition": args.condition,
                                     "status": "error", "error": str(exc)[:250]},
                                    ensure_ascii=False, sort_keys=True) + "\n")
            handle.flush()
            print(f"[{i:3d}/{len(todo)}] ER   {record_id[:22]}")
            if consecutive_errors >= args.abort_after_errors:
                print(f"\nABORTING after {consecutive_errors} consecutive failures — "
                      "quota is likely exhausted. Re-run later; progress is kept.")
                break
            continue

        parsed = parse_reply(reply)
        patched = (parsed or {}).get("patched_function", "") or ""
        checks = verify(alert["context"], patched, alert,
                        row["baseline_other_alerts"], row["is_cpp"])

        handle.write(json.dumps({
            "record_id": record_id,
            "condition": args.condition,
            "status": "ok",
            "label_source": row["label_source"],
            "engine": alert["engine"],
            "rule_id": alert["rule_id"],
            "repo_name": row["repo_name"],
            "facts_supplied": len(facts),
            "unparseable_reply": parsed is None,
            "explanation": (parsed or {}).get("explanation", "")[:900],
            "changes": (parsed or {}).get("changes", [])[:8],
            "patched_function": patched[:12000],
            "real_patch": ((alert.get("reviewer_evidence") or {}).get("patch") or "")[:4000],
            **checks,
        }, ensure_ascii=False, sort_keys=True) + "\n")
        handle.flush()

        mark = "OK  " if checks["verified"] else "fail"
        print(f"[{i:3d}/{len(todo)}] {mark} {record_id[:22]:22} "
              f"facts={len(facts):2d} {checks.get('reason','verified')[:44]}")

    handle.close()
    print(f"\nusage: {json.dumps(client.usage.as_dict())}")
    print(f"results: {out_path}")


if __name__ == "__main__":
    main()
