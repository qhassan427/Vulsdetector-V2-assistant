"""Phase 2 — agentic context resolution.

Phase 1 established two things: deterministic resolvers recover 62.6% of the
facts reviewers lacked, and a fixed rule over those facts decides only 2.3% of
gold alerts. The bottleneck is combining evidence, not fetching it.

So the model does not read raw code and guess. It is given the alert, the
question its rule actually asks, and a set of resolvers, and it decides which
facts to fetch, in what order, and when it has enough. Every fact still comes
from the deterministic Phase 1 resolvers over the real repository, so each claim
is backed by a file:line the harness produced, not by the model.

Protocol: one JSON object per turn.

    {"tool": "resolve_macro", "args": {"name": "LINESIZE"}}
    {"tool": "finish", "args": {"verdict": "false_positive", ...}}

Abstention is a first-class verdict. A model that cannot establish a fact must
say which fact is missing, exactly as the human reviewers did.

Run:
    python finetune_v2/phase2_agent.py --provider groq --limit 5      # smoke test
    python finetune_v2/phase2_agent.py --provider groq                # full run
    python finetune_v2/phase2_agent.py --provider ollama --role control
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import time
from typing import Any

from llm_client import FallbackClient, LLMClient, build_client, probe
from phase1_resolve import STDLIB, calls_in, read_jsonl, sink_args
from phase1_decide import rule_asks_about_bounds
from resolvers import (
    RepoIndex,
    find_alias_in_source,
    find_allocation_in_source,
    open_index,
    split_args,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PHASE0 = os.path.join(ROOT, "phase0")
PHASE2 = os.path.join(ROOT, "phase2")
INDEX_DIR = os.path.join(PHASE0, "index")

MAX_ROUNDS = 8
VERDICTS = {"true_positive", "false_positive", "abstain"}

SYSTEM_PROMPT = """\
You are triaging one static-analysis alert on C/C++ code.

Your job is to decide whether the alert reports a real defect (true_positive) or
does not (false_positive) — or to abstain if the evidence needed is unavailable.

You cannot see the whole repository. You must request facts using the tools
below. Each tool answers from the real source tree at the exact commit, and its
answer carries a file:line citation.

RULES
1. Reply with exactly ONE JSON object and nothing else. No prose, no markdown.
2. Base every claim on a tool result you actually received. Do not assume the
   value of a macro, a buffer size, or a function's behaviour.
3. Answer the question the alert's rule asks, which is stated below. A write that
   fits a buffer can still violate a rule about NUL-termination, initialisation
   or lifetime.
4. If a fact you need cannot be retrieved, finish with verdict "abstain" and name
   the missing fact. Abstaining is correct behaviour, not failure. Do not guess.
5. You have at most %(max_rounds)d tool calls. Use them purposefully.

TOOLS
{"tool":"resolve_macro","args":{"name":"MACRO_NAME"}}
    Value of a #define, expanded transitively where it is numeric.
{"tool":"resolve_declaration","args":{"name":"symbol"}}
    Declaration of a variable, parameter or struct field: type and array size.
{"tool":"resolve_capacity","args":{"expr":"dst_expression"}}
    Capacity in elements of an array-valued expression, macros expanded.
{"tool":"resolve_function_definition","args":{"name":"callee"}}
    Signature and location of a function defined in this repository.
{"tool":"find_callers","args":{"name":"function_name"}}
    Call sites of a function, with the argument text passed at each.
{"tool":"resolve_type_definition","args":{"name":"TypeName"}}
    struct/union/typedef body.
{"tool":"trace_pointer","args":{"symbol":"p"}}
    Where a local pointer was allocated, or what sized object it aliases.
{"tool":"read_source","args":{"start":120,"end":180}}
    Lines from the alert's own file, for control flow around the alert.

FINISHING
{"tool":"finish","args":{
   "verdict":"true_positive"|"false_positive"|"abstain",
   "confidence":0.0-1.0,
   "reasoning":"two or three sentences citing the facts you retrieved",
   "evidence":["file.c:123 dst capacity 1024", "..."],
   "missing_fact":"only when abstaining: the specific fact you could not obtain"
}}
"""


SYSTEM_PROMPT_NO_TOOLS = """\
You are triaging one static-analysis alert on C/C++ code.

Decide whether the alert reports a real defect (true_positive) or does not
(false_positive) — or abstain if the evidence needed is not present.

You have NO tools. You see only the function context supplied below. This is the
same information a reviewer has from the snippet alone.

RULES
1. Reply with exactly ONE JSON object and nothing else. No prose, no markdown.
2. Answer the question the alert's rule asks, which is stated below. A write that
   fits a buffer can still violate a rule about NUL-termination, initialisation
   or lifetime.
3. If a fact you need is not in the context — a buffer's capacity, a macro's
   value, a callee's behaviour, what a caller passes — finish with verdict
   "abstain" and name the missing fact. Do not guess or assume.

REPLY WITH
{"tool":"finish","args":{
   "verdict":"true_positive"|"false_positive"|"abstain",
   "confidence":0.0-1.0,
   "reasoning":"two or three sentences",
   "evidence":["what in the context supports this"],
   "missing_fact":"only when abstaining: the specific fact you could not obtain"
}}
"""


def build_user_prompt(alert: dict[str, Any], target: dict[str, Any],
                      no_tools: bool = False, context_chars: int = 6000) -> str:
    cwes = ", ".join(alert.get("reported_cwes") or []) or "unspecified"
    bounds = rule_asks_about_bounds(alert["rule_id"], alert.get("reported_cwes") or [])
    question = (
        "Does this access read or write outside the bounds of its buffer?"
        if bounds else
        "Read the rule message carefully: this rule does NOT ask about buffer "
        "bounds. Decide only the property the message describes."
    )
    return f"""\
ALERT
  analyzer     : {alert['engine']}
  rule         : {alert['rule_id']}
  reported CWE : {cwes}
  message      : {(alert.get('message') or '').strip()}

QUESTION THIS RULE ASKS
  {question}

LOCATION
  repository : {target['repo_name']}
  file       : {target['file_path']}
  function   : {target['func_name']}

FLAGGED LINE
  {alert['flagged_line']}

FUNCTION CONTEXT
```c
{alert['context'][:context_chars]}
```

{"Decide the verdict from this context alone, or abstain and name the missing fact."
 if no_tools else
 "Decide the verdict. Request the facts you need first."}
"""


# --------------------------------------------------------------------------
# tool dispatch — every answer comes from the deterministic Phase 1 resolvers
# --------------------------------------------------------------------------
def run_tool(name: str, args: dict[str, Any], index: RepoIndex,
             target: dict[str, Any]) -> dict[str, Any]:
    scope = target.get("func_name")
    source = target.get("_source", "")

    if name == "resolve_macro":
        result = index.resolve_macro(str(args.get("name", "")))
        return {k: result.get(k) for k in
                ("found", "name", "value", "numeric", "evidence", "conflicting_definitions")}

    if name == "resolve_declaration":
        result = index.resolve_declaration(str(args.get("name", "")), scope)
        return {k: result.get(k) for k in
                ("found", "name", "type", "array_size", "kind", "evidence", "candidate_count")}

    if name == "resolve_capacity":
        result = index.resolve_capacity(str(args.get("expr", "")), scope)
        return {k: result.get(k) for k in
                ("found", "symbol", "capacity", "size_expression", "macro_chain", "reason")}

    if name == "resolve_function_definition":
        result = index.resolve_function_definition(str(args.get("name", "")))
        return {k: result.get(k) for k in
                ("found", "name", "signature", "evidence", "definition_count")}

    if name == "find_callers":
        result = index.find_callers(str(args.get("name", "")) or scope, limit=12)
        return {"found": result["found"], "call_site_count": result["call_site_count"],
                "call_sites": result["call_sites"][:12]}

    if name == "resolve_type_definition":
        result = index.resolve_type_definition(str(args.get("name", "")))
        body = (result.get("body") or "")[:900]
        return {"found": result["found"], "name": result.get("name"),
                "kind": result.get("kind"), "body": body, "evidence": result.get("evidence")}

    if name == "trace_pointer":
        symbol = str(args.get("symbol", ""))
        if not source:
            return {"found": False, "reason": "source unavailable"}
        alloc = find_allocation_in_source(source, symbol)
        if alloc["found"]:
            return {"found": True, "kind": "allocation", "allocator": alloc["allocator"],
                    "size_expression": alloc["size_expression"],
                    "evidence": f"{target['file_path']}:{alloc['line']}"}
        alias = find_alias_in_source(source, symbol)
        if alias["found"]:
            capacity = index.resolve_capacity(alias["expression"], scope)
            return {"found": True, "kind": "alias", "aliases": alias["expression"],
                    "capacity": capacity.get("capacity"),
                    "evidence": f"{target['file_path']}:{alias['line']}"}
        return {"found": False, "symbol": symbol,
                "reason": "no allocation or alias assignment found in this file"}

    if name in {"read_source", "open_file", "read_file", "read_lines"}:
        if not source:
            return {"found": False, "reason": "source unavailable"}
        lines = source.splitlines()
        start = max(1, int(args.get("start", args.get("line_start", 1))))
        end = min(len(lines), int(args.get("end", args.get("line_end", start + 40))))
        if end - start > 160:
            end = start + 160
        return {"found": True, "file": target["file_path"], "start": start, "end": end,
                "text": "\n".join(lines[start - 1:end])[:6000]}

    return {"found": False, "error": f"unknown tool {name!r}"}


def parse_action(text: str) -> dict[str, Any] | None:
    """Extract the single JSON object the protocol requires."""
    if not text:
        return None
    cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL)
    cleaned = re.sub(r"^```(?:json)?|```$", "", cleaned.strip(), flags=re.MULTILINE).strip()
    start = cleaned.find("{")
    while start != -1:
        depth, in_string, escape = 0, False, False
        for i in range(start, len(cleaned)):
            char = cleaned[i]
            if escape:
                escape = False
                continue
            if char == "\\":
                escape = True
                continue
            if char == '"':
                in_string = not in_string
                continue
            if in_string:
                continue
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(cleaned[start:i + 1])
                        if isinstance(obj, dict):
                            # A bare verdict object is a finish action that just
                            # lost its wrapper. Rejecting it would score a real
                            # answer as an abstention.
                            if "tool" not in obj and "name" not in obj and "verdict" in obj:
                                obj = {"tool": "finish", "args": obj}
                            # Native tool-call shape {"name":..,"arguments":..}
                            # is equivalent to our {"tool":..,"args":..}.
                            elif "tool" not in obj and "name" in obj:
                                obj = {"tool": obj["name"],
                                       "args": obj.get("arguments") or obj.get("args") or {}}
                            if "tool" in obj:
                                # Models sometimes namespace the tool
                                # ("repo_browser.find_callers"); keep the leaf.
                                obj["tool"] = str(obj["tool"]).split(".")[-1]
                                if isinstance(obj.get("args"), str):
                                    try:
                                        obj["args"] = json.loads(obj["args"])
                                    except json.JSONDecodeError:
                                        obj["args"] = {}
                                return obj
                    except json.JSONDecodeError:
                        pass
                    break
        start = cleaned.find("{", start + 1)
    return None


def triage(alert: dict[str, Any], target: dict[str, Any], index: RepoIndex,
           client: LLMClient, max_rounds: int = MAX_ROUNDS,
           no_tools: bool = False, context_chars: int = 6000) -> dict[str, Any]:
    """Triage one alert.

    `no_tools` is the ablation: identical model, prompt and alert, but the
    resolvers are withheld. The difference between the two runs is what context
    resolution actually contributed, as opposed to the model simply reading the
    snippet more capably than a fixed rule.
    """
    if no_tools:
        system = SYSTEM_PROMPT_NO_TOOLS
        max_rounds = 2  # one answer, plus one retry if the reply is unparseable
    else:
        system = SYSTEM_PROMPT % {"max_rounds": max_rounds}
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": build_user_prompt(alert, target, no_tools, context_chars)},
    ]
    transcript: list[dict[str, Any]] = []
    started = time.time()

    for round_no in range(max_rounds):
        try:
            reply = client.chat(messages, temperature=0.0)
        except Exception as exc:
            return {"verdict": "error", "error": str(exc)[:300],
                    "rounds": round_no, "transcript": transcript,
                    "seconds": round(time.time() - started, 1)}

        action = parse_action(reply)
        if action is None:
            transcript.append({"round": round_no, "unparseable": reply[:300]})
            messages += [
                {"role": "assistant", "content": reply[:1500]},
                {"role": "user", "content": "That was not a single JSON object. "
                                            "Reply with exactly one JSON object."},
            ]
            continue

        tool = str(action.get("tool", ""))
        args = action.get("args") or {}

        if tool == "finish":
            verdict = str(args.get("verdict", "abstain")).lower()
            if verdict not in VERDICTS:
                verdict = "abstain"
            return {
                "verdict": verdict,
                "confidence": args.get("confidence"),
                "reasoning": str(args.get("reasoning", ""))[:1200],
                "evidence": args.get("evidence") or [],
                "missing_fact": args.get("missing_fact"),
                "rounds": round_no + 1,
                "tools_used": [t["tool"] for t in transcript if "tool" in t],
                "transcript": transcript,
                "seconds": round(time.time() - started, 1),
            }

        if no_tools:
            # The ablation withholds resolvers; a tool request is refused rather
            # than answered, so the model must decide from context alone.
            transcript.append({"round": round_no, "refused_tool": tool})
            messages += [
                {"role": "assistant", "content": json.dumps(action)},
                {"role": "user", "content": "No tools are available. Decide from the "
                                            "context you were given, or abstain and name "
                                            "the missing fact. Reply with the finish object."},
            ]
            continue

        result = run_tool(tool, args if isinstance(args, dict) else {}, index, target)
        transcript.append({"round": round_no, "tool": tool, "args": args, "result": result})
        messages += [
            {"role": "assistant", "content": json.dumps(action)},
            {"role": "user", "content": json.dumps({"tool_result": result})[:4000]},
        ]

    # Out of rounds without finishing: that is an abstention, and saying so is
    # more honest than forcing a verdict from incomplete evidence.
    return {
        "verdict": "abstain",
        "reasoning": "round budget exhausted before the model reached a verdict",
        "missing_fact": "unresolved within round budget",
        "rounds": max_rounds,
        "tools_used": [t["tool"] for t in transcript if "tool" in t],
        "transcript": transcript,
        "exhausted": True,
        "seconds": round(time.time() - started, 1),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--provider", default="groq", choices=["groq", "gemini", "ollama"])
    parser.add_argument("--model", default=None)
    parser.add_argument("--fallback", default=None,
                        choices=["groq", "gemini", "ollama"],
                        help="provider to roll over to when the primary is exhausted")
    parser.add_argument("--fallback-model", default=None)
    parser.add_argument("--role", default="both", choices=["control", "target", "both"])
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--max-rounds", type=int, default=MAX_ROUNDS)
    parser.add_argument("--abort-after-errors", type=int, default=5,
                        help="stop after this many consecutive failures")
    parser.add_argument("--context-chars", type=int, default=6000,
                        help="function context included in the prompt")
    parser.add_argument("--no-tools", action="store_true",
                        help="ablation: withhold resolvers, answer from context only")
    parser.add_argument("--out", default=None, help="output basename under phase2/")
    args = parser.parse_args()

    # A failing primary is not fatal when a fallback is configured — that is what
    # the fallback is for. Only abort when nothing can answer.
    check = probe(args.provider, args.model)
    fallback_check = probe(args.fallback, args.fallback_model) if args.fallback else None

    if check["ok"]:
        print(f"provider ready: {check['provider']} / {check['model']}")
    else:
        print(f"primary UNAVAILABLE ({args.provider}): {check['error'][:120]}")
    if fallback_check:
        if fallback_check["ok"]:
            print(f"fallback ready: {fallback_check['provider']} / {fallback_check['model']}")
        else:
            print(f"fallback UNAVAILABLE ({args.fallback}): {fallback_check['error'][:120]}")

    if not check["ok"] and not (fallback_check and fallback_check["ok"]):
        print("\nNo provider can answer. Re-run when quota resets.")
        raise SystemExit(1)
    if not check["ok"]:
        # Swap so the working provider takes the load instead of paying the
        # primary's full retry ladder on every single call.
        print(f"\nswapping: {args.fallback} becomes primary\n")
        args.provider, args.fallback = args.fallback, args.provider
        args.model, args.fallback_model = args.fallback_model, args.model
    else:
        print()

    os.makedirs(PHASE2, exist_ok=True)
    client = build_client(args.provider, args.model)
    if args.fallback:
        secondary = build_client(args.fallback, args.fallback_model)
        client = FallbackClient(client, secondary)
        print(f"fallback ready: {secondary.provider} / {secondary.model}\n")

    alerts = {a["record_id"]: a for a in read_jsonl(os.path.join(ROOT, "corpus", "alerts.jsonl"))}
    targets = list(read_jsonl(os.path.join(PHASE0, "targets.jsonl")))
    verification = {v["record_id"]: v for v in read_jsonl(os.path.join(PHASE0, "verification.jsonl"))}
    tree_root = {
        row["checkout_id"]: row["path"]
        for row in read_jsonl(os.path.join(PHASE0, "fetch_status.jsonl"))
        if row.get("path")
    }

    if args.role != "both":
        targets = [t for t in targets if t["role"] == args.role]
    if args.limit:
        targets = targets[: args.limit]

    basename = args.out or f"{args.provider}_{(args.model or check['model']).replace('/', '_')}"
    out_path = os.path.join(PHASE2, f"results_{basename}.jsonl")

    done: set[str] = set()
    if os.path.exists(out_path):
        done = {row["record_id"] for row in read_jsonl(out_path)
                if row.get("verdict") != "error"}
        print(f"resuming: {len(done)} already done\n")

    index_cache: dict[str, RepoIndex | None] = {}
    consecutive_errors = 0
    handle = open(out_path, "a", encoding="utf-8", newline="\n")

    for i, target in enumerate(targets, 1):
        record_id = target["record_id"]
        if record_id in done:
            continue
        checkout_id = verification.get(record_id, {}).get("checkout_id")
        if not checkout_id:
            continue
        if checkout_id not in index_cache:
            index_cache[checkout_id] = open_index(INDEX_DIR, checkout_id,
                                                  tree_root.get(checkout_id))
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
        result = triage(alert, {**target, "_source": source}, index, client,
                        args.max_rounds, no_tools=args.no_tools,
                        context_chars=args.context_chars)

        row = {
            "record_id": record_id,
            "role": target["role"],
            "gold_label": target["label"],
            "engine": alert["engine"],
            "rule_id": alert["rule_id"],
            "repo_name": target["repo_name"],
            "no_tools": args.no_tools,
            "served_by": getattr(client, "last_provider", ""),
            "provider": client.provider,
            "model": client.model,
            **result,
        }
        handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
        handle.flush()

        # Circuit breaker. When a quota is exhausted every alert still costs the
        # full retry ladder (~11 minutes) and yields only an error row, so the
        # row count keeps rising while nothing is actually produced. Stop
        # instead: the run is resumable and error rows are retried later.
        if result["verdict"] == "error":
            consecutive_errors += 1
            if consecutive_errors >= args.abort_after_errors:
                print(f"\nABORTING: {consecutive_errors} consecutive failures — "
                      f"the provider quota is likely exhausted.\n"
                      f"Last error: {str(result.get('error'))[:200]}\n"
                      f"Re-run the same command later; completed alerts are skipped "
                      f"and errors are retried.")
                break
        else:
            consecutive_errors = 0

        mark = {"true_positive": "TP", "false_positive": "FP",
                "abstain": "--", "error": "ER"}.get(result["verdict"], "?")
        correct = ""
        if target["role"] == "control" and target["label"]:
            correct = " OK" if result["verdict"] == target["label"] else (
                "" if result["verdict"] == "abstain" else " WRONG")
        print(f"[{i:3d}/{len(targets)}] {mark}{correct:6} r{result.get('rounds',0)} "
              f"{record_id[:22]:22} {','.join(result.get('tools_used', []))[:60]}")

    handle.close()
    print(f"\nusage: {json.dumps(client.usage.as_dict())}")
    if isinstance(client, FallbackClient):
        print(f"fallback used on {client.switched} call(s)")
    print(f"results: {out_path}")


if __name__ == "__main__":
    main()
