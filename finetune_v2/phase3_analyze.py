"""Phase 3 analysis — did grounding improve repair, and where did repairs fail?

Phase 2 measured whether evidence makes an alert *decidable*. Phase 3 measures
whether the same evidence makes the *fix* better. Those are different questions
and may well have different answers, so the comparison is paired per alert and
broken down by the subsets where grounding should matter most.

Run:  python finetune_v2/phase3_analyze.py
"""

from __future__ import annotations

import collections
import json
import os
from typing import Any, Iterable

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PHASE3 = os.path.join(ROOT, "phase3")
CORPUS = os.path.join(ROOT, "corpus")

BOUNDS_CWES = {"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-787", "CWE-788"}


def read_jsonl(path: str) -> Iterable[dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def load(condition: str) -> dict[str, dict[str, Any]]:
    path = os.path.join(PHASE3, f"repairs_{condition}.jsonl")
    best: dict[str, dict[str, Any]] = {}
    for row in read_jsonl(path):
        rid = row["record_id"]
        if rid not in best or best[rid].get("status") == "error":
            best[rid] = row
    return {k: v for k, v in best.items() if v.get("status") != "error"}


def rate(rows: list[dict[str, Any]], key: str = "verified") -> float:
    return round(sum(1 for r in rows if r.get(key)) / len(rows), 4) if rows else 0.0


def main() -> None:
    grounded, ungrounded = load("grounded"), load("ungrounded")
    alerts = {a["record_id"]: a for a in read_jsonl(os.path.join(CORPUS, "alerts.jsonl"))}
    shared = sorted(set(grounded) & set(ungrounded))

    report: dict[str, Any] = {"paired_alerts": len(shared)}

    for name, data in (("grounded", grounded), ("ungrounded", ungrounded)):
        rows = [data[k] for k in shared]
        report[name] = {
            "alerts": len(rows),
            "verified": sum(1 for r in rows if r["verified"]),
            "verified_rate": rate(rows),
            "changed": rate(rows, "changed"),
            "parses": rate(rows, "parses"),
            "alert_removed": rate(rows, "alert_removed"),
            "no_new_alerts": rate(rows, "no_new_alerts"),
            "unparseable_reply": sum(1 for r in rows if r.get("unparseable_reply")),
            "failure_reasons": dict(collections.Counter(
                r.get("reason", "") for r in rows if not r["verified"]).most_common(8)),
        }

    g_rate, u_rate = report["grounded"]["verified_rate"], report["ungrounded"]["verified_rate"]
    flips_to_verified = [k for k in shared
                         if grounded[k]["verified"] and not ungrounded[k]["verified"]]
    flips_to_failed = [k for k in shared
                       if not grounded[k]["verified"] and ungrounded[k]["verified"]]
    report["delta"] = {
        "verified_rate_delta": round(g_rate - u_rate, 4),
        "grounding_fixed_what_ungrounded_missed": len(flips_to_verified),
        "grounding_broke_what_ungrounded_got": len(flips_to_failed),
        "both_verified": sum(1 for k in shared
                             if grounded[k]["verified"] and ungrounded[k]["verified"]),
        "neither_verified": sum(1 for k in shared
                                if not grounded[k]["verified"] and not ungrounded[k]["verified"]),
    }

    # Grounding can only help where facts were actually supplied, and should help
    # most where the missing fact was a buffer capacity.
    def subset(predicate) -> dict[str, Any]:
        keys = [k for k in shared if predicate(k)]
        if not keys:
            return {"alerts": 0}
        g = [grounded[k] for k in keys]
        u = [ungrounded[k] for k in keys]
        return {"alerts": len(keys), "grounded": rate(g), "ungrounded": rate(u),
                "delta": round(rate(g) - rate(u), 4)}

    report["subsets"] = {
        "facts_supplied": subset(lambda k: grounded[k].get("facts_supplied", 0) > 0),
        "no_facts_supplied": subset(lambda k: grounded[k].get("facts_supplied", 0) == 0),
        "many_facts_5plus": subset(lambda k: grounded[k].get("facts_supplied", 0) >= 5),
        "bounds_family": subset(
            lambda k: bool(set(alerts[k].get("reported_cwes") or []) & BOUNDS_CWES)),
        "non_bounds": subset(
            lambda k: not (set(alerts[k].get("reported_cwes") or []) & BOUNDS_CWES)),
        "semgrep": subset(lambda k: grounded[k]["engine"] == "semgrep"),
        "cppcheck": subset(lambda k: grounded[k]["engine"] == "cppcheck"),
        "gold_labelled": subset(lambda k: grounded[k].get("label_source") == "gold"),
        "phase2_decided": subset(lambda k: grounded[k].get("label_source") == "phase2_decided"),
    }

    report["facts_distribution"] = dict(collections.Counter(
        grounded[k].get("facts_supplied", 0) for k in shared).most_common())

    with open(os.path.join(PHASE3, "analysis.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False, sort_keys=True)

    print(f"paired alerts: {len(shared)}\n")
    for name in ("grounded", "ungrounded"):
        b = report[name]
        print(f"{name:11} verified {b['verified']}/{b['alerts']} ({b['verified_rate']:.3f})"
              f"   parses {b['parses']:.2f}  removed {b['alert_removed']:.2f}"
              f"  no-new {b['no_new_alerts']:.2f}")
    d = report["delta"]
    print(f"\ndelta {d['verified_rate_delta']:+.3f}   "
          f"grounding fixed {d['grounding_fixed_what_ungrounded_missed']}, "
          f"broke {d['grounding_broke_what_ungrounded_got']}, "
          f"both {d['both_verified']}, neither {d['neither_verified']}")
    print("\nsubsets:")
    for name, cell in report["subsets"].items():
        if cell.get("alerts"):
            print(f"  {name:20} n={cell['alerts']:3d}  grounded {cell['grounded']:.3f}"
                  f"  ungrounded {cell['ungrounded']:.3f}  delta {cell['delta']:+.3f}")
    print("\ngrounded failure reasons:")
    for reason, count in report["grounded"]["failure_reasons"].items():
        print(f"  {count:3d}  {reason[:70]}")


if __name__ == "__main__":
    main()


# --- Phase 3b: how different are the two conditions' outputs at all? ---------
# Added after the paired comparison returned a null delta. If the model writes
# the same fix either way, there is no quality difference for any metric to
# find, and that is a deterministic fact rather than a hypothesis.
def output_divergence() -> dict[str, Any]:
    import difflib
    import re

    grounded, ungrounded = load("grounded"), load("ungrounded")
    shared = sorted(set(grounded) & set(ungrounded))
    norm = lambda s: re.sub(r"\s+", " ", s or "").strip()

    both, identical, sims = 0, 0, []
    declined_g = declined_u = both_declined = 0
    for key in shared:
        a, b = norm(grounded[key]["patched_function"]), norm(ungrounded[key]["patched_function"])
        declined_g += not a
        declined_u += not b
        if not a and not b:
            both_declined += 1
            continue
        if not a or not b:
            continue
        both += 1
        identical += a == b
        sims.append(difflib.SequenceMatcher(None, a, b).ratio())
    sims.sort()
    ident_keys = [k for k in shared
                  if norm(grounded[k]["patched_function"])
                  and norm(grounded[k]["patched_function"]) == norm(ungrounded[k]["patched_function"])]
    return {
        "both_produced_patch": both,
        "both_declined": both_declined,
        "declined_grounded": declined_g,
        "declined_ungrounded": declined_u,
        "byte_identical": identical,
        "byte_identical_rate": round(identical / both, 4) if both else 0.0,
        "median_similarity": round(sims[len(sims) // 2], 4) if sims else None,
        "similarity_ge_95": sum(1 for s in sims if s >= 0.95),
        "materially_different_lt_80": sum(1 for s in sims if s < 0.80),
        "verification_disagreements_on_identical_patches": sum(
            1 for k in ident_keys if grounded[k]["verified"] != ungrounded[k]["verified"]),
        "identical_patch_pairs": len(ident_keys),
    }
