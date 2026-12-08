"""Reproduce every p-value and interval quoted in Chapter 4 of the FYP-II report.

Run from the repository root:  python docs/fyp2-report/analysis/report_stats.py
Only the standard library is used.
"""
import collections
import json
import math
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RESULTS = ROOT / "vulsdetector-extension/vulsdetector/evaluation/results"
DECISIVE = {"violation-supported", "bounded-safety-evidenced"}


def mcnemar_exact(b, c):
    """Two-sided exact McNemar test on b and c discordant pairs."""
    n, k = b + c, min(b, c)
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def wilson(k, n, z=1.959964):
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return centre - half, centre + half


def load_phase2(name):
    rows = {}
    for line in (ROOT / "phase2" / name).open(encoding="utf-8"):
        if line.strip():
            r = json.loads(line)
            rows[r["record_id"]] = r  # a later row for the same record wins
    return rows


def paired_ablation(notools_file, tooled_file):
    a, b = load_phase2(notools_file), load_phase2(tooled_file)
    out = {}
    for role in ("target", "control"):
        ids = [i for i in a if a[i]["role"] == role and i in b]
        da = {i: a[i]["verdict"] != "abstain" for i in ids}
        db = {i: b[i]["verdict"] != "abstain" for i in ids}
        gained = sum(db[i] and not da[i] for i in ids)
        lost = sum(da[i] and not db[i] for i in ids)
        out[role] = dict(n=len(ids), without=sum(da.values()), with_=sum(db.values()),
                         gained=gained, lost=lost, p=mcnemar_exact(gained, lost))
    return out


def cluster_bootstrap(scan_json, reps=10000, seed=1):
    data = json.loads((RESULTS / scan_json).read_text(encoding="utf-8"))
    cells = collections.defaultdict(lambda: [0, 0])
    for repo in data["repositories"]:
        for f in repo.get("findings", []):
            key = (repo.get("name"), f["file"])
            cells[key][0] += 1
            cells[key][1] += f["evidenceOutcome"] in DECISIVE
    cl = list(cells.values())
    rng = random.Random(seed)
    stats = []
    for _ in range(reps):
        s = [cl[rng.randrange(len(cl))] for _ in cl]
        stats.append(sum(x[1] for x in s) / sum(x[0] for x in s))
    stats.sort()
    n, k = sum(x[0] for x in cl), sum(x[1] for x in cl)
    return n, k, len(cl), stats[int(0.025 * reps)], stats[int(0.975 * reps)]


def main():
    print("RQ1 retrieval ablation (gemini primary):")
    for role, r in paired_ablation("results_ablation_notools.jsonl", "results_gemini_primary.jsonl").items():
        print(f"  {role}: n={r['n']} decided {r['without']} -> {r['with_']}; "
              f"gained {r['gained']}, lost {r['lost']}; exact McNemar p={r['p']:.2g}")
    for nt, tl in [("results_gptoss20b_notools.jsonl", "results_gptoss20b_tooled.jsonl")]:
        if (ROOT / "phase2" / nt).exists() and (ROOT / "phase2" / tl).exists():
            print(f"RQ1 replication ({nt} vs {tl}):")
            for role, r in paired_ablation(nt, tl).items():
                print(f"  {role}: n={r['n']} decided {r['without']} -> {r['with_']}; "
                      f"gained {r['gained']}, lost {r['lost']}; p={r['p']:.2g}")

    print(f"Juliet: 6 discordant regions, all one way; p={mcnemar_exact(6, 0):.3f}")
    print(f"RQ4 repair: 4 vs 2 discordant; p={mcnemar_exact(4, 2):.2f}")

    n, k, m, lo, hi = cluster_bootstrap("external-repository-scan-unseen-c-v53-post12.json")
    wl, wh = wilson(k, n)
    print(f"C scan: {k}/{n} = {k / n:.1%}; Wilson {wl:.1%}-{wh:.1%}; "
          f"file-cluster bootstrap ({m} files) {lo:.1%}-{hi:.1%}")

    print("RQ3 decisive coverage, 300 alerts each (Wilson 95%):")
    for name in ("primevul", "diversevul", "secvuleval"):
        for suffix in ("", "-qwen38"):
            f = RESULTS / f"{name}-llm-judge{suffix}.json"
            if not f.exists():
                continue
            d = json.loads(f.read_text(encoding="utf-8"))
            if not suffix:
                s = d["sound"]["decisive"]
                print(f"  {name} evidence judge {s}/300 {wilson(s, 300)[0]:.1%}-{wilson(s, 300)[1]:.1%}")
            l = d["llm"]["decisive"]
            tag = "LLM judge" + (" (qwen3.8-27b)" if suffix else " (gemini)")
            print(f"  {name} {tag} {l}/300 {wilson(l, 300)[0]:.1%}-{wilson(l, 300)[1]:.1%}; "
                  f"failed {d['llm'].get('failed')}; refutes on vuln {d['llm'].get('refutesOnVuln')}")


if __name__ == "__main__":
    main()
