"""Consolidate every VulsDetector review round into one auditable corpus.

The calibration/evaluation rounds accumulated across nine directories with
inconsistent file naming, and `build_stratified_alert_pilot.normalize_record`
drops `pair_id`, which severs the link from a reviewed alert back to the commit
it came from. This script rebuilds that link by content-matching each reviewed
alert against the upstream scan rows, then emits a single corpus that every
downstream phase reads from.

Outputs (all deterministic, sorted, re-runnable):

    corpus/alerts.jsonl    one row per unique reviewed alert + restored provenance
    corpus/reviews.jsonl   one row per review event (primary / independent / third)
    corpus/labels.jsonl    one adjudicated label per alert, with the policy trace
    corpus/build_report.json

Run:  python finetune_v2/build_corpus.py
"""

from __future__ import annotations

import collections
import glob
import hashlib
import json
import os
from typing import Any, Iterator

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "corpus")

# Review files, mapped to the role the reviewer played. Part-files are skipped
# because the merged file in the same directory already contains them, and
# codex_combined_audit.jsonl is skipped because it is exactly the union of
# codex_independent_audit.jsonl + silver_independent_audit.jsonl.
ROLE_BY_BASENAME = {
    "codex_reviews.jsonl": "primary",
    "primary_reviews.jsonl": "primary",
    "codex_independent_audit.jsonl": "independent",
    "blind_audit.jsonl": "independent",
    "codex_audit.jsonl": "independent",
    "silver_independent_audit.jsonl": "independent",
}
THIRD_GLOB = "real_patch_evaluation_round1/codex_third_part*.jsonl"

REVIEW_DIR_GLOBS = [
    "alert_calibration_round*",
    "real_patch_calibration_round*",
    "counterexample_calibration_round*",
    "real_patch_evaluation_round*",
]

# Files that carry the alert as it was shown to a reviewer.
ALERT_PRESENTATION_GLOBS = [
    "*calibration*/review_batch.jsonl",
    "*calibration*/gemini_review_batch.jsonl",
    "real_patch_evaluation_round*/gemini_review_batch.jsonl",
    "alert_level_stratified_pilot*/records.jsonl",
    "ranking_evaluation_*/records.jsonl",
    "fixed_cppcheck_review_pool_v1/*.jsonl",
]

# Upstream scan rows: these still carry pair_id / repo_name / file_path.
UPSTREAM_GLOBS = [
    "alert_dataset_*/needs_review.jsonl",
    "alert_dataset_*/auto_labelled.jsonl",
    "alert_dataset_*/patch_proxy_examples.jsonl",
]

PAIRS_GLOBS = [
    "alert_dataset_*/pairs_manifest.jsonl",
    "megavul_patch_dataset*/pairs_manifest.jsonl",
]

DECISIVE = {"true_positive", "false_positive"}

# Two rounds failed their frozen reviewer-agreement gate, for different reasons.
# Collapsing them into one "failed" flag would either discard usable labels or
# silently reinstate retracted ones, so the distinction is declared explicitly.
ROUND_POLICY = {
    "alert_calibration_round1": {
        "status": "retracted",
        "reason": (
            "Reviewed under rubric v1. Raw agreement 66.7% and kappa 0.40, below the "
            "frozen 80%/0.60 gate. ROUND1_RESULT.md explicitly rejects all round-1 "
            "labels; the rubric was rewritten before round 2. Do not use."
        ),
    },
    "real_patch_evaluation_round1": {
        "status": "caveat",
        "reason": (
            "Raw agreement 76.7% is below the 80% gate, but kappa 0.641 clears 0.60 and "
            "no disagreement was true-positive versus false-positive. All decisive/"
            "uncertain boundary cases received a blind third vote. Usable as a "
            "conservative pilot, not as a final benchmark."
        ),
    },
}
STATUS_SEVERITY = {"accepted": 0, "caveat": 1, "retracted": 2}


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def norm_code(code: Any) -> str:
    """Whitespace normalisation matching build_stratified_alert_pilot.sanitize_code."""
    text = str(code or "").replace("\r\n", "\n")
    return "\n".join(line.rstrip() for line in text.splitlines()).strip()


def canonical_rule(rule_id: Any) -> str:
    """Strip an engine prefix so `semgrep:cwe-119-x` and `cwe-119-x` unify."""
    rule = str(rule_id or "unknown").strip()
    if ":" in rule:
        rule = rule.split(":", 1)[1]
    return rule.lower()


def fingerprint(engine: str, rule: str, flagged: str, context: str) -> str:
    payload = "\0".join([engine, rule, norm_code(flagged), norm_code(context)])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def read_jsonl(path: str) -> Iterator[dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no} is not valid JSON") from exc


def expand(patterns: list[str]) -> list[str]:
    found: set[str] = set()
    for pattern in patterns:
        found.update(glob.glob(os.path.join(ROOT, pattern)))
    return sorted(found)


def rel(path: str) -> str:
    return os.path.relpath(path, ROOT).replace("\\", "/")


def round_name(path: str) -> str:
    return rel(path).split("/")[0]


# --------------------------------------------------------------------------
# load stages
# --------------------------------------------------------------------------
def load_pairs() -> dict[str, dict[str, Any]]:
    pairs: dict[str, dict[str, Any]] = {}
    for path in expand(PAIRS_GLOBS):
        for row in read_jsonl(path):
            pair_id = row.get("pair_id")
            if pair_id and pair_id not in pairs:
                pairs[pair_id] = row
    return pairs


def load_upstream_index() -> dict[tuple[str, str], list[dict[str, Any]]]:
    """Index upstream scan rows by (engine, normalised function body).

    Both the vulnerable body (`code`) and the fixed body (`fixed_code`) are
    indexed, because counterexample round 3 reviewed alerts on fixed revisions.
    """
    index: dict[tuple[str, str], list[dict[str, Any]]] = collections.defaultdict(list)
    for path in expand(UPSTREAM_GLOBS):
        for row in read_jsonl(path):
            engine = str(row.get("engine") or "")
            for field, revision in (("code", "vulnerable"), ("fixed_code", "fixed")):
                body = norm_code(row.get(field))
                if body:
                    index[(engine, body)].append({**row, "_revision_of_match": revision})
    return index


def load_alert_presentations() -> dict[str, dict[str, Any]]:
    """record_id -> the alert as shown to reviewers, preferring the richest copy."""
    alerts: dict[str, dict[str, Any]] = {}
    for path in expand(ALERT_PRESENTATION_GLOBS):
        for row in read_jsonl(path):
            record_id = row.get("record_id")
            if not record_id:
                continue
            model_input = row.get("model_input") or {}
            context = row.get("context") or model_input.get("context") or ""
            flagged = row.get("flagged_line") or model_input.get("flagged_line") or ""
            if not context:
                continue
            existing = alerts.get(record_id)
            evidence = row.get("reviewer_evidence") or {}
            candidate = {
                "record_id": record_id,
                "engine": str(row.get("engine") or "unknown"),
                "raw_rule_id": str(row.get("rule_id") or "unknown"),
                "rule_id": canonical_rule(row.get("rule_id")),
                "reported_cwes": sorted({str(c) for c in (row.get("reported_cwes") or []) if c}),
                "severity": row.get("severity"),
                "message": row.get("message"),
                "flagged_line": norm_code(flagged),
                "context": norm_code(context),
                "reviewer_evidence": evidence,
                "provenance_hint": row.get("provenance") or {},
                "seen_in": {rel(path)},
            }
            if existing is None:
                alerts[record_id] = candidate
            else:
                existing["seen_in"].add(rel(path))
                # Prefer the copy carrying more reviewer evidence / provenance.
                if len(evidence) > len(existing["reviewer_evidence"]):
                    existing["reviewer_evidence"] = evidence
                if candidate["provenance_hint"] and not existing["provenance_hint"]:
                    existing["provenance_hint"] = candidate["provenance_hint"]
    return alerts


def load_review_id_map() -> tuple[dict[str, str], list[str]]:
    """review_id -> record_id.

    alert_calibration_round1/codex_independent_audit.jsonl keys its rows on
    review_id only. Without this map those 12 audit votes are silently lost,
    which would inflate round 1's records to single-reviewer silver.
    """
    mapping: dict[str, str] = {}
    collisions: set[str] = set()
    for path in expand(ALERT_PRESENTATION_GLOBS):
        for row in read_jsonl(path):
            review_id, record_id = row.get("review_id"), row.get("record_id")
            if not review_id or not record_id:
                continue
            if mapping.setdefault(review_id, record_id) != record_id:
                collisions.add(review_id)
    return mapping, sorted(collisions)


def load_round_gates() -> dict[str, dict[str, Any]]:
    """Per-round reviewer-agreement gate outcome.

    Round 1 failed its frozen 80%/0.60 gate and its labels were explicitly
    rejected. That verdict must travel with the labels, or a later phase will
    silently train or evaluate on retracted data.
    """
    gates: dict[str, dict[str, Any]] = {}
    for pattern in REVIEW_DIR_GLOBS:
        for directory in sorted(glob.glob(os.path.join(ROOT, pattern))):
            path = os.path.join(directory, "agreement_report.json")
            if not os.path.isfile(path):
                continue
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
            gates[os.path.basename(directory)] = {
                "raw_agreement": data.get("raw_agreement"),
                "cohens_kappa": data.get("cohens_kappa"),
                "overlap": data.get("overlap"),
                "gate_passed": bool(data.get("calibration_gate_passed")),
            }
    return gates


def load_reviews(
    review_id_map: dict[str, str], gates: dict[str, dict[str, Any]]
) -> tuple[list[dict[str, Any]], dict[str, int], int]:
    """Every review event, tagged with round + role + that round's gate outcome."""
    review_paths: list[tuple[str, str]] = []
    for dir_glob in REVIEW_DIR_GLOBS:
        for directory in sorted(glob.glob(os.path.join(ROOT, dir_glob))):
            for basename, role in ROLE_BY_BASENAME.items():
                path = os.path.join(directory, basename)
                if os.path.isfile(path):
                    review_paths.append((path, role))
    for path in sorted(glob.glob(os.path.join(ROOT, THIRD_GLOB))):
        review_paths.append((path, "third"))

    events: list[dict[str, Any]] = []
    per_file: dict[str, int] = {}
    recovered = 0
    for path, role in sorted(set(review_paths)):
        count = 0
        for row in read_jsonl(path):
            decision = row.get("review_decision")
            if decision is None:
                continue  # unreviewed batch template row
            record_id = row.get("record_id")
            if not record_id:
                record_id = review_id_map.get(str(row.get("review_id") or ""))
                if record_id:
                    recovered += 1
            if not record_id:
                continue
            rnd = round_name(path)
            events.append(
                {
                    "record_id": record_id,
                    "round": rnd,
                    "role": role,
                    "source_file": rel(path),
                    "decision": str(decision),
                    "confidence": row.get("review_confidence"),
                    "reason": row.get("review_reason"),
                    "evidence_lines": row.get("evidence_lines") or [],
                    "round_gate_passed": gates.get(rnd, {}).get("gate_passed"),
                }
            )
            count += 1
        per_file[rel(path)] = count
    return events, per_file, recovered


# --------------------------------------------------------------------------
# provenance restoration
# --------------------------------------------------------------------------
def restore_provenance(
    alert: dict[str, Any],
    upstream: dict[tuple[str, str], list[dict[str, Any]]],
    pairs: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    hint = alert.get("provenance_hint") or {}
    source_kind = hint.get("source_kind")

    candidates = list(upstream.get((alert["engine"], alert["context"]), []))
    same_rule = [c for c in candidates if canonical_rule(c.get("rule_id")) == alert["rule_id"]]
    if same_rule:
        candidates = same_rule

    if not candidates:
        # No upstream scan row: Juliet records are mangled by identifier
        # neutralisation and never match by body.
        kind = source_kind or ("juliet" if str(hint.get("group_id", "")).startswith("juliet:") else "unknown")
        return {
            "resolution": "juliet_local" if kind == "juliet" else "unresolved",
            "source_kind": kind,
            "group_id": hint.get("group_id"),
            "file_path": hint.get("source_path"),
            "start_line": hint.get("start_line"),
            "repo_name": None,
            "commit_hash": None,
            "parent_commit_hash": None,
            "cve_id": None,
            "func_name": None,
            "git_url": None,
            "pair_id": None,
            "revision": None,
            "candidate_pair_count": 0,
            "repo_unambiguous": False,
            "commit_unambiguous": False,
            "candidate_repo_count": 0,
            "candidate_commit_count": 0,
        }

    pair_ids = sorted({c["pair_id"] for c in candidates if c.get("pair_id")})
    candidate_repos = sorted({c.get("repo_name") for c in candidates if c.get("repo_name")})
    candidate_commits = sorted(
        {pairs.get(c.get("pair_id") or "", {}).get("commit_hash") for c in candidates}
        - {None}
    )
    chosen = sorted(candidates, key=lambda c: str(c.get("pair_id") or ""))[0]
    pair = pairs.get(chosen.get("pair_id") or "", {})
    return {
        "resolution": "exact" if len(pair_ids) == 1 else "ambiguous",
        "source_kind": source_kind or "real_patch",
        "group_id": hint.get("group_id") or (f"repo:{chosen.get('repo_name')}" if chosen.get("repo_name") else None),
        "repo_name": chosen.get("repo_name") or pair.get("repo_name"),
        "cve_id": chosen.get("cve_id") or pair.get("cve_id"),
        "commit_hash": pair.get("commit_hash"),
        "parent_commit_hash": pair.get("parent_commit_hash"),
        "file_path": chosen.get("file_path") or pair.get("file_path"),
        "func_name": chosen.get("func_name") or pair.get("func_name"),
        "git_url": pair.get("git_url"),
        "pair_id": chosen.get("pair_id"),
        # Which body actually matched decides the revision. The upstream row's
        # own `revision` field describes the scan that produced it, so trusting
        # it mislabels alerts matched against `fixed_code` as vulnerable and
        # would check them out at the pre-patch commit — the wrong code.
        "revision": chosen.get("_revision_of_match") or chosen.get("revision"),
        "start_line": chosen.get("start_line"),
        "candidate_pair_count": len(pair_ids),
        # An identical function body can appear in several patch pairs. What
        # matters for checkout is whether the repo and commit are still unique.
        "repo_unambiguous": len(candidate_repos) <= 1,
        "commit_unambiguous": len(candidate_commits) <= 1,
        "candidate_repo_count": len(candidate_repos),
        "candidate_commit_count": len(candidate_commits),
    }


# --------------------------------------------------------------------------
# adjudication
# --------------------------------------------------------------------------
def adjudicate(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Assign a label tier from the review events for one alert.

    Policy (explicit so it can be criticised and re-run):

      gold_unanimous   >=2 decisive votes, all agreeing
      gold_adjudicated >=2 decisive votes, conflicting, but a strict majority exists
      disputed         >=2 decisive votes, conflicting, no strict majority
      silver           exactly 1 decisive vote and no uncertain vote
      silver_contested exactly 1 decisive vote alongside >=1 uncertain vote
      uncertain        no decisive vote
    """
    decisive = [e for e in events if e["decision"] in DECISIVE]
    uncertain = [e for e in events if e["decision"] not in DECISIVE]
    counts = collections.Counter(e["decision"] for e in decisive)

    if len(decisive) >= 2:
        if len(counts) == 1:
            tier, label = "gold_unanimous", decisive[0]["decision"]
        else:
            top, top_n = counts.most_common(1)[0]
            runner_n = counts.most_common(2)[1][1]
            if top_n > runner_n:
                tier, label = "gold_adjudicated", top
            else:
                tier, label = "disputed", None
    elif len(decisive) == 1:
        tier = "silver_contested" if uncertain else "silver"
        label = decisive[0]["decision"]
    else:
        tier, label = "uncertain", None

    contributing = sorted({e["round"] for e in events})
    statuses = {r: ROUND_POLICY.get(r, {}).get("status", "accepted") for r in contributing}
    worst = max(statuses.values(), key=lambda s: STATUS_SEVERITY[s])
    return {
        "tier": tier,
        "label": label,
        "decisive_votes": len(decisive),
        "uncertain_votes": len(uncertain),
        "vote_breakdown": dict(sorted(counts.items())),
        "roles": sorted({e["role"] for e in events}),
        "rounds": sorted({e["round"] for e in events}),
        # Worst status among the rounds that contributed a vote to this record.
        "gate_status": worst,
        "round_status": dict(sorted(statuses.items())),
    }


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------
def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)

    pairs = load_pairs()
    upstream = load_upstream_index()
    presentations = load_alert_presentations()
    review_id_map, review_id_collisions = load_review_id_map()
    gates = load_round_gates()
    events, per_file, recovered = load_reviews(review_id_map, gates)

    by_record: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for event in events:
        by_record[event["record_id"]].append(event)

    orphan_reviews = sorted(set(by_record) - set(presentations))

    alerts_out: list[dict[str, Any]] = []
    labels_out: list[dict[str, Any]] = []
    fp_to_records: dict[str, list[str]] = collections.defaultdict(list)

    for record_id in sorted(by_record):
        alert = presentations.get(record_id)
        if alert is None:
            continue
        provenance = restore_provenance(alert, upstream, pairs)
        content_fp = fingerprint(
            alert["engine"], alert["rule_id"], alert["flagged_line"], alert["context"]
        )
        fp_to_records[content_fp].append(record_id)

        evidence = alert.get("reviewer_evidence") or {}
        alerts_out.append(
            {
                "record_id": record_id,
                "content_fingerprint": content_fp,
                "engine": alert["engine"],
                "rule_id": alert["rule_id"],
                "raw_rule_id": alert["raw_rule_id"],
                "reported_cwes": alert["reported_cwes"],
                "severity": alert["severity"],
                "message": alert["message"],
                "flagged_line": alert["flagged_line"],
                "context": alert["context"],
                "provenance": provenance,
                "reviewer_evidence": {
                    "dataset_cwes": evidence.get("dataset_cwes"),
                    "fixed_context": evidence.get("fixed_context"),
                    "patch": evidence.get("patch"),
                    "signals": evidence.get("signals"),
                    "expanded_context": evidence.get("expanded_context"),
                    "scanner_parse_warning": bool(evidence.get("scanner_parse_warning")),
                },
                "seen_in": sorted(alert["seen_in"]),
            }
        )

        verdict = adjudicate(by_record[record_id])
        labels_out.append(
            {
                "record_id": record_id,
                "content_fingerprint": content_fp,
                "engine": alert["engine"],
                "rule_id": alert["rule_id"],
                "source_kind": provenance["source_kind"],
                "repo_name": provenance["repo_name"],
                "revision": provenance["revision"],
                **verdict,
            }
        )

    reviews_out = sorted(
        events, key=lambda e: (e["record_id"], e["round"], e["role"], e["source_file"])
    )

    # ---- integrity signals ------------------------------------------------
    duplicate_groups = {fp: ids for fp, ids in fp_to_records.items() if len(ids) > 1}
    label_by_fp: dict[str, set[str]] = collections.defaultdict(set)
    for row in labels_out:
        if row["label"]:
            label_by_fp[row["content_fingerprint"]].add(row["label"])
    cross_duplicate_conflicts = {
        fp: sorted(labels) for fp, labels in label_by_fp.items() if len(labels) > 1
    }

    tiers = collections.Counter(row["tier"] for row in labels_out)
    usable_tiers = collections.Counter(
        row["tier"] for row in labels_out if row["gate_status"] != "retracted"
    )
    gate_status = collections.Counter(row["gate_status"] for row in labels_out)
    resolutions = collections.Counter(row["provenance"]["resolution"] for row in alerts_out)
    engines = collections.Counter(row["engine"] for row in alerts_out)
    repos = {row["provenance"]["repo_name"] for row in alerts_out if row["provenance"]["repo_name"]}

    report = {
        "alerts": len(alerts_out),
        "review_events": len(reviews_out),
        "orphan_reviews": orphan_reviews,
        "tiers": dict(sorted(tiers.items())),
        "tiers_excluding_retracted": dict(sorted(usable_tiers.items())),
        "gate_status": dict(sorted(gate_status.items())),
        "round_gates": {
            name: {**metrics, "policy": ROUND_POLICY.get(name, {}).get("status", "accepted")}
            for name, metrics in sorted(gates.items())
        },
        "round_policy": ROUND_POLICY,
        "reviews_recovered_via_review_id": recovered,
        "review_id_collisions": review_id_collisions,
        "provenance_resolution": dict(sorted(resolutions.items())),
        "engines": dict(sorted(engines.items())),
        "distinct_repos": len(repos),
        "content_duplicate_groups": len(duplicate_groups),
        "content_duplicate_records": sum(len(v) for v in duplicate_groups.values()),
        "cross_duplicate_label_conflicts": cross_duplicate_conflicts,
        "review_events_per_file": dict(sorted(per_file.items())),
        "pairs_manifest_entries": len(pairs),
    }

    for name, rowset in (
        ("alerts.jsonl", alerts_out),
        ("reviews.jsonl", reviews_out),
        ("labels.jsonl", labels_out),
    ):
        with open(os.path.join(OUT_DIR, name), "w", encoding="utf-8", newline="\n") as handle:
            for row in rowset:
                handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")

    with open(os.path.join(OUT_DIR, "build_report.json"), "w", encoding="utf-8", newline="\n") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False, sort_keys=True)

    print(json.dumps(report, indent=2, sort_keys=True)[:4000])


if __name__ == "__main__":
    main()
