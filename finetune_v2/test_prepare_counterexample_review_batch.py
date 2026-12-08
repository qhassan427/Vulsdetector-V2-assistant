from prepare_counterexample_review_batch import cppcheck_fp_score, semgrep_tp_score


def record(engine="semgrep", cwe=True, overlap=True, disappears=True, context=""):
    return {
        "engine": engine,
        "rule_id": "rule",
        "severity": "ERROR",
        "message": "warning",
        "model_input": {"flagged_line": "memcpy(dst, src, n);", "context": context},
        "reviewer_evidence": {
            "signals": {
                "cwe_match": cwe,
                "patch_overlap": overlap,
                "rule_disappears_after_fix": disappears,
            }
        },
    }


def test_semgrep_patch_correlated_candidate_scores_higher():
    strong, _ = semgrep_tp_score(record())
    weak, _ = semgrep_tp_score(record(cwe=False, overlap=False, disappears=False))
    assert strong > weak


def test_cppcheck_persistent_guarded_candidate_scores_higher():
    strong, _ = cppcheck_fp_score(
        record("cppcheck", cwe=False, overlap=False, disappears=False, context="if (p != NULL) return sizeof(x);")
    )
    weak, _ = cppcheck_fp_score(record("cppcheck", cwe=True, overlap=True, disappears=True))
    assert strong > weak
