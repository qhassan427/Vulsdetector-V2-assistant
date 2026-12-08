# Pilot Alert Review Rubric

This rubric applies only to the 30 non-sealed alerts from `assimp`, `memcached`, and `libwebsockets`. Do not inspect or label the sealed `libarchive` split until the ranking implementation and threshold are frozen.

Reviewers must not inspect VulsDetector scores, tiers, semantic verdicts, or suggested fixes before recording a decision.

## Allowed decisions

- `true_positive`: The reported operation can violate the stated CWE under a feasible program state, and the relevant safety condition is not established before the operation.
- `false_positive`: The reported CWE cannot occur at this location because a concrete guard, invariant, ownership fact, capacity fact, or API contract refutes it.
- `uncertain`: The available source and repository evidence cannot establish either conclusion. Do not force ambiguous cases into TP or FP.

Scanner warnings are hypotheses, not labels. A suspicious API name alone is not sufficient evidence for `true_positive`, and the absence of an obvious local guard is not sufficient when the required fact may be established by a caller or project invariant.

## Review procedure

1. Open the exact pinned commit and alert location from the packet.
2. Inspect the full enclosing function, relevant declarations, and directly relevant callers or callees.
3. Identify the specific failure condition for the reported CWE.
4. Look for evidence that supports or refutes that condition before deciding.
5. Record the files, functions, contracts, or guards examined in `evidence_checked`.
6. Write a short falsifiable rationale. State what would have to be true for the decision to change.
7. Use `high` confidence only when the relevant data flow, lifetime, bounds, or ownership fact is explicit.

## CWE evidence prompts

- Memory leak (`CWE-401`): identify allocation ownership and every relevant exit path; check transfer-of-ownership contracts.
- Double free/use-after-free (`CWE-415`, `CWE-416`): trace aliases, releases, reassignments, and control-flow order.
- Null dereference (`CWE-476`): establish whether null is feasible and whether a dominating guard or API contract excludes it.
- Bounds/read/write (`CWE-119`, `CWE-125`, `CWE-787`, `CWE-788`): establish object capacity, index or copy length, terminators, and dominating bounds checks.
- Integer-size errors (`CWE-190`): establish input range, arithmetic type, overflow point, and whether validation dominates allocation or access.
- Path traversal (`CWE-22`): trace attacker control and verify canonicalization plus component-aware containment before the sink.
- Format string (`CWE-134`): determine whether untrusted data can become the format argument rather than ordinary data arguments.

## Independence and disagreement

For defensible FYP evidence, use two independent reviewers for at least the validation project. Reviewers should label separate copies without seeing each other's decisions. Preserve disagreements as disagreements; resolve them through a documented adjudication pass rather than silently replacing a label.

## Commands

```powershell
npm run pilot:review:prepare
# Edit evaluation/pilot/review/nonsealed-review.jsonl
npm run pilot:review:validate
```

Preparation refuses to overwrite an existing packet unless `--force` is supplied. Validation requires all 30 decisions, confidence values, rationales, reviewer IDs, and non-empty evidence lists.

`pilot:review:validate` only checks completed review work; it does not automatically assign labels. A newly generated template will therefore report `0/30` until its reviewer fields are filled.
