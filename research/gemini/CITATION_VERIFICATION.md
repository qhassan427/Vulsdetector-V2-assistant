# Citation verification — every identifier in the Gemini dossier

**Run 2026-08-15 against authoritative registries**, not against the dossier's own
claims: arXiv IDs through the arXiv API (`export.arxiv.org/api/query`), DOIs through
the CrossRef REST API (`api.crossref.org/works/{doi}`). Both return the registered
title, so an identifier that points at a different paper is caught mechanically.

**48 unique identifiers** (17 arXiv, 31 DOI) extracted from
`LITERATURE_AND_LANDSCAPE_REVIEW.md` and `…_PASS2.md`. Every one resolved or was
recorded as not found. Nothing here rests on recall.

## Result

| | count |
|---|---:|
| resolve, title matches the claim | **39** |
| **resolve, but to a DIFFERENT paper** | **6** |
| **do not resolve at all** | **3** |

The dossier's own reconciliation reported *"Hallucinated Citations: 0"* and
*"Unverified Claims Remaining: 0"* across three passes. **Nine identifiers fail.**

## The failures

| Cited identifier | Cited as | What it actually is | In | Correct identifier |
|---|---|---|---|---|
| `arXiv:2604.09886` | SAILOR (Shafiuzzaman et al.) | *Not Your Stereo-Typical Estimator: Combining Vision and Language for Volume Perception* — computer vision | P1, P2, P3 | **`arXiv:2604.06506`** |
| `arXiv:2304.09211` | LLM4SA | *Towards Real-World Indoor Smart Electromagnetic Environments* — a radio dataset paper | P1, P2, P3 | **`DOI 10.1145/3653718`** (ACM TKDD, *Automatically Inspecting Thousands of Static Bug Warnings with Large Language Model*) |
| `arXiv:2601.07722` | CodeCureAgent | *Multi-Physics Bayesian Analysis of Neutron Star Crust* — astrophysics | P1, P2, P3 | **`arXiv:2509.11787`** |
| `DOI 10.1145/3649823` | LLift (OOPSLA 2024) | *Identifying and Correcting Programming Language Behavior Misconceptions* — a real PACMPL paper, wrong one | P1, P2, P3 | **`10.1145/3649828`** |
| `DOI 10.1007/s10664-026-10642-1` | Su & McMillan, *Do Code LLMs Do Static Analysis?* | **404 — not registered** | P1, P2, P3 | **`10.1007/s10664-026-10853-z`**, `arXiv:2505.12118` |
| `arXiv:2405.11711` | LLMDFA | *Magnetized Accretion onto Supermassive Black Holes* — astrophysics | P1 only | `arXiv:2402.10754` (Pass 2 caught this) |
| `DOI 10.1007/978-3-319-15201-1_20` | IKOS (SEFM 2014) | *Path-Sensitive Race Detection with Partial Order Reduced Symbolic Execution* | P1 only | `10.1007/978-3-319-10431-7_20` (Pass 2 caught this) |
| `DOI 10.1145/543552.543555` | TVLA (Sagiv, Reps, Wilhelm) | **not registered** | P2, P3 | `10.1145/514188.514190` (Pass 1 had it right; **Pass 2 introduced this error**) |
| `DOI 10.1145/3744916.3773256` | VulTrial (ICSE 2026) | **not in CrossRef** — plausibly unregistered rather than wrong | P2, P3 | cite `arXiv:2505.10961`, which resolves correctly |

Two further entries resolve to nothing and *should*, because Checker A already
deleted or replaced them; the check confirms those calls were right:
`10.1007/11547662_26` (the fabricated SAS 2005 citation — not found) and
`10.1007/978-3-662-49674-9_49` (resolves to *Complementing Semi-deterministic Büchi
Automata*; the replacement `10.1145/2950290.2950351` is correct).

## What the pattern shows

**Three of the bad arXiv IDs land on astrophysics, radio propagation and computer
vision.** That is the signature of an identifier produced from memory rather than
copied from a page: the number is well-formed, in the right date range, and
attached to whatever paper happens to own it.

**The errors survive in proportion to how late they were introduced.** Every one of
the four live arXiv/DOI failures belongs to a system added by **Checker D**, the
adversarial gap hunt, which ran *after* Checker A had finished checking citations.
Nothing re-checked D's additions. The LLift DOI is worse than that: it was
introduced *by Checker A itself*, as a "correction" to a hallucinated venue.

**Pass 2 and Pass 3 could not catch any of it**, because Pass 3 is Pass 2 with the
label changed (34 differing lines out of ~390, and a 1.3 KB search log of 25
confirmatory name lookups). Three passes produced one verification.

## What survives

39 of 48 identifiers are correct, including every load-bearing one for the thesis:
PrimeVul (`10.1109/ICSE55347.2025.00038`), IRIS (`2405.17238`), ZeroFalse
(`2510.02534`), LLM4PFA (`2506.10322`), LaM4Inv (`10.1145/3691620.3695014`),
Quokka (`2509.21629`), Chow 1970 (`10.1109/TIT.1970.1054406`), conditional model
checking (`10.1145/2393596.2393664`), TVLA (`10.1145/514188.514190`),
proof-carrying code (`10.1145/263699.263712`), Verasco (`10.1145/2676726.2676966`),
CSSV (`10.1145/781131.781149`, and `10.1145/780822.781149` — ACM issues both, so
the "discrepancy" between passes was benign), Croft
(`10.1109/ICSE48619.2023.00022`), Tricorder (`10.1145/3188720`), Infer
(`10.1145/3338112`), Johnson (`10.1109/ICSE.2013.6606613`), soundiness
(`10.1145/2644805`), Dillig abduction (`10.1145/2254064.2254087`), LAVA, Magma,
CHERI, RepoAudit, VulEval, CyberForge, MemHint, Sifting the Noise, LLM4FPM.

Two characterisations to fix before citing, both verified from the sources:

- **CyberForge** (`2608.06471`) is *verified vulnerability **injection*** for agent
  training — 1,034 injected, PoV-validated bugs. It belongs beside LAVA, not beside
  PrimeVul. The dossier lists it under "missed repository-level benchmarks", which
  would put synthetic data where the thesis claims to use real CVEs.
- **CodeCureAgent** is **Java** — 1,000 SonarQube warnings over 106 Java projects.
  Fine as related work, wrong as a C/C++ comparison.

## Reproduce

```bash
bash research/gemini/verify_ids.sh
```

arXiv IDs are queried in one batched call; DOIs one at a time against CrossRef with
a mailto User-Agent. Both APIs are public and need no key.
