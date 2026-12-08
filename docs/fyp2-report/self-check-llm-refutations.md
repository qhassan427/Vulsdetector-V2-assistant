# Self-check kit: the 8 confirmed LLM unsafe refutations (RQ3)

**Why this exists.** Chapter 4 (RQ3) and Section 5.3 say the hand checks behind
"LLM judge: 8 confirmed unsafe refutations, evidence judge: 0" were done by the
AI coding assistant, not an independent reviewer. If a team member re-checks
these 8 cases and records a verdict below, the report can say that a project
member checked them. That is a stronger claim, and it can be made only if you
actually do the check.

**What a confirmed unsafe refutation is.** The LLM judge called the alert a
false positive (it said the code is safe), but the alerted statement is the
function's real bug. Usually the fix commit changes that line or the guard that
controls it.

## How to check one case (about 5–10 minutes each)

1. Open the fix commit. Every repository below is on GitHub except Android. The
   URLs are built from the commit ID, so make sure each one opens.
2. Find the alerted statement (the "Sink" column) in the commit's *parent*
   version of the file.
3. Decide whether the fix changes that statement, or a check that guards it, in
   a way that shows the statement could overflow or misbehave before the fix.
4. Write **Agree** (the LLM's "safe" was wrong), **Disagree** (the statement
   was really safe) or **Unsure** in the Verdict column, with one line of
   reasons.

Use only the code and the commit. Do not read the assistant's reasoning in the
"Assistant's reason" column until you have written your own verdict, or your
check stops being independent.

## The cases

The record IDs are the unit names in the result files:
`vulsdetector-extension/vulsdetector/evaluation/results/{secvuleval,diversevul}-llm-judge.json`
→ `llmRefutationsOnVuln.entries[].alertId`. The DiverseVul commit IDs were
recovered by re-running the deterministic seed-1 sampling of
`scripts/evaluate_diversevul.cjs`, and a distinctive identifier from each sink
was confirmed inside the matching function. The SecVulEval commit IDs come
directly from `datasets/secvuleval/secvuleval.jsonl`.

| # | Dataset / record | Project, CVE | Fix commit | Sink (alerted line) | Verdict | Your reason |
|---|---|---|---|---|---|---|
| 1 | SecVulEval `vulnerable_260` @48 | vim, CVE-2021-3770 | [b7081e13](https://github.com/vim/vim/commit/b7081e135a16091c93f6f5f7525a5c58fb7ca9f9) | `(*array)[t++] = atoi((char *)cp);` | Yes | |
| 2 | SecVulEval `vulnerable_262` @57 | Android, CVE-2017-0809 | `552a3b5df2a6876d10da20f72e4cc0d44ac2c790` (search android.googlesource.com for this ID) | `out[j++] = (accum >> 16);` | Yes | |
| 3 | DiverseVul `vulnerable_103` @38/@113 | libebml, CVE-2019-13615 | [b66ca475](https://github.com/Matroska-Org/libebml/commit/b66ca475be967547af9a3784e720fbbacd381be6) | `memmove(&PossibleIdNSize[0], &PossibleIdNSize[1], ...ReadIndex);` | No | |
| 4 | DiverseVul `vulnerable_131` @27 | file | [35c94dc6](https://github.com/file/file/commit/35c94dc6acc418f1ad7f6241a6680e5327495793) | `(void)memcpy(desc, &nbuf[doff], descsz);` | Yes | |
| 5 | DiverseVul `vulnerable_132` @484 | vim | [9c23f9bb](https://github.com/vim/vim/commit/9c23f9bb5fe435b28245ba8ac65aa0ca6b902c04) | `sprintf(numbuf, "%d", ++func_nr);` | No | |
| 6 | DiverseVul `vulnerable_144` @76 | Pillow | [4e2def25](https://github.com/python-pillow/Pillow/commit/4e2def2539ec13e53a82e06c4b3daf00454100c4) | `state->bytes = row_byte_size * tile_length;` | Yes | |
| 7 | DiverseVul `vulnerable_145` @35 | libxsmm | [15148148](https://github.com/libxsmm/libxsmm/commit/151481489192e6d1997f8bde52c5c425ea41741d) | `*o_row_idx = (unsigned int*) malloc(sizeof(unsigned int) * (*o_row_count + 1));` | No | |
| 8 | DiverseVul `vulnerable_146` @4 | Linux (KVM) | [5593473a](https://github.com/torvalds/linux/commit/5593473a1e6c743764b08e3b6071cb43b5cfa6c4) | `kvm_arch_vcpu_destroy(vcpu);` | Yes | |

Note on case 5: the assistant's audit counts a vim DiverseVul case among the
six DiverseVul confirmations without describing it separately. In the
hand-checked pass (commit `87cca7cc`) the only vim refutation in DiverseVul was
`vulnerable_132`, so it is listed here. Check this case with extra care.

## Assistant's reason (read after your own verdict)

Summarized from `vulsdetector-extension/vulsdetector/docs/RELATED_WORK_SOUND_ABSTENTION.md`:

1. vim: a genuinely unbounded indexed write.
2. Android: the one write in the base64 decoder that is *not* under the
   `j < outLen` check guarding the next line.
3. libebml: the `memmove` is gated by the exact do-while condition the patch
   rewrites.
4. file: the `memcpy` into a 20-byte stack buffer is gated by an always-true
   guard (`descsz >= 4 || descsz <= 20`), which the patch changes to `&&`.
5. vim: not described separately in the audit.
6. Pillow: a classic check-after-multiply integer overflow in TIFF decoding.
7. libxsmm: the allocations are sized from a value that the patch adds a
   nonzero guard for.
8. Linux/KVM: the call is the exact statement that a two-line reorder fixes. It
   can reach an already-freed `dirty_ring` before the patch.

## What to do with the result

- **All 8 Agree:** change the RQ3 text and the internal-validity threat from
  "performed by the project's AI coding assistant" to "performed by the
  assistant and re-checked by a project member, who agreed on 8 of 8".
- **Some Disagree:** report the re-checked count (for example "7 of 8
  confirmed"). Do not quietly keep 8.
- **Not done:** leave the report as it is. It already states the limitation.


## Result (recorded 2026-12-06)

A project member re-checked all 8 cases using `self-check-simple.html`, which shows the alerted line and the fix diff with one Yes/No question per case:

- **Yes (confirmed):** 1, 2, 4, 6, 8.
- **No (not confirmed):** 3, 5, 7.

The report now counts **5** confirmed unsafe refutations by the LLM judge. Before the re-check it said 8.
