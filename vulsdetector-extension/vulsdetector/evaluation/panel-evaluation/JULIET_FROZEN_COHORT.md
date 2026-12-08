# Frozen Juliet cohort for panel evaluation

This cohort uses NIST SARD suite 116, Juliet C/C++ 1.3.1. The local archive matches NIST's published SHA-256. Each selected mixed test case contributes one publisher-annotated positive source region. The development and held-out splits have separate safe-region maps and scan receipts. [NIST suite and archive digest](https://samate.nist.gov/SARD/test-suites/116) · [Development baseline](JULIET_DEVELOPMENT_BASELINE.md) · [Locked held-out comparison](JULIET_HELD_OUT_RESULT.md)

| Split | Cases | Template groups | Published positive regions | Cases per CWE |
| --- | ---: | ---: | ---: | ---: |
| Development | 60 | 14 | 60 | 15 |
| Held out | 120 | 33 | 120 | 30 |

The four selected categories cover buffer over-read (CWE-126), use of `sizeof` on a pointer type (CWE-467), unchecked return value leading to null dereference (CWE-690), and uncontrolled memory allocation (CWE-789). The generator uses the VulsDetector property-pack CWE scope, requires accepted cases, and retains mixed cases with an unambiguous primary template and source-bound publisher labels. It allocates templates deterministically and in full to a split, then samples cases across those templates without scanner results. Each selected primary file matched the publisher SHA-256 and every selected region was within its file bounds. The split check found zero shared case IDs, primary file hashes, or template groups.

The audited exposure inputs cover the original Juliet sample, both tracked partition manifests, and the local Juliet 1.3.1 inventory and source index. The broader local inventory contained 27,209 distinct SARD IDs. The generator excludes prior IDs, exact primary source hashes, and normalized template stems. Template normalization removes the final flow variant and optional translation-unit suffix. Common support files are shared infrastructure outside the scored region scope. This is a held-out split relative to the named exposure inputs. Exposure through an unavailable corpus or third-party training data remains unknown.

| Archive manifest disposition | Count |
| --- | ---: |
| Outside accepted CWE scope | 38,268 |
| Previously inventoried case ID | 22,410 |
| Previously used template | 1,276 |
| Ambiguous or missing primary label | 172 |
| Eligible | 1,978 |

The eligible pool contains 164 CWE-126, 54 CWE-467, 880 CWE-690, and 880 CWE-789 cases. Preserve the full held-out template assignment during development, including unused variants. NIST's case state is mixed, so negative labels need separately bound safe regions before precision or specificity is reported. For recall, a match must come from an independently generated alert with a compatible CWE and overlap with the published positive region. An unrelated alert elsewhere in the same case supplies no recall credit.

## Reproduction

Use the pinned NIST archive and the prior inventory directory containing `manifest.jsonl` and `source_index.jsonl`. Run from the repository root with Python 3.11 or newer. Choose a fresh output path.

```powershell
python finetune_v2/freeze_panel_juliet.py --archive "$Archive" --prior-exposure "$PriorJuliet" --out "$Receipt"
```

The [frozen manifest](juliet-sard116-frozen-v1.json) contains the input hashes, per-case source identities, split membership, and published positive coordinates. The content digest, computed before adding the digest field, is `be6b76dc01508c3a788773488def208c208c201881180dc2b2801ded9d7865d6`. Selection read the publisher metadata and hashed source bytes. Scanner results played no role in selection.
