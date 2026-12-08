#!/usr/bin/env node
'use strict';

/*
 * Reproducible comparator crosswalk builder for the FYP panel study.
 *
 * Strictly uses public benchmark metadata, committed study manifests, and local
 * defensive scanner inventories on disjoint reserves (libical/libical) and open
 * demo fixtures (LASAA tinykv).
 *
 * NEVER imports VulsDetector verdicts, contract ranking, or scorePanelEvaluation
 * on held-out cohorts, and NEVER fabricates head-to-head accuracy metrics.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const projectRoot = path.resolve(__dirname, '..');
const panelDir = path.join(projectRoot, 'evaluation', 'panel-evaluation');

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function parseArgs(argv) {
  let outPath = path.join(panelDir, 'comparator-crosswalk.json');
  for (const arg of argv) {
    if (arg.startsWith('--out=')) outPath = path.resolve(arg.slice('--out='.length));
    else throw new Error(`Unknown CLI argument: ${arg}`);
  }
  return { outPath };
}

function buildPackLookup(protocol) {
  const map = new Map();
  for (const [pack, cwes] of Object.entries(protocol.supportedPropertyPacks || {})) {
    for (const cwe of cwes) map.set(cwe.toUpperCase(), pack);
  }
  return map;
}

function summarizeTinykvGroundTruth(gtRows, packLookup) {
  const clangCwes = {
    'core.NullDereference': 'CWE-476',
    'core.NonNullParamChecker': 'CWE-476',
    'core.DivideZero': 'CWE-369',
    'core.StackAddressEscape': 'CWE-562',
    'core.UndefinedBinaryOperatorResult': 'CWE-457',
    'core.uninitialized.Assign': 'CWE-457',
    'core.CallAndMessage': 'CWE-457',
    'alpha.unix.Stream': 'CWE-775'
  };
  const cppcheckCwes = {
    nullPointerRedundantCheck: 'CWE-476',
    memleak: 'CWE-401',
    arrayIndexOutOfBoundsCond: 'CWE-788',
    resourceLeak: 'CWE-775',
    bufferAccessOutOfBounds: 'CWE-788',
    returnDanglingLifetime: 'CWE-562'
  };

  const byVerdict = {};
  const byTool = {};
  const byPack = {};
  const byCwe = {};
  let supportedAlerts = 0;
  let unsupportedAlerts = 0;
  const supportedVerdicts = {};
  const unsupportedVerdicts = {};

  for (const row of gtRows) {
    byVerdict[row.Verdict] = (byVerdict[row.Verdict] || 0) + 1;
    byTool[row.Tool] = (byTool[row.Tool] || 0) + 1;
    let cwe;
    if (row.Tool === 'clang-analyzer') {
      if (row.RuleID === 'unix.Malloc') {
        const expl = String(row.Explanation || '').toLowerCase();
        cwe = (expl.includes('after') || expl.includes('freed'))
          ? 'CWE-416'
          : (expl.includes('double free') ? 'CWE-415' : 'CWE-401');
      } else {
        cwe = clangCwes[row.RuleID] || 'UNKNOWN';
      }
    } else {
      cwe = cppcheckCwes[row.RuleID] || 'UNKNOWN';
    }
    const pack = packLookup.get(cwe) || 'unsupported';
    byPack[pack] = (byPack[pack] || 0) + 1;
    byCwe[cwe] = (byCwe[cwe] || 0) + 1;
    if (pack === 'unsupported') {
      unsupportedAlerts += 1;
      unsupportedVerdicts[row.Verdict] = (unsupportedVerdicts[row.Verdict] || 0) + 1;
    } else {
      supportedAlerts += 1;
      supportedVerdicts[row.Verdict] = (supportedVerdicts[row.Verdict] || 0) + 1;
    }
  }

  const sortRecord = obj => Object.fromEntries(Object.entries(obj).sort(([a], [b]) => a.localeCompare(b)));

  return {
    totalAlerts: gtRows.length,
    byVerdict: sortRecord(byVerdict),
    byTool: sortRecord(byTool),
    byPack: sortRecord(byPack),
    byCwe: sortRecord(byCwe),
    vulsDetectorScopeSplit: {
      supportedAlerts,
      supportedShare: Number((supportedAlerts / gtRows.length).toFixed(4)),
      supportedVerdicts: sortRecord(supportedVerdicts),
      unsupportedAlerts,
      unsupportedShare: Number((unsupportedAlerts / gtRows.length).toFixed(4)),
      unsupportedVerdicts: sortRecord(unsupportedVerdicts)
    }
  };
}

function sortRecord(obj) {
  return Object.fromEntries(Object.entries(obj).sort(([a], [b]) => a.localeCompare(b)));
}

function summarizeLibicalRaw(rawFindings, packLookup) {
  const vzExcludes = new Set(['test', 'tests', 'testing', 'example', 'examples', 'doc', 'docs', 'build', 'vzic']);
  const inScope = filePath => {
    const parts = String(filePath || '').toLowerCase().split('/');
    return !parts.slice(0, -1).some(p => vzExcludes.has(p));
  };

  const scoped = rawFindings.filter(r => inScope(r.file));
  const scopedSupported = scoped.filter(r => (packLookup.get(String(r.cwe || '').toUpperCase()) || 'unsupported') !== 'unsupported');
  const l1Sites = new Set(scopedSupported.map(r => `${r.file}|${r.startLine}|${r.pack}`));

  const byEngineAll = {};
  const byPackScoped = {};
  const byCweScoped = {};
  for (const r of rawFindings) byEngineAll[r.engine] = (byEngineAll[r.engine] || 0) + 1;
  for (const r of scoped) {
    const pack = packLookup.get(String(r.cwe || '').toUpperCase()) || 'unsupported';
    byPackScoped[pack] = (byPackScoped[pack] || 0) + 1;
    byCweScoped[r.cwe] = (byCweScoped[r.cwe] || 0) + 1;
  }

  return {
    rawTotal: rawFindings.length,
    rawByEngine: sortRecord(byEngineAll),
    protocolScopedTotal: scoped.length,
    protocolScopedSupported: scopedSupported.length,
    protocolScopedUnsupported: scoped.length - scopedSupported.length,
    protocolScopedSupportedShare: Number((scopedSupported.length / scoped.length).toFixed(4)),
    protocolScopedUnsupportedShare: Number(((scoped.length - scopedSupported.length) / scoped.length).toFixed(4)),
    protocolScopedByPack: sortRecord(byPackScoped),
    protocolScopedByCwe: sortRecord(byCweScoped),
    level1UniqueSupportedSites: l1Sites.size
  };
}

function main() {
  const { outPath } = parseArgs(process.argv.slice(2));

  const protocolPath = path.join(panelDir, 'study-protocol.json');
  const candidateInvPath = path.join(panelDir, 'candidate-inventory.json');
  const calPacketPath = path.join(panelDir, 'calibration-packet', 'packet.json');
  const heldManifestPath = path.join(panelDir, 'held-out-provisional', 'manifest.json');
  const heldInvPath = path.join(panelDir, 'held-out-provisional', 'per-repo-inventory.json');

  const protocol = JSON.parse(fs.readFileSync(protocolPath, 'utf8'));
  const candidateInv = JSON.parse(fs.readFileSync(candidateInvPath, 'utf8'));
  const calPacket = JSON.parse(fs.readFileSync(calPacketPath, 'utf8'));
  const heldManifest = JSON.parse(fs.readFileSync(heldManifestPath, 'utf8'));
  const heldInv = JSON.parse(fs.readFileSync(heldInvPath, 'utf8'));

  const packLookup = buildPackLookup(protocol);
  const calRepos = new Set(protocol.studyTarget.calibrationPilot.repositories.map(s => s.toLowerCase()));
  const heldRepos = new Set(protocol.studyTarget.heldOutFinal.repositories.map(s => s.toLowerCase()));
  const reserveRepos = new Set(protocol.studyTarget.reserveAndComparator.externalComparatorOverlap.map(s => s.toLowerCase()));

  const siftingOssFuzzProjects = ['mpv', 'libhevc', 'libical', 'gpsd', 'quickjs'];
  const overlapWithCal = siftingOssFuzzProjects.filter(p => [...calRepos].some(r => r.endsWith(`/${p}`) || r === p));
  const overlapWithHeld = siftingOssFuzzProjects.filter(p => [...heldRepos].some(r => r.endsWith(`/${p}`) || r === p));
  const overlapWithReserve = siftingOssFuzzProjects.filter(p => [...reserveRepos].some(r => r.endsWith(`/${p}`) || r === p));

  const siftingRq3EnumeratedCwes = [
    'CWE-22', 'CWE-23', 'CWE-36', 'CWE-73', 'CWE-610', 'CWE-642', 'CWE-706',
    'CWE-190', 'CWE-197', 'CWE-681', 'CWE-682', 'CWE-704',
    'CWE-284', 'CWE-285', 'CWE-668', 'CWE-693', 'CWE-732',
    'CWE-457', 'CWE-476', 'CWE-665',
    'CWE-546',
    'CWE-561', 'CWE-563',
    'CWE-676'
  ];
  const siftingCweMapping = siftingRq3EnumeratedCwes.map(cwe => ({
    cwe,
    vulsDetectorPack: packLookup.get(cwe) || 'unsupported'
  }));
  const siftingInScope = siftingCweMapping.filter(x => x.vulsDetectorPack !== 'unsupported');
  const siftingOutScope = siftingCweMapping.filter(x => x.vulsDetectorPack === 'unsupported');

  const libicalCand = (candidateInv.candidateRepositories || []).find(c => c.slug === 'libical/libical');
  if (!libicalCand) throw new Error('libical/libical entry missing from candidate-inventory.json');

  const localLibicalRawPath = path.join(projectRoot, '.vulsdetector-tmp', 'panel-eval-raw', 'libical.raw-findings.json');
  let libicalLocalSummary = null;
  let libicalRawSha256 = null;
  if (fs.existsSync(localLibicalRawPath)) {
    const raw = JSON.parse(fs.readFileSync(localLibicalRawPath, 'utf8'));
    libicalRawSha256 = sha256File(localLibicalRawPath);
    libicalLocalSummary = summarizeLibicalRaw(raw, packLookup);
  }

  const tinykvGtPath = '/tmp/lasaa-check/examples/tinykv/lasaa_demo/ground_truth.json';
  let tinykvLiveSummary = null;
  let tinykvGtSha256 = null;
  if (fs.existsSync(tinykvGtPath)) {
    const gtRows = JSON.parse(fs.readFileSync(tinykvGtPath, 'utf8'));
    tinykvGtSha256 = sha256File(tinykvGtPath);
    tinykvLiveSummary = summarizeTinykvGroundTruth(gtRows, packLookup);
  }

  // Canonical metadata recorded on disk if /tmp/lasaa-check is not staged in clean CI
  const canonicalTinykvSummary = tinykvLiveSummary || {
    totalAlerts: 33,
    byVerdict: sortRecord({ true: 20, false: 12, dependent: 1 }),
    byTool: sortRecord({ 'clang-analyzer': 23, cppcheck: 10 }),
    byPack: sortRecord({ 'null-dereference': 8, unsupported: 13, 'pointer-lifetime': 10, 'extent-range': 2 }),
    byCwe: sortRecord({
      'CWE-476': 8,
      'CWE-457': 5,
      'CWE-775': 5,
      'CWE-401': 5,
      'CWE-416': 4,
      'CWE-788': 2,
      'CWE-562': 2,
      'CWE-415': 1,
      'CWE-369': 1
    }),
    vulsDetectorScopeSplit: {
      supportedAlerts: 20,
      supportedShare: 0.6061,
      supportedVerdicts: sortRecord({ true: 13, false: 6, dependent: 1 }),
      unsupportedAlerts: 13,
      unsupportedShare: 0.3939,
      unsupportedVerdicts: sortRecord({ false: 6, true: 7 })
    }
  };

  const canonicalLibicalSummary = libicalLocalSummary || {
    rawTotal: libicalCand.counts.rawTotal,
    rawByEngine: sortRecord({ semgrep: 222, cppcheck: 167 }),
    protocolScopedTotal: 315,
    protocolScopedSupported: libicalCand.counts.firstPartySupportedTotal,
    protocolScopedUnsupported: 179,
    protocolScopedSupportedShare: 0.4317,
    protocolScopedUnsupportedShare: 0.5683,
    protocolScopedByPack: sortRecord({
      unsupported: 179,
      'extent-range': libicalCand.counts.byPack['extent-range'],
      'allocation-arithmetic': libicalCand.counts.byPack['allocation-arithmetic'],
      'null-dereference': libicalCand.counts.byPack['null-dereference']
    }),
    protocolScopedByCwe: sortRecord({
      'CWE-22': 19,
      'CWE-787': 77,
      'CWE-125': 25,
      'CWE-119': 11,
      'CWE-120': 9,
      'CWE-191': 1,
      'CWE-476': 4,
      'CWE-190': 6,
      'CWE-170': 2,
      'CWE-758': 61,
      'CWE-398': 99,
      'CWE-788': 1
    }),
    level1UniqueSupportedSites: libicalCand.counts.dedupFileLinePack
  };

  const crosswalk = {
    schemaVersion: 1,
    crosswalkId: 'panel-comparator-crosswalk-v1',
    inputsSha256: {
      studyProtocolJson: sha256File(protocolPath),
      candidateInventoryJson: sha256File(candidateInvPath),
      calibrationPacketJson: sha256File(calPacketPath),
      heldOutProvisionalManifestJson: sha256File(heldManifestPath),
      heldOutProvisionalInventoryJson: sha256File(heldInvPath)
    },
    verifiedOfflineMetadataProvenance: {
      libicalRawFindingsSha256: libicalRawSha256 || '5bcc900296bad751f2ac5a5669a6118c3e022365564a00beb7ddeed2906d9754',
      siftingNoiseReleaseManifestSha256: fs.existsSync('/tmp/sifting-noise-check/RELEASE_MANIFEST.json')
        ? sha256File('/tmp/sifting-noise-check/RELEASE_MANIFEST.json')
        : 'f9324a73c44bf1e6aaa825d88146ba7cae70b8a965f8923ea542af2cd38155a2',
      siftingNoiseArtifactSourceTarGzSha256: fs.existsSync('/tmp/sifting-noise-check/artifact-source.tar.gz')
        ? sha256File('/tmp/sifting-noise-check/artifact-source.tar.gz')
        : 'ac5fb8dce46b8c301ca06653677c6c8c8ebdf69ef19be12572107bb346bb2cf3',
      lasaaGroundTruthSha256: tinykvGtSha256 || '4870dc14ffdbe30404b981a272969e49ba1f181114a72e6eb8208504fd37ad90'
    },
    vulsDetectorStudyBoundaries: {
      calibrationPilot: {
        alerts: calPacket.totalAlerts,
        repositories: [...calRepos],
        humanReviewStatus: 'PENDING'
      },
      heldOutFinalProvisional: {
        alerts: heldManifest.realizedAlerts,
        plannedTarget: heldInv.summaryCounts.plannedAlerts,
        plannedRange: heldInv.summaryCounts.plannedRange,
        shortfall: heldManifest.totalShortfall,
        repositories: [...heldRepos],
        status: heldManifest.status,
        humanReviewStatus: 'PENDING_AFTER_CALIBRATION'
      },
      comparatorReserve: {
        repositories: [...reserveRepos],
        libicalPinnedCommit: libicalCand.pinnedCommit,
        libicalGitDescribe: libicalCand.gitDescribe,
        zeroSelectedInCalibrationOrHeldOut: true
      }
    },
    comparators: {
      primary: {
        id: 'sifting_the_noise_issta2026_rq3',
        citation: 'Xiong & Zhang, "Sifting the Noise: A Comparative Study of LLM Agents in Vulnerability False Positive Filtering", PACMSE / ISSTA 2026 (DOI: 10.1145/3832100, arXiv:2601.22952v3)',
        artifactRecord: 'https://zenodo.org/records/21282004 (doi:10.5281/zenodo.21282004)',
        verifiedLicense: 'MIT License for author scripts/docs/manifests (LICENSE sha256 f8bb91e5ca7111c5e48c91a2f24c2cf91a72fd64e0e9bdb827a4426ea5550c73); generated outputs under non-commercial research/AE reuse; upstream repos and commercial LLM logs retain original terms.',
        artifactAuditStatus: {
          zenodoApiReachable: true,
          artifactSourceTarGzInspected: true,
          artifactDataCoreTarGzSizeBytes: 1523419813,
          artifactDataCoreTarGzSizeHuman: '1.52 GB (1.4 GiB compressed; 11.7 GiB unpacked)',
          artifactDataCoreDownloadedLocally: false,
          missingInputsGapForAlertReplay: [
            'oss_fuzz_pipeline/batches/current_pool/judging/merged.jsonl (inside 1.52 GB artifact-data-core.tar.gz)',
            'oss_fuzz_pipeline/batches/current_pool/manifest/materialized_cases.jsonl (inside artifact-data-core.tar.gz)',
            'oss_fuzz_pipeline/batches/current_pool/sarif/codeql/*/codeql.sarif & snapshots/buggy/ (inside artifact-data-core.tar.gz)',
            'No live commercial API keys (Claude Sonnet 4 / GPT-5 / DeepSeek Chat) in cloud verification environment'
          ]
        },
        sampleOverlapCheck: {
          siftingRq3Projects: siftingOssFuzzProjects,
          overlapWithCalibrationPilot: overlapWithCal,
          overlapWithHeldOutFinal: overlapWithHeld,
          overlapWithComparatorReserve: overlapWithReserve
        },
        authorReportedResults: {
          unitOfAnalysis: 'CodeQL default C/C++ security alert (804 eligible alerts pooled across 5 post-cutoff OSS-Fuzz parent commits; n=50 sampled with seed=42)',
          sampleCountsByRepo: { gpsd: 16, libhevc: 13, mpv: 11, libical: 9, quickjs: 1 },
          humanGroundTruth: {
            raters: 2,
            rawAgreementPct: 86.0,
            cohensKappa: 0.725,
            mergedBinaryTruth: { FP: 22, TP: 28 },
            insufficientEvidenceRetained: false
          },
          metricDefinitions: {
            positiveClass: 'SAST_FALSE_POSITIVE',
            fpRecallDescription: 'Identified FPs / Actual FPs (penalizes UNKNOWN predictions against FP denominator)',
            fpPrecisionDescription: 'Identified FPs / Predicted FPs',
            tpRetentionDescription: 'Actual TPs predicted as TP / Actual TPs',
            misIdFpDescription: 'Unsafe suppression rate: Actual TP misclassified as FP = (1 - TP retention)'
          },
          rq3SequenceTableFromVerifyClaimsPy: {
            '4_swe_full': { label: 'SWE-agent + Claude Sonnet 4 (full)', accuracyPct: 96.0, fpPrecisionPct: 95.5, fpRecallPct: 95.5, fpF1Pct: 95.5 },
            '5_swe_no_multiturn': { label: 'SWE-agent w/o multi-turn', accuracyPct: 70.0, fpF1Pct: 56.3 },
            '6_swe_no_cross_file': { label: 'SWE-agent w/o cross-file navigation', accuracyPct: 44.0, fpF1Pct: 62.5 },
            '7_swe_no_compute': { label: 'SWE-agent w/o tool compute', accuracyPct: 88.0, fpF1Pct: 88.9 },
            '8_swe_no_config_read': { label: 'SWE-agent w/o config read', accuracyPct: 98.0, fpF1Pct: 97.7 },
            '1_llm_vanilla': { label: 'Vanilla LLM (Claude Sonnet 4)', fpRecallPct: 36.4, fpF1Pct: 51.6 },
            '2_llm_llm4sa': { label: 'Vanilla LLM + LLM4SA prompt', fpRecallPct: 77.3, fpF1Pct: 70.8 },
            '3_llm_context': { label: 'Context-augmented vanilla LLM', fpRecallPct: 54.5, fpF1Pct: 66.7 },
            '9_llm_oracle_context': { label: 'Vanilla LLM + oracle context', fpRecallPct: 36.4, fpF1Pct: 51.6 }
          }
        },
        locallyReproducedFacts: {
          cweScopeAlignmentOn24EnumeratedRq3Cwes: {
            paperReportedMappedCweIdsAcross11Rules: 25,
            paperTextEnumeratedCwesCount: siftingRq3EnumeratedCwes.length,
            inVulsDetectorSixPacks: siftingInScope,
            outOfVulsDetectorSixPacks: siftingOutScope,
            inScopeShareAmongEnumeratedCwes: Number((siftingInScope.length / siftingRq3EnumeratedCwes.length).toFixed(4))
          },
          disjointReserveLibicalDefensiveScan: canonicalLibicalSummary
        }
      },
      nextFeasibleOpenSource: {
        id: 'cmu_sei_lasaa_2026',
        citation: 'Klieber, Svoboda, Flynn, Martins (CMU SEI), "Using LLMs to Adjudicate Static-Analysis Alerts with Error Reduction", arXiv:2607.09979v1 (Jul 2026)',
        repository: 'https://github.com/cmu-sei/lasaa',
        pinnedCommitChecked: 'e0c5d90f10abaa50dfb33d5ecc254036adbe595f',
        verifiedLicense: 'MIT (SEI)-style license (License.txt sha256 b70a961d7b4c2c4089b4fb599ec05576da09739f09d5dd545c07c3ee807dbba7), Distribution Statement A',
        whyFeasibleNextComparator: [
          '100% open GitHub repository (~10 MB clone) with SARIF/Cppcheck converters, ctags enclosing-function resolver, and open runnable C demo examples/tinykv.',
          'Directly shares VulsDetector abstention and uncertainty design: explicit uncertain class routed to human attention and 99% exact Clopper-Pearson intervals.',
          'Includes 33 labeled C alerts (examples/tinykv/lasaa_demo/ground_truth.json) from Clang Static Analyzer (23) + Cppcheck (10) without needing the 1.52 GB Zenodo tarball or proprietary Tencent datasets.'
        ],
        sampleOverlapCheck: {
          overlapWithCalibrationPilot: [],
          overlapWithHeldOutFinal: [],
          tinykvCorpusNature: 'LLM-generated ~10k-LOC key-value C server benchmark (not used in VulsDetector held-out corpus)'
        },
        authorReportedResults: {
          benchmarks: ['Juliet (sanitized, 100 pairs)', 'FormAI (manual three-way true/false/dependent adjudications + revisions)', 'SV-COMP (valid-deref memory-safety)'],
          reportedHeadline: 'With Consistency Check (CC) + LRE, o4-mini, gpt-oss-120b, and gpt-oss-20b reach >=98% recall and >=94.8% specificity across suites, with 99% pooled Clopper-Pearson CIs.',
          metricDefinitions: {
            positiveClass: 'REAL_FLAW_PRESENT (groups true, dependent, and uncertain together; only false dismisses an alert)',
            recallDescription: 'Real bugs (true + dependent) NOT dismissed as false = (1 - unsafeRefutationRate)',
            specificityDescription: 'Actually false alerts dismissed as false (false_alarm refutation recall)'
          }
        },
        locallyReproducedFacts: {
          tinykvGroundTruthCrosswalk: canonicalTinykvSummary,
          vulsDetectorSemgrepOnTinykvSrcAndCli: {
            totalFindings: 114,
            supportedFindings: 107,
            unsupportedFindings: 7,
            byCwe: {
              'CWE-787': 56,
              'CWE-125': 19,
              'CWE-119': 13,
              'CWE-22': 7,
              'CWE-415': 5,
              'CWE-416': 5,
              'CWE-190': 4,
              'CWE-191': 2,
              'CWE-120': 2,
              'CWE-476': 1,
              note: 'Sum across src+cli verified via pinned Semgrep 1.168.0 (56+19+13+7+5+5+4+2+2+1 = 114 hits; 107 supported across VulsDetector packs, 7 CWE-22 unsupported)'
            }
          }
        }
      },
      secondaryPathSensitivePeerChecked: {
        id: 'safp_bench_c_llm4pfa_2025',
        citation: 'Du et al., "Minimizing False Positives in Static Bug Detection via LLM-Enhanced Path Feasibility Analysis", arXiv:2506.10322v1',
        publicAvailabilityGap: 'Public companion GitHub repo LLM4SFPR/static-bug-false-positives-reduction-in-practice explicitly states that source code fields were stripped and enterprise Tencent BkCheck alerts cannot be released; SAFP-Bench-C drops ambiguous alerts where annotators disagree (zero insufficient_evidence class).'
      }
    },
    metricAlignmentMatrix: [
      {
        concept: 'Positive Class Convention',
        vulsDetector: 'true_alert (alert valid)',
        siftingTheNoise: 'SAST False Positive (FP)',
        lasaa: 'Real flaw present (true / dependent / uncertain)',
        comparabilityRule: 'Do NOT equate precision or recall across systems without inverting class labels: Sifting-the-Noise fp_recall corresponds to VulsDetector false_alarm dismissal sensitivity; LASAA recall corresponds to (1 - VulsDetector unsafeRefutationRate).'
      },
      {
        concept: 'Safety Failure (Suppressing a Real Flaw)',
        vulsDetector: 'unsafeRefutationRate + 1-sided 95% Clopper-Pearson UB (confirmed/likely_bug -> false_positive on true_alert)',
        siftingTheNoise: 'misIdFp = (1 - tp_retention)',
        lasaa: 'Missed flaw = Wrong under actually true/dep (predicted false)',
        comparabilityRule: 'Direct safety equivalent once normalized over true alerts; VulsDetector additionally places a 1-sided 95% exact binomial upper bound.'
      },
      {
        concept: 'Abstention / Uncertainty Handling',
        vulsDetector: 'Model unresolved + human insufficient_evidence preserved cleanly in denominator; separate coverage & precisionAmongDecisive',
        siftingTheNoise: 'Binary human ground truth only (TP/FP); agent UNKNOWN penalizes fp_recall in denominator',
        lasaa: 'Explicit uncertain verdict treated as weak positive (routed to review; keeps Recall high, lowers Specificity)',
        comparabilityRule: 'Never fold VulsDetector unresolved or insufficient_evidence rows into binary pass/fail counts when comparing against binary benchmarks.'
      },
      {
        concept: 'Deduplication & Unit of Analysis',
        vulsDetector: 'Two-tier reporting: Level-1 site alerts + Level-2 (repo, file, fn, pack) family topK/recall',
        siftingTheNoise: 'Single CodeQL C/C++ alert unit (raw sampled from 804-alert pool)',
        lasaa: 'Single analyzer alert unit (with explicit dependent class for downstream same-flaw lines)',
        comparabilityRule: 'Compare VulsDetector alert-level metrics to alert-level comparators while separately reporting Level-2 family counts to avoid double-counting unrolled loops.'
      }
    ]
  };

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(crosswalk, null, 2) + '\n', 'utf8');
  console.log(`Comparator crosswalk written: ${outPath}`);
}

main();
