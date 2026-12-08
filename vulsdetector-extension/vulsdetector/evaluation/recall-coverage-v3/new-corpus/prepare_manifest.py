"""Write unreviewed RecallCase candidates and verify source/metadata only."""
import hashlib
import json
from pathlib import Path
import urllib.request
import zipfile

BASE = Path(__file__).resolve().parent
PRODUCT = BASE.parents[2]
WORKSPACE = PRODUCT.parents[1]
EVIDENCE = Path('D:/FYP/task-evidence/recall-coverage-v3/s1')

REGIONS = {
    'uriparser-34402': {'vulnerable': ([(221, 230)], [(202, 281)]), 'safe': ([(222, 231)], [(203, 282)])},
    'uriparser-34403': {'vulnerable': ([(180, 183)], [(160, 198)]), 'safe': ([(180, 186)], [(160, 201)])},
    'minizip-path-resolve': {'vulnerable': ([(176, 188)], [(129, 211)]), 'safe': ([(176, 188)], [(129, 211)])},
    'minizip-empty-path': {'vulnerable': ([(70, 71)], [(69, 74)]), 'safe': ([(70, 71)], [(69, 74)])},
    'pugixml-large-allocation': {
        'vulnerable': ([(2192, 2192), (2197, 2200), (4938, 4938), (4942, 4942), (5027, 5027), (5035, 5035), (5066, 5066), (5069, 5069)], [(2183, 2206), (4926, 4953), (4994, 5046), (5048, 5082)]),
        'safe': ([(2190, 2193), (2198, 2201), (4937, 4940), (4944, 4944), (5027, 5030), (5038, 5038), (5067, 5070), (5073, 5073)], [(2183, 2207), (4927, 4955), (4996, 5049), (5051, 5086)])},
}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')

def intervals(items):
    return [{'startLine': a, 'endLine': b} for a, b in items]

def main():
    pairs = json.loads((BASE / 'sources/pairs.json').read_text())['pairs']
    checked, projects, cases = [], set(), []
    metadata_files = list((WORKSPACE / 'archive/experiments').glob('*/pairs_manifest.jsonl'))
    metadata_files += list((WORKSPACE / 'archive/experiments').glob('*/audit_manifest.jsonl'))
    for path in metadata_files:
        identities = set()
        rows = 0
        # Select identity fields only. Never emit old model_input, review, labels or scanner outcomes.
        for line in path.read_text(encoding='utf-8-sig').splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            rows += 1
            name = record.get('repo_name') or record.get('project') or record.get('repo')
            provenance = record.get('provenance') or {}
            name = name or provenance.get('group_id', '').removeprefix('repo:')
            if name:
                identities.add(str(name).casefold())
        projects.update(identities)
        checked.append({'file': path.relative_to(WORKSPACE).as_posix(), 'sha256': sha(path.read_bytes()),
                        'records': rows, 'projectIdentities': len(identities)})
    historical = WORKSPACE / 'vulsdetector-extension/vulsdetector/evaluation/public-fixes/manifest.json'
    old = json.loads(historical.read_text())
    projects.update(x.casefold() for x in old['projects'])
    checked.append({'file': historical.relative_to(WORKSPACE).as_posix(), 'sha256': sha(historical.read_bytes()), 'projectIdentities': len(old['projects'])})

    fixed_blobs, references = [], []
    for pair in pairs:
        assert pair['project'].casefold() not in projects
        assert pair['project'].split('/')[-1].casefold() not in projects
        ref = pair['primarySource']
        api = ref.replace('https://github.com/', 'https://api.github.com/repos/').replace('/pull/', '/pulls/')
        ref_path = BASE / 'sources' / (pair['pairId'] + '-reference.json')
        if not ref_path.exists():
            request = urllib.request.Request(api, headers={'User-Agent': 'VulsDetector-corpus-capture'})
            with urllib.request.urlopen(request, timeout=30) as response:
                raw = response.read(2*1024*1024 + 1)
            assert len(raw) <= 2*1024*1024
            ref_path.write_bytes(raw)
        references.append({'pairId': pair['pairId'], 'url': ref, 'evidenceFile': ref_path.relative_to(BASE).as_posix(), 'sha256': sha(ref_path.read_bytes())})
        commit = json.loads((BASE / pair['commitEvidence']).read_text())
        for label, variant in pair['variants'].items():
            path = BASE / variant['file']
            raw = path.read_bytes()
            assert sha(raw) == variant['sourceSha256']
            lines = raw.decode('utf-8').splitlines()
            origins, functions = REGIONS[pair['pairId']][label]
            assert all(1 <= start <= end <= len(lines) for start, end in origins + functions)
            assert all(any(a <= start <= end <= b for a, b in functions) for start, end in origins)
            record = {'id': pair['pairId'] + '-' + label, 'project': pair['project'], 'revision': variant['revision'],
                      'sourceSha256': variant['sourceSha256'], 'file': path.relative_to(PRODUCT).as_posix(),
                      'label': label, 'cwe': pair['cwe'], 'originRegions': intervals(origins), 'functionRegions': intervals(functions)}
            cases.append(record)
            if label == 'safe':
                blob = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
                expected = next(f['sha'] for f in commit['files'] if f['filename'] == pair['upstreamFile'])
                assert blob == expected
                fixed_blobs.append({'pairId': pair['pairId'], 'computedGitBlobSha1': blob, 'commitGitBlobSha1': expected})

    manifest = {'schemaVersion': 1, 'status': 'development-candidates-awaiting-independent-review-and-build-profiles',
                'cases': cases, 'splits': {
                    'development': {'minimumVulnerable': 40, 'minimumSafe': 40, 'minimumProjects': 3},
                    'validation': {'minimumVulnerable': 20, 'minimumSafe': 20, 'minimumProjects': 2},
                    'final': {'minimumVulnerable': 40, 'minimumSafe': 40, 'minimumProjects': 3}},
                'caseSplit': {r['id']: 'development' for r in cases},
                'finalOutcomesOpened': False, 'historicalPartitionsRetuned': False,
                'review': {'independentReviewer': None, 'approvedCases': [], 'safeLabelScope': 'named-defect-only; origin-scoped admission pending independent review and build receipts'},
                'counts': {'proposedVulnerable': 5, 'proposedScopedSafe': 5, 'proposedProjects': 3, 'independentlyReviewedVulnerable': 0,
                           'independentlyReviewedWholeTuSafe': 0, 'measuredBaselineCases': 0},
                'provenance': {'pairs': 'sources/pairs.json', 'labels': 'labels.md', 'buildProfiles': 'sources/build-context.json',
                               'independentReview': 'independent-review-checklist.md', 'historicalExclusion': 'sources/historical-exclusion.json'}}
    save(BASE / 'development-candidate-manifest.json', manifest)
    save(BASE / 'sources/primary-references.json', {'references': references})
    save(BASE / 'sources/historical-exclusion.json', {'metadataOnly': True, 'checked': checked,
         'candidates': [{'project': p, 'identityFound': False} for p in sorted({p['project'] for p in pairs})],
         'limits': ['Available archive/public identity metadata only; not a full finetuning-data or upstream ancestry audit.',
                    'Minizip-ng fork ancestry requires reviewer verification against any spent original minizip/zlib source.',
                    'No validation/final source or outcomes were selected/opened.']})
    receipts = json.loads((BASE / 'sources/snapshot-receipts.json').read_text())
    build = []
    upstream_byte_checks = 0
    for snapshot in receipts['snapshots']:
        root = BASE / snapshot['snapshot']
        archive_path = EVIDENCE / (snapshot['project'].split('/')[-1] + '-' + snapshot['revision'] + '.zip')
        assert sha(archive_path.read_bytes()) == snapshot['archiveSha256']
        with zipfile.ZipFile(archive_path) as archive:
            for entry in archive.infolist():
                rel = Path(*Path(entry.filename).parts[1:])
                if rel.parts and not entry.is_dir():
                    assert (root / rel).read_bytes() == archive.read(entry)
                    upstream_byte_checks += 1
        cmake = root / 'CMakeLists.txt'
        build.append({'project': snapshot['project'], 'revision': snapshot['revision'], 'buildSource': cmake.relative_to(BASE).as_posix(),
                      'buildSourceSha256': sha(cmake.read_bytes()), 'profileStatus': 'not-configured', 'compileDatabase': None,
                      'compilerIdentity': None, 'dependencyState': 'unknown', 'buildExecuted': False,
                      'configurationRequirements': {
                          'uriparser/uriparser': ['Pin URIPARSER_BUILD_CHAR/URIPARSER_BUILD_WCHAR_T', 'Generate UriConfig.h in external build directory', 'Pin 32-bit int and size_t for wide multiplication trigger', 'Pin allocator contract'],
                          'zlib-ng/minizip-ng': ['Pin target OS branch; upstream witnesses are Unix', 'Record external dependency definitions; do not auto-fetch dependencies', 'Both mz_os.c and actual extraction caller TUs are in snapshot'],
                          'zeux/pugixml': ['Pin 32-bit size_t', 'Pin PUGIXML_WCHAR_MODE and wchar_t width', 'Keep PUGIXML_NO_STL undefined for stream paths', 'Headers/pugiconfig.hpp are in snapshot']
                      }[snapshot['project']]})
    save(BASE / 'sources/build-context.json', {'profiles': build, 'ready': False})
    inventory = [{'file': p.relative_to(BASE).as_posix(), 'bytes': p.stat().st_size, 'sha256': sha(p.read_bytes())}
                 for p in sorted((BASE / 'snapshots').rglob('*')) if p.is_file()]
    save(BASE / 'sources/snapshot-file-hashes.json', {'files': inventory})
    summary = {'pairs': 5, 'projects': 3, 'proposedVulnerable': 5, 'proposedScopedSafe': 5,
               'reviewedVulnerable': 0, 'reviewedWholeTuSafe': 0, 'snapshots': len(receipts['snapshots']),
               'snapshotFiles': len(inventory), 'snapshotBytes': sum(r['bytes'] for r in inventory),
               'manifestSha256': sha((BASE / 'development-candidate-manifest.json').read_bytes()), 'fixedGitBlobChecks': fixed_blobs,
               'sourceHashChecks': 10, 'regionContainmentChecks': 10, 'scannerInvocations': 0, 'buildInvocations': 0,
               'archiveHashChecks': len(receipts['snapshots']), 'upstreamSnapshotByteEqualityChecks': upstream_byte_checks,
               's1Complete': False, 'candidateShortfall': {'developmentVulnerable': 35, 'developmentSafe': 35,
                     'validationVulnerable': 20, 'validationSafe': 20, 'validationProjects': 2,
                     'finalVulnerable': 40, 'finalSafe': 40, 'finalProjects': 3}}
    save(BASE / 'sources/preparation-verification.json', summary)
    save(EVIDENCE / 'preparation-verification.json', summary)
    print(json.dumps(summary, indent=2))

if __name__ == '__main__':
    main()
