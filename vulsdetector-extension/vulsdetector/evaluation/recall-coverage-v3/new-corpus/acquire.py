"""Fetch bounded, pinned upstream source snapshots; never runs a scanner or build."""
import hashlib
import io
import json
from pathlib import Path
import urllib.request
import zipfile

BASE = Path(__file__).resolve().parent
EVIDENCE = Path('D:/FYP/task-evidence/recall-coverage-v3/s1')
SPECS = [
    ('uriparser-34402', 'uriparser/uriparser', '760ade2947415dbb100053cf793c2f96fe257386', 'src/UriQuery.c', 'CWE-190', 'CVE-2024-34402', 'https://github.com/uriparser/uriparser/pull/185'),
    ('uriparser-34403', 'uriparser/uriparser', 'bb6b9b3f25fbafeb12dac68574d9f677b09880e3', 'src/UriQuery.c', 'CWE-190', 'CVE-2024-34403', 'https://github.com/uriparser/uriparser/pull/186'),
    ('minizip-path-resolve', 'zlib-ng/minizip-ng', '3920698d13681c35f2daf929c1c7f70f12d2ab13', 'mz_os.c', 'CWE-125', None, 'https://github.com/zlib-ng/minizip-ng/issues/740'),
    ('minizip-empty-path', 'zlib-ng/minizip-ng', '341760887456e78ed9b86b5b3008c3ddfbd96f97', 'mz_os.c', 'CWE-125', None, 'https://github.com/zlib-ng/minizip-ng/issues/739'),
    ('pugixml-large-allocation', 'zeux/pugixml', '8b863f56ade659933bc4bfd3a65e3a3a368c92ea', 'src/pugixml.cpp', 'CWE-190', None, 'https://github.com/zeux/pugixml/pull/712'),
]

def digest(data):
    return hashlib.sha256(data).hexdigest()

def fetch(url, limit=12*1024*1024):
    req = urllib.request.Request(url, headers={'User-Agent': 'VulsDetector-independent-corpus-capture'})
    with urllib.request.urlopen(req, timeout=45) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError('Bounded download exceeded limit: ' + url)
    return data

def save_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + '\n', encoding='utf-8')

def main():
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    captured, pairs, total = {}, [], 0
    for pair_id, repo, fix, source, cwe, cve, reference in SPECS:
        slug = repo.split('/')[-1]
        commit_path = BASE / 'sources' / (pair_id + '-commit.json')
        if commit_path.exists():
            commit = json.loads(commit_path.read_text(encoding='utf-8'))
        else:
            commit = json.loads(fetch('https://api.github.com/repos/' + repo + '/commits/' + fix))
            save_json(commit_path, commit)
        assert commit['sha'] == fix and len(commit['parents']) == 1
        parent = commit['parents'][0]['sha']
        pair = {'pairId': pair_id, 'project': repo, 'fixRevision': fix, 'vulnerableRevision': parent,
                'upstreamFile': source, 'cwe': cwe, 'cve': cve, 'primarySource': reference,
                'commitSource': commit['html_url'], 'commitEvidence': commit_path.relative_to(BASE).as_posix(),
                'labelsStatus': 'author-proposed-awaiting-independent-review', 'variants': {}}
        for label, rev in [('vulnerable', parent), ('safe', fix)]:
            key = (repo, rev)
            snapshot = BASE / 'snapshots' / slug / rev
            if key not in captured:
                zip_path = EVIDENCE / (slug + '-' + rev + '.zip')
                archive_url = 'https://codeload.github.com/' + repo + '/zip/' + rev
                if not zip_path.exists():
                    data = fetch(archive_url)
                    total += len(data)
                    if total > 45*1024*1024:
                        raise ValueError('Aggregate download budget exceeded')
                    zip_path.write_bytes(data)
                else:
                    data = zip_path.read_bytes()
                extracted = 0
                with zipfile.ZipFile(io.BytesIO(data)) as archive:
                    for entry in archive.infolist():
                        rel = Path(*Path(entry.filename).parts[1:])
                        if not rel.parts or entry.is_dir():
                            continue
                        if rel.is_absolute() or '..' in rel.parts or (entry.external_attr >> 16) & 0o170000 == 0o120000:
                            raise ValueError('Unsafe archive member: ' + entry.filename)
                        target = snapshot / rel
                        assert target.resolve().is_relative_to(snapshot.resolve())
                        extracted += entry.file_size
                        if extracted > 50*1024*1024:
                            raise ValueError('Snapshot extraction budget exceeded')
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(archive.read(entry))
                captured[key] = {'project': repo, 'revision': rev, 'archiveUrl': archive_url,
                                 'archiveSha256': digest(data), 'archiveBytes': len(data),
                                 'extractedBytes': extracted, 'snapshot': snapshot.relative_to(BASE).as_posix(),
                                 'buildExecuted': False}
            raw = (snapshot / source).read_bytes()
            pair['variants'][label] = {'revision': rev, 'file': (snapshot / source).relative_to(BASE).as_posix(),
                                       'sourceSha256': digest(raw), 'bytes': len(raw), 'lineCount': len(raw.splitlines())}
        pairs.append(pair)
        print(pair_id + ': pinned source pair captured')
    save_json(BASE / 'sources' / 'pairs.json', {'schemaVersion': 1, 'pairs': pairs})
    save_json(BASE / 'sources' / 'snapshot-receipts.json', {'snapshots': list(captured.values()), 'downloadedBytesThisRun': total})
    print(json.dumps({'pairs': len(pairs), 'projects': len({p['project'] for p in pairs}), 'snapshots': len(captured), 'downloadedBytes': total}))

if __name__ == '__main__':
    main()
