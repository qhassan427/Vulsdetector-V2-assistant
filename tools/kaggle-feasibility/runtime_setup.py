"""Install reviewed, SHA256-locked official runtime artifacts into private scratch.

No shell installers, system package changes, or mutable latest-version execution.
Archive bytes are verified before decompression/extraction/execution. Locks must
be independently reviewed; the unavailable template deliberately fails closed.
"""
import hashlib
import argparse
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import urllib.parse
import urllib.request
import time
import os
import signal
from types import SimpleNamespace
import sys
import platform
import zipfile


def official_url(name, url):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != 'https' or parsed.username or parsed.password or parsed.query or parsed.fragment:
        return False
    return ((name == 'ollama' and (parsed.hostname == 'ollama.com' and parsed.path.startswith('/download/')
             or parsed.hostname == 'github.com' and parsed.path.startswith('/ollama/ollama/releases/download/')))
            or name == 'ngrok' and parsed.hostname in {'bin.ngrok.com', 'ngrok-agent.s3.amazonaws.com'})


def run_bounded(command, timeout):
    """Kill the owned process group on timeout or startup cancellation."""
    options = {'stdout': subprocess.PIPE, 'stderr': subprocess.STDOUT, 'text': True,
               'stdin': subprocess.DEVNULL}
    if os.name == 'posix':
        options['start_new_session'] = True
    else:
        options['creationflags'] = subprocess.CREATE_NEW_PROCESS_GROUP
    child = subprocess.Popen(command, **options)
    try:
        output, _ = child.communicate(timeout=timeout)
        if child.returncode:
            raise ValueError('verified runtime utility failed')
        return SimpleNamespace(stdout=output, stderr='')
    except BaseException:
        if child.poll() is None:
            if os.name == 'posix':
                try:
                    os.killpg(child.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            else:
                child.terminate()
            try:
                child.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                if os.name == 'posix':
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                else:
                    child.kill()
                child.communicate(timeout=1)
        raise
    finally:
        if child.stdout:
            child.stdout.close()


def validate_lock(lock, names):
    if lock.get('status') != 'pinned':
        raise ValueError('runtime download lock must be reviewed and pinned')
    for name in names:
        item = lock.get('artifacts', {}).get(name, {})
        if (not official_url(name, item.get('url', ''))
                or not re.fullmatch(r'[0-9a-f]{64}', item.get('sha256', ''))
                or not re.fullmatch(r'\d+\.\d+\.\d+(?:[-.][A-Za-z0-9]+)*', item.get('version', ''))
                or item.get('archive') not in {'tar.gz', 'tar.zst', 'raw', 'deb'}
                or not isinstance(item.get('bytes'), int) or not 0 < item['bytes'] <= 12*1024**3):
            raise ValueError('invalid official runtime artifact lock')
        executable = Path(item.get('executable', ''))
        if executable.is_absolute() or '..' in executable.parts or not executable.parts:
            raise ValueError('unsafe locked executable path')


class OfficialRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, name):
        self.name = name

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        allowed = official_url(self.name, newurl) or (self.name == 'ollama' and parsed.scheme == 'https'
                  and parsed.hostname in {'release-assets.githubusercontent.com', 'objects.githubusercontent.com'})
        if not allowed:
            raise ValueError('artifact redirected away from official hosts')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def extract_archive(archive, root, deadline=None):
    root = Path(root).resolve()
    total = 0
    links = []
    with tarfile.open(archive, mode='r:*') as source:
        for member in source:
            if deadline and time.monotonic() >= deadline:
                raise ValueError('runtime setup deadline exceeded')
            target = (root / member.name).resolve()
            if target != root and root not in target.parents:
                raise ValueError('unsafe archive member')
            total += member.size
            if total > 12*1024**3:
                raise ValueError('archive expansion limit')
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                with source.extractfile(member) as incoming, target.open('wb') as output:
                    shutil.copyfileobj(incoming, output, 1024*1024)
                target.chmod(member.mode & 0o777)
            elif member.issym() or member.islnk():
                linked = ((target.parent if member.issym() else root) / member.linkname).resolve()
                if linked != root and root not in linked.parents:
                    raise ValueError('unsafe archive link')
                links.append((target, linked, member.issym()))
            else:
                raise ValueError('unsupported archive member')
    for target, linked, symbolic in links:
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() or target.is_symlink():
            raise ValueError('duplicate archive link')
        if symbolic:
            target.symlink_to(linked)
        else:
            import os
            os.link(linked, target)


def deb_payload(archive):
    """Read Debian ar data payload only; never run package maintainer scripts."""
    with Path(archive).open('rb') as source:
        if source.read(8) != b'!<arch>\n':
            raise ValueError('invalid Debian archive')
        while True:
            header = source.read(60)
            if not header:
                break
            if len(header) != 60 or header[58:] != b'`\n':
                raise ValueError('invalid Debian member')
            name = header[:16].decode('ascii').strip().rstrip('/')
            size = int(header[48:58])
            if not 0 <= size <= 100*1024*1024:
                raise ValueError('Debian member limit')
            data = source.read(size)
            if len(data) != size:
                raise ValueError('short Debian member')
            if name.startswith('data.tar.'):
                return data
            if size % 2:
                source.read(1)
    raise ValueError('Debian data archive missing')


def install_runtime(lock_path, scratch, names, fetch=None, deadline=None):
    lock = json.loads(Path(lock_path).read_text())
    validate_lock(lock, names)
    scratch = Path(scratch).resolve()
    scratch.mkdir(parents=True, exist_ok=True)
    binaries = {}
    for name in names:
        item = lock['artifacts'][name]
        root = scratch / (name+'-'+item['version'])
        if root.exists():
            raise ValueError('runtime version scratch already exists; use a fresh session')
        root.mkdir(parents=True)
        archive = scratch / (name+'-'+item['sha256']+'.download')
        digest = hashlib.sha256()
        count = 0
        opener = urllib.request.build_opener(OfficialRedirect(name))
        remaining = deadline-time.monotonic() if deadline else 60
        if remaining <= 0:
            raise ValueError('runtime setup deadline exceeded')
        incoming = fetch(item['url']) if fetch else opener.open(item['url'], timeout=min(60, remaining))
        with incoming, archive.open('wb') as output:
            for chunk in iter(lambda: incoming.read(1024*1024), b''):
                count += len(chunk)
                if deadline and time.monotonic() >= deadline:
                    raise ValueError('runtime setup deadline exceeded')
                if count > item['bytes']:
                    raise ValueError('runtime artifact exceeds locked size')
                digest.update(chunk)
                output.write(chunk)
        if count != item['bytes'] or digest.hexdigest() != item['sha256']:
            archive.unlink(missing_ok=True)
            raise ValueError('runtime artifact digest/size mismatch')
        executable = root / item['executable']
        if item['archive'] == 'raw':
            executable.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(archive, executable)
            executable.chmod(0o700)
        else:
            unpacked = archive
            if item['archive'] == 'deb':
                unpacked = archive.with_suffix('.data.tar')
                unpacked.write_bytes(deb_payload(archive))
            if item['archive'] == 'tar.zst':
                unpacked = archive.with_suffix('.tar')
                if shutil.which('zstd'):
                    run_bounded(['zstd', '-d', '-f', str(archive), '-o', str(unpacked)],
                                timeout=min(90, max(0.01, deadline-time.monotonic())) if deadline else 90)
                else:
                    decompress_zstd(archive, unpacked, min(deadline, time.monotonic()+90) if deadline else time.monotonic()+90)
            extract_archive(unpacked, root, deadline)
            if unpacked != archive:
                unpacked.unlink()
        archive.unlink()
        result = run_bounded([str(executable), '--version' if name == 'ollama' else 'version'], timeout=10)
        if not re.search(r'(?<![0-9.])'+re.escape(item['version'])+r'(?![0-9.])', result.stdout+result.stderr):
            raise ValueError('installed runtime version differs from lock')
        binaries[name] = str(executable)
    return binaries


def decompress_zstd(archive, output, deadline):
    """Stream an already hash-verified archive through the system zstd library."""
    import ctypes as c
    import ctypes.util
    library = ctypes.util.find_library('zstd')
    if not library:
        raise ValueError('zstd command and system library are unavailable')
    lib = c.CDLL(library)
    class Buffer(c.Structure):
        _fields_ = [('data', c.c_void_p), ('size', c.c_size_t), ('pos', c.c_size_t)]
    lib.ZSTD_createDStream.restype = c.c_void_p
    lib.ZSTD_initDStream.argtypes = [c.c_void_p]
    lib.ZSTD_initDStream.restype = c.c_size_t
    lib.ZSTD_decompressStream.argtypes = [c.c_void_p, c.POINTER(Buffer), c.POINTER(Buffer)]
    lib.ZSTD_decompressStream.restype = c.c_size_t
    lib.ZSTD_isError.argtypes = [c.c_size_t]
    lib.ZSTD_isError.restype = c.c_uint
    lib.ZSTD_freeDStream.argtypes = [c.c_void_p]
    stream = lib.ZSTD_createDStream()
    if not stream:
        raise ValueError('zstd decoder allocation failed')
    total, remaining = 0, 1
    try:
        if lib.ZSTD_isError(lib.ZSTD_initDStream(stream)):
            raise ValueError('zstd decoder initialization failed')
        with Path(archive).open('rb') as incoming, Path(output).open('wb') as outgoing:
            while chunk := incoming.read(1024*1024):
                data = c.create_string_buffer(chunk)
                source = Buffer(c.cast(data, c.c_void_p), len(chunk), 0)
                drain = False
                while source.pos < source.size or drain:
                    if time.monotonic() >= deadline:
                        raise ValueError('zstd decompression deadline exceeded')
                    result = c.create_string_buffer(1024*1024)
                    target = Buffer(c.cast(result, c.c_void_p), len(result), 0)
                    before = source.pos
                    remaining = lib.ZSTD_decompressStream(stream, c.byref(target), c.byref(source))
                    if lib.ZSTD_isError(remaining):
                        raise ValueError('invalid zstd archive')
                    total += target.pos
                    if total > 12*1024**3:
                        raise ValueError('archive expansion limit')
                    outgoing.write(result.raw[:target.pos])
                    drain = target.pos == target.size and remaining != 0
                    if source.pos == before and target.pos == 0:
                        if source.pos == source.size:
                            break  # Decoder needs the next input chunk after draining.
                        raise ValueError('zstd decoder made no progress')
            if remaining:
                raise ValueError('truncated zstd archive')
    finally:
        lib.ZSTD_freeDStream(stream)


def capture_lock(output):
    """Capture provider-published versions and SHA256 metadata without binaries."""
    with urllib.request.urlopen('https://api.github.com/repos/ollama/ollama/releases/latest', timeout=25) as source:
        release = json.load(source)
    asset = next(item for item in release['assets'] if item['name'] == 'ollama-linux-amd64.tar.zst')
    with urllib.request.urlopen('https://ngrok-agent.s3.amazonaws.com/dists/bookworm/main/binary-amd64/Packages', timeout=25) as source:
        packages = source.read(2*1024*1024+1)
    if len(packages) > 2*1024*1024:
        raise ValueError('provider metadata size limit')
    package = next(dict(line.split(': ', 1) for line in block.splitlines() if ': ' in line)
                   for block in packages.decode().split('\n\n') if block.startswith('Package: ngrok\n'))
    lock = {'status': 'pinned', 'source': 'official provider HTTPS publication metadata', 'artifacts': {
        'ollama': {'url': asset['browser_download_url'], 'version': release['tag_name'].removeprefix('v'),
                   'sha256': asset['digest'].removeprefix('sha256:'), 'bytes': asset['size'],
                   'archive': 'tar.zst', 'executable': 'bin/ollama'},
        'ngrok': {'url': 'https://ngrok-agent.s3.amazonaws.com/'+package['Filename'],
                  'version': package['Version'], 'sha256': package['SHA256'], 'bytes': int(package['Size']),
                  'archive': 'deb', 'executable': 'usr/local/bin/ngrok'}}}
    with urllib.request.urlopen('https://pypi.org/pypi/regex/2026.9.29/json', timeout=25) as source:
        regex_release = json.load(source)
    wheels = {}
    for item in regex_release['urls']:
        name = item['filename']
        for minor in (11, 12, 13, 14):
            tag = 'cp3'+str(minor)
            if '-'+tag+'-'+tag+'-' not in name:
                continue
            if 'manylinux2014_x86_64' in name:
                target = 'linux-'+tag
            elif name.endswith('win_amd64.whl'):
                target = 'win32-'+tag
            else:
                continue
            wheels[target] = {'url': item['url'], 'sha256': item['digests']['sha256'],
                              'bytes': item['size'], 'filename': name}
    lock['python_wheels'] = {'regex': {'version': '2026.9.29', 'wheels': wheels}}
    validate_lock(lock, ['ngrok', 'ollama'])
    Path(output).write_text(json.dumps(lock, indent=2))
    return lock


def install_regex(lock_path, scratch, deadline=None):
    """Load one pinned wheel in private scratch, without pip/system writes."""
    lock = json.loads(Path(lock_path).read_text())
    if lock.get('status') != 'pinned':
        raise ValueError('pinned runtime lock required')
    package = lock.get('python_wheels', {}).get('regex', {})
    if package.get('version') != '2026.9.29' or platform.machine().lower() not in {'amd64', 'x86_64'}:
        raise ValueError('unsupported pinned tokenizer dependency runtime')
    tag = sys.platform+'-cp'+str(sys.version_info.major)+str(sys.version_info.minor)
    item = package.get('wheels', {}).get(tag)
    if not item or getattr(sys, '_is_gil_enabled', lambda: True)() is False:
        raise ValueError('supported CPython wheel required')
    parsed = urllib.parse.urlparse(item.get('url', ''))
    if (parsed.scheme != 'https' or parsed.hostname != 'files.pythonhosted.org' or parsed.query
            or not re.fullmatch(r'[a-f0-9]{64}', item.get('sha256', ''))
            or not isinstance(item.get('bytes'), int) or not 0 < item['bytes'] <= 5*1024*1024):
        raise ValueError('invalid pinned Python wheel')
    remaining = deadline-time.monotonic() if deadline else 30
    if remaining <= 0:
        raise ValueError('tokenizer setup deadline exceeded')
    # Redirects are disabled; official wheel URLs are immutable artifact paths.
    opener = urllib.request.build_opener(NoRedirect())
    with opener.open(item['url'], timeout=min(30, remaining)) as source:
        data = source.read(item['bytes']+1)
    if len(data) != item['bytes'] or hashlib.sha256(data).hexdigest() != item['sha256']:
        raise ValueError('Python wheel size/digest mismatch')
    root = (Path(scratch) / ('regex-'+package['version']+'-'+tag)).resolve()
    root.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(data)) as source:
        total = 0
        for member in source.infolist():
            target = (root/member.filename).resolve()
            total += member.file_size
            if root not in target.parents or total > 20*1024*1024 or (member.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError('unsafe Python wheel member')
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with source.open(member) as incoming, target.open('wb') as output:
                    shutil.copyfileobj(incoming, output)
    sys.path.insert(0, str(root))
    return root


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError('Python wheel redirect rejected')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['capture-lock', 'regex-install'])
    parser.add_argument('--out')
    parser.add_argument('--lock', default='runtime-download-lock.json')
    parser.add_argument('--scratch')
    args = parser.parse_args()
    try:
        if args.command == 'capture-lock':
            if not args.out:
                parser.error('--out required')
            capture_lock(args.out)
        else:
            if not args.scratch:
                parser.error('--scratch required')
            install_regex(args.lock, args.scratch)
    except Exception:
        raise SystemExit('official runtime metadata capture failed') from None
