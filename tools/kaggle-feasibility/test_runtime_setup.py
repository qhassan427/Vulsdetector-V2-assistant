import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
import sys
import subprocess
import time
from runtime_setup import extract_archive, install_runtime, validate_lock, run_bounded


class RuntimeSetupTests(unittest.TestCase):
    def test_zstd_fallback_decompresses_small_frame(self):
        import ctypes.util
        import runtime_setup
        if not ctypes.util.find_library('zstd'):
            self.skipTest('system libzstd is unavailable on this host; covered by Kaggle CPU probe')
        with tempfile.TemporaryDirectory() as directory:
            incoming, outgoing = Path(directory)/'input.zst', Path(directory)/'output'
            payload = b'locked archive probe'
            incoming.write_bytes(b'\x28\xb5\x2f\xfd\x20' + bytes([len(payload)])
                                 + ((len(payload)<<3)|1).to_bytes(3,'little') + payload)
            runtime_setup.decompress_zstd(incoming, outgoing, time.monotonic()+5)
            self.assertEqual(outgoing.read_bytes(), payload)
            with self.assertRaises(ValueError):
                runtime_setup.decompress_zstd(incoming, outgoing, time.monotonic()-1)
            incoming.write_bytes(incoming.read_bytes()[:-1])
            with self.assertRaises(ValueError):
                runtime_setup.decompress_zstd(incoming, outgoing, time.monotonic()+5)
            import ctypes as c
            lib = c.CDLL(ctypes.util.find_library('zstd'))
            lib.ZSTD_compress.argtypes = [c.c_void_p,c.c_size_t,c.c_void_p,c.c_size_t,c.c_int]
            lib.ZSTD_compress.restype = c.c_size_t
            payload = b'large compressed archive probe' * 100000
            encoded = c.create_string_buffer(len(payload)+65536)
            length = lib.ZSTD_compress(encoded,len(encoded),payload,len(payload),3)
            self.assertLess(length, len(encoded))
            incoming.write_bytes(encoded.raw[:length])
            runtime_setup.decompress_zstd(incoming, outgoing, time.monotonic()+5)
            self.assertEqual(outgoing.read_bytes(), payload)
            # Exercise input chunk boundaries inside a larger compressed frame.
            import random
            payload = random.Random(17).randbytes(2_500_000)
            encoded = c.create_string_buffer(len(payload)+65536)
            length = lib.ZSTD_compress(encoded,len(encoded),payload,len(payload),3)
            incoming.write_bytes(encoded.raw[:length])
            runtime_setup.decompress_zstd(incoming, outgoing, time.monotonic()+5)
            self.assertEqual(outgoing.read_bytes(), payload)
            incoming.write_bytes(b'invalid')
            with self.assertRaises(ValueError):
                runtime_setup.decompress_zstd(incoming, outgoing, time.monotonic()+5)

    def test_owned_runtime_utility_timeout_is_bounded(self):
        began = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            run_bounded([sys.executable, '-c', 'import time; time.sleep(60)'], 0.05)
        self.assertLess(time.monotonic()-began, 3)
    def test_unpinned_and_nonofficial_rejected(self):
        with self.assertRaises(ValueError):
            validate_lock({'status': 'unavailable'}, ['ngrok'])
        with self.assertRaises(ValueError):
            validate_lock({'status': 'pinned', 'artifacts': {'ngrok': {'url': 'https://evil.invalid/a'}}}, ['ngrok'])

    def test_archive_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / 'bad.tar'
            with tarfile.open(archive, 'w') as output:
                member = tarfile.TarInfo('../escape'); member.size = 1
                output.addfile(member, io.BytesIO(b'x'))
            with self.assertRaises(ValueError):
                extract_archive(archive, Path(temp) / 'root')

    def test_digest_mismatch_never_executes(self):
        with tempfile.TemporaryDirectory() as temp:
            lock = Path(temp) / 'lock.json'
            lock.write_text(json.dumps({'status': 'pinned', 'artifacts': {'ngrok': {
                'url': 'https://bin.ngrok.com/test', 'sha256': '0'*64, 'bytes': 1,
                'version': '3.1.0', 'archive': 'raw', 'executable': 'ngrok'}}}))
            with self.assertRaises(ValueError):
                install_runtime(lock, Path(temp) / 'scratch', ['ngrok'], fetch=lambda _: io.BytesIO(b'x'))
            self.assertFalse((Path(temp) / 'scratch/ngrok-3.1.0/ngrok').exists())


if __name__ == '__main__':
    unittest.main()
