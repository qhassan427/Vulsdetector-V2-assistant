import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from harness import manifest_pin
from service import MODEL
import supervisor


class ModelCacheTests(unittest.TestCase):
    def fixture(self, root):
        source = root / 'input' / 'models'
        manifest = source / supervisor.MODEL_MANIFEST
        manifest.parent.mkdir(parents=True)
        (source / 'blobs').mkdir()
        layers = []
        for content, media in ((b'config', 'config'), (b'GGUF-test-model', 'application/vnd.ollama.image.model')):
            digest = 'sha256:' + hashlib.sha256(content).hexdigest()
            (source / 'blobs' / digest.replace(':', '-')).write_bytes(content)
            layers.append(dict(digest=digest, size=len(content), mediaType=media))
        raw = json.dumps(dict(config=layers[0], layers=layers[1:])).encode()
        manifest.write_bytes(raw)
        lock = manifest_pin(dict(name=MODEL, digest='sha256:' + hashlib.sha256(raw).hexdigest(),
                                 registry_manifest=json.loads(raw)), MODEL, sum(x['size'] for x in layers))
        lock['status'] = 'pinned'
        return source, lock

    def test_readonly_input_reuses_blobs_without_copying(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, lock = self.fixture(root)
            dest = root / 'scratch'
            # Windows requires elevated symlink privileges. Exercise the same
            # no-copy layout with hardlinks locally; Kaggle uses real symlinks.
            if os.name == 'nt':
                with patch.object(Path, 'symlink_to', lambda target, incoming: os.link(incoming, target)):
                    blob = supervisor.stage_cached_model(source, dest, lock, time.monotonic()+10)
                self.assertTrue(blob.samefile(source / 'blobs' / blob.name))
            else:
                blob = supervisor.stage_cached_model(source, dest, lock, time.monotonic()+10)
                self.assertTrue(blob.is_symlink())
            self.assertEqual(blob.read_bytes(), b'GGUF-test-model')
            self.assertFalse((dest / supervisor.MODEL_MANIFEST).is_symlink())
            self.assertEqual(supervisor.verify_download(dest, lock).read_bytes(), blob.read_bytes())

    def test_corruption_and_expired_deadline_rejected_before_staging(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, lock = self.fixture(root)
            with self.assertRaisesRegex(ValueError, 'budget'):
                supervisor.stage_cached_model(source, root / 'scratch', lock, time.monotonic()-1)
            model = next(path for path in (source / 'blobs').iterdir() if path.read_bytes().startswith(b'GGUF'))
            model.write_bytes(b'GGUF-test-MODEL')
            with self.assertRaisesRegex(ValueError, 'digest'):
                supervisor.stage_cached_model(source, root / 'scratch', lock, time.monotonic()+10)
            self.assertFalse((root / 'scratch').exists())

    def test_manifest_change_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, lock = self.fixture(root)
            with (source / supervisor.MODEL_MANIFEST).open('ab') as output:
                output.write(b' ')
            with self.assertRaisesRegex(ValueError, 'frozen'):
                supervisor.stage_cached_model(source, root / 'scratch', lock, time.monotonic()+10)


if __name__ == '__main__':
    unittest.main()
