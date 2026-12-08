import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import benchmark


class BenchmarkTests(unittest.TestCase):
    def test_nine_calls_preserve_rejection_without_prompts(self):
        digest = 'sha256:'+'a'*64
        cases = {key: {'model': benchmark.MODEL, 'messages': [{'role': 'user', 'content': 'PRIVATE_PROMPT'}]}
                 for key in ('cpp-bounds-repair', 'cpp-safe-loop-fp', 'cpp-long-context')}
        def call(base, token, path, payload=None):
            if path == '/health':
                return 200, {'model': benchmark.MODEL, 'dummy': False, 'manifest_digest': digest, 'session_id': 'test'}
            return 422, {'error': 'context_overflow'}
        original = Path.read_text
        def read(path, *args, **kwargs):
            if path.name == 'model-lock.json':
                return json.dumps({'status': 'pinned', 'manifest_digest': digest})
            return original(path, *args, **kwargs)
        with patch.object(Path, 'read_text', read):
            result = benchmark.collect('http://local', 'SECRET', {'explainer_prompt_version': 2, 'cases': cases}, call)
        self.assertEqual(len(result['samples']), 9)
        self.assertTrue(all(sample['http_status'] == 422 for sample in result['samples']))
        serialized = json.dumps(result)
        self.assertNotIn('PRIVATE_PROMPT', serialized)
        self.assertNotIn('SECRET', serialized)

    def test_hygiene_reports_only_counts(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp)/'output').write_text('secret marker')
            result = benchmark.output_hygiene(temp, ['secret'], ['marker'])
            self.assertEqual(result['saved_secret_match_count'], 1)
            self.assertEqual(result['saved_prompt_marker_match_count'], 1)


if __name__ == '__main__':
    unittest.main()
