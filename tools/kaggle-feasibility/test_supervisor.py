import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from supervisor import OwnedProcesses, check_scratch, validate_gpu_names
from build_notebook import build
from harness import launch_preflight
from unittest.mock import Mock, patch
from supervisor import warm_model


class SupervisorTests(unittest.TestCase):
    def test_warmup_uses_remaining_startup_budget_then_restores_request_limit(self):
        backend = Mock(timeout=120)
        with patch('supervisor.time.monotonic', return_value=280):
            warm_model(backend, {'messages': []}, 600)
        backend.assert_called_once_with({'messages': []})
        self.assertEqual(backend.timeout, 120)

    def test_warmup_restores_timeout_after_failure(self):
        backend = Mock(timeout=120)
        def fail(payload):
            self.assertEqual(backend.timeout, 320)
            raise TimeoutError()
        backend.side_effect = fail
        with patch('supervisor.time.monotonic', return_value=280):
            with self.assertRaises(TimeoutError):
                warm_model(backend, {}, 600)
        self.assertEqual(backend.timeout, 120)

    def test_expired_startup_does_not_start_warmup(self):
        backend = Mock(timeout=120)
        with patch('supervisor.time.monotonic', return_value=601):
            with self.assertRaises(TimeoutError):
                warm_model(backend, {}, 600)
        backend.assert_not_called()

    def test_requires_exactly_two_t4_devices(self):
        validate_gpu_names(['Tesla T4', 'Tesla T4'])
        for names in (['Tesla T4'], ['Tesla T4', 'NVIDIA T400'], ['NVIDIA L4', 'NVIDIA L4']):
            with self.assertRaises(ValueError):
                validate_gpu_names(names)
    def test_owned_child_cleanup(self):
        owned = OwnedProcesses()
        child = owned.start([sys.executable, '-c', 'import time; time.sleep(60)'])
        owned.cleanup()
        self.assertIsNotNone(child.poll())
        owned.cleanup()

    def test_working_models_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            with self.assertRaises(ValueError):
                check_scratch(work / 'models', work)

    def test_bundle_safe_cpu_default_and_exact_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'entry.py'
            build(output)
            namespace = {'__name__': 'bundle_test'}
            exec(compile(output.read_text(), str(output), 'exec'), namespace)
            self.assertFalse(namespace['GPU'])
            namespace['configure']({'gpu': True, 'domain': 'assigned.example', 'kernel_id': 'owner/name',
                        'preflight': {'policy_decision': 'allow', 'private_token': 'SECRET'},
                        'runtime_lock': {'status': 'pinned'}})
            self.assertTrue(namespace['GPU'])
            self.assertEqual(namespace['DOMAIN'], 'assigned.example')
            self.assertNotIn('SECRET', namespace['FILES']['preflight.json'])
            root = namespace['prepare'](Path(temp) / 'scratch')
            self.assertEqual((root / 'service.py').read_text(),
                             Path(__file__).with_name('service.py').read_text())
            self.assertFalse(launch_preflight({'policy_decision': 'allow',
                            'policy_reviewed': 'true'})['launch_authorized'])


if __name__ == '__main__':
    unittest.main()
