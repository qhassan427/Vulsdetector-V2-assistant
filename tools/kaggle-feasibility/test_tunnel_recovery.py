import unittest
from tunnel_recovery import classify, TunnelRecovery, DELAYS


class TunnelRecoveryTests(unittest.TestCase):
    def test_fatal_and_transient_classifications(self):
        self.assertEqual(classify('ERR_NGROK_334 secret-domain already online'), 'domain_occupied')
        self.assertEqual(classify('invalid authtoken SECRET'), 'authentication')
        self.assertEqual(classify('quota exceeded PRIVATE'), 'quota')
        self.assertEqual(classify('connection reset PRIVATE'), 'transient')
        self.assertEqual(classify('ERR_NGROK_9999 PRIVATE'), 'unknown_fatal')
        self.assertEqual(classify('{"lvl": "error", "msg": "unrecognized failure"}'), 'unknown_fatal')
        self.assertIsNone(classify('info started tunnel https://private.domain'))

    def test_exact_backoff_and60s_bound_with_fake_clock(self):
        now = [0]
        sleeps = []
        def sleep(seconds):
            now[0] += seconds
            if seconds >= 1:
                sleeps.append(seconds)
        recovery = TunnelRecovery(None, '', '', {}, None, {}, clock=lambda: now[0], sleep=sleep)
        recovery.start_child = lambda: None
        recovery.reachable = lambda **_: False
        self.assertFalse(recovery.recover())
        self.assertEqual(sleeps, list(DELAYS))
        self.assertLessEqual(now[0], 60)


if __name__ == '__main__':
    unittest.main()
