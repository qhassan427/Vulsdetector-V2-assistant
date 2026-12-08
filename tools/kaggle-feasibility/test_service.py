import json
import http.client
import threading
import time
import unittest
import urllib.error
import urllib.request

from service import MODEL, MAX_BODY, Service


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.service = Service('test-secret', port=0, upstream=self.upstream)
        self.thread = threading.Thread(target=self.service.serve, daemon=True)
        self.thread.start()
        self.base = 'http://127.0.0.1:%d' % self.service.server.server_port

    def tearDown(self):
        self.service.stop()
        self.thread.join(3)

    def upstream(self, payload):
        self.calls.append(payload)
        return {'model': MODEL, 'message': {'role': 'assistant', 'content': 'ok'}, 'done': True}

    def request(self, path='/api/chat', payload=None, token='test-secret', raw=None):
        data = raw if raw is not None else (json.dumps(payload).encode() if payload is not None else None)
        req = urllib.request.Request(self.base + path, data=data, headers={'Authorization': 'Bearer '+token,
                                     'X-VulsDetector-Session': self.service.session_id})
        try:
            with urllib.request.urlopen(req, timeout=3) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            with error:
                return error.code, json.load(error)

    def valid(self):
        return {'model': MODEL, 'messages': [{'role': 'user', 'content': 'hello'}], 'stream': False}

    def test_auth_and_health(self):
        self.assertEqual(self.request('/health', token='wrong')[0], 401)
        status, health = self.request('/health')
        self.assertEqual(status, 200)
        self.assertEqual(health['model'], MODEL)
        self.assertTrue(health['service_version'])
        self.assertTrue(health['session_id'])

    def test_proxy_and_fixed_options(self):
        status, result = self.request(payload=self.valid())
        self.assertEqual(status, 200)
        self.assertEqual(result['message']['content'], 'ok')
        self.assertEqual(self.calls[0]['options']['num_ctx'], 4096)
        self.assertEqual(self.calls[0]['options']['num_predict'], 1000)
        self.assertFalse(self.calls[0]['think'])

    def test_reject_wrong_model_body_context_and_invalid_json(self):
        payload = self.valid(); payload['model'] = 'other'
        self.assertEqual(self.request(payload=payload)[0], 400)
        connection = http.client.HTTPConnection('127.0.0.1', self.service.server.server_port)
        connection.putrequest('POST', '/api/chat')
        connection.putheader('Authorization', 'Bearer test-secret')
        connection.putheader('Content-Length', str(MAX_BODY+1))
        connection.endheaders()
        response = connection.getresponse()
        self.assertEqual(response.status, 413)
        response.read()
        connection.close()
        payload = self.valid(); payload['messages'][0]['content'] = 'x'*9000
        self.assertEqual(self.request(payload=payload)[0], 422)
        self.assertEqual(self.request(raw=b'{')[0], 400)
        self.assertEqual(self.calls, [])

    def test_busy_and_draining(self):
        self.service.lock.acquire()
        try:
            self.assertEqual(self.request(payload=self.valid())[0], 409)
        finally:
            self.service.lock.release()
        self.service.draining.set()
        self.assertEqual(self.request(payload=self.valid())[0], 503)

    def test_reject_options_and_stream_override(self):
        for change in ({'stream': True}, {'options': {'num_ctx': 99999}}, {'messages': [{'role':'user','content': [], 'images':['x']}]}):
            payload = self.valid(); payload.update(change)
            self.assertEqual(self.request(payload=payload)[0], 400)

    def test_watchdog_idle_and_max_deadline(self):
        for field in ('idle_seconds', 'max_seconds'):
            with self.subTest(field=field):
                service = Service('test-secret', port=0, **{field: 0.1})
                thread = threading.Thread(target=service.serve, daemon=True)
                thread.start()
                self.assertTrue(service.closed.wait(2))
                thread.join(2)
                self.assertFalse(thread.is_alive())

    def test_shutdown_invokes_owner_cleanup_once(self):
        cleaned = []
        self.service.on_shutdown = lambda: cleaned.append(True)
        self.service.stop()
        self.service.stop()
        self.assertEqual(cleaned, [True])

    def test_shutdown_authenticated(self):
        self.assertEqual(self.request('/shutdown', payload={}, token='bad')[0], 401)
        self.assertEqual(self.request('/shutdown', payload={})[0], 202)
        self.assertTrue(self.service.closed.wait(2))

    def test_shutdown_rejects_changed_session(self):
        request = urllib.request.Request(self.base+'/shutdown', data=b'{}', headers={
                   'Authorization': 'Bearer test-secret', 'X-VulsDetector-Session': 'other'})
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=2)
        self.assertEqual(caught.exception.code, 409)
        caught.exception.close()
        self.assertFalse(self.service.draining.is_set())

    def test_health_metadata_cannot_override_identity(self):
        with self.assertRaises(ValueError):
            Service('token', port=0, health_metadata={'model': 'other'})

    def test_pinned_content_token_counter_replaces_byte_upper_bound(self):
        payload = self.valid()
        payload['messages'][0]['content'] = 'public code '*500
        with self.assertRaises(OverflowError):
            Service.validate(payload)
        admitted = Service.validate(payload, lambda messages: 1500)
        self.assertEqual(admitted['messages'], payload['messages'])
        with self.assertRaises(OverflowError):
            Service.validate(payload, lambda messages: 2100)
        with self.assertRaises(ValueError):
            Service.validate(payload, lambda messages: -1)

    def test_lower_output_cap_supports_triage_without_relaxing_context_reserve(self):
        payload = self.valid()
        payload['options'] = {'num_predict': 250}
        self.assertEqual(Service.validate(payload)['options']['num_predict'], 250)
        for value in (True, 0, 1001, 250.5):
            payload['options']['num_predict'] = value
            with self.assertRaises(ValueError):
                Service.validate(payload)

    def test_hanging_upstream_drain_is_bounded(self):
        self.service.drain_seconds = 0.1
        self.service.lock.acquire()
        try:
            began = time.monotonic()
            self.service.stop()
            self.assertLess(time.monotonic()-began, 1)
            self.assertTrue(self.service.draining.is_set())
            self.assertTrue(self.service.closed.is_set())
        finally:
            self.service.lock.release()

    def test_real_overlap_rejected_and_drain_waits(self):
        entered, release = threading.Event(), threading.Event()
        def delayed(payload):
            entered.set()
            release.wait(3)
            return {'done': True}
        self.service.upstream = delayed
        caller = threading.Thread(target=lambda: self.request(payload=self.valid()))
        caller.start()
        self.assertTrue(entered.wait(2))
        self.assertEqual(self.request(payload=self.valid())[0], 409)
        stopper = threading.Thread(target=self.service.stop)
        stopper.start()
        self.assertTrue(self.service.draining.wait(2))
        self.assertTrue(stopper.is_alive())
        release.set()
        caller.join(2)
        stopper.join(2)
        self.assertFalse(stopper.is_alive())


if __name__ == '__main__':
    unittest.main()
