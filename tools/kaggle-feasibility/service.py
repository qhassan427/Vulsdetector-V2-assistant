"""Authenticated, single-generation Ollama proxy for controlled feasibility runs.

Context admission counts serialized prompt UTF-8 bytes as tokens plus template
headroom. This deliberately over-rejects; it is not a tokenizer proof. Only text
messages are accepted. Deployment-grade TLS, rate limits and process supervision
must be provided externally. No requests, prompts or credentials are logged.
The CLI owns only its HTTP listener. Notebook supervisors must pass on_shutdown
to stop their owned Ollama/tunnel children; unrelated processes are never killed.
Listener shutdown drains for at most 20 seconds; daemon request threads may
outlive it if an injected upstream ignores cancellation. Owner cleanup must stop
the owned Ollama process to cancel generation, and must itself remain bounded.
"""
import argparse
import hmac
import json
import os
import signal
import threading
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODEL = 'qwen3.8:27b-q4_K_M'
VERSION = '1.0.0'
MAX_BODY = 256 * 1024
CONTEXT = 4096
OUTPUT = 1000
HEADROOM = 1024


class Service:
    def __init__(self, token, host='127.0.0.1', port=8787, upstream=None,
                 idle_seconds=900, max_seconds=7200, upstream_timeout=120,
                 on_shutdown=None, drain_seconds=20, health_metadata=None, context_counter=None,
                 context_headroom=HEADROOM):
        if not token:
            raise ValueError('KAGGLE_SERVICE_TOKEN must be set')
        if idle_seconds <= 0 or max_seconds <= 0 or not 0 < upstream_timeout <= 120 or not 0 <= drain_seconds <= 20:
            raise ValueError('timeouts must be positive')
        self.token = token
        self.session_id = str(uuid.uuid4())
        self.lock = threading.Lock()
        self.draining = threading.Event()
        self.closed = threading.Event()
        self.stop_lock = threading.Lock()
        self.started = self.last_activity = time.monotonic()
        self.idle_seconds, self.max_seconds = idle_seconds, max_seconds
        self.upstream_timeout = upstream_timeout
        self.drain_seconds = drain_seconds
        self.upstream = upstream or self._ollama
        self.on_shutdown = on_shutdown
        self.context_counter = context_counter
        if context_headroom not in {0, HEADROOM} or context_headroom == 0 and context_counter is None:
            raise ValueError('zero reserve requires a pinned full-render token counter')
        self.context_headroom = context_headroom
        self.health_metadata = dict(health_metadata or {})
        if set(self.health_metadata) - {'dummy', 'manifest_digest', 'gpu_names', 'ready', 'kernel_id',
                'gpu_model', 'gpu_count', 'loaded_model_size_bytes', 'loaded_model_vram_bytes',
                'renderer_id', 'tokenizer_template_sha256'}:
            raise ValueError('unsupported health metadata field')
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def setup(self):
                super().setup()
                self.connection.settimeout(15)

            def reply(self, status, value):
                body = json.dumps(value).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(body)

            def authorized(self):
                supplied = self.headers.get('Authorization', '')
                if not hmac.compare_digest(supplied.encode(), ('Bearer '+owner.token).encode()):
                    self.discard_small_body()
                    self.reply(401, {'error': 'unauthorized'})
                    return False
                return True

            def discard_small_body(self):
                try:
                    length = int(self.headers.get('Content-Length', '0'))
                    if 0 < length <= MAX_BODY:
                        self.rfile.read(length)
                except (ValueError, OSError):
                    pass

            def do_GET(self):
                if not self.authorized():
                    return
                if self.path != '/health':
                    return self.reply(404, {'error': 'not_found'})
                self.reply(200, {'service_version': VERSION, 'model': MODEL,
                                'session_id': owner.session_id,
                                'draining': owner.draining.is_set(),
                                'busy': owner.lock.locked(), 'context_tokens': CONTEXT,
                                'output_tokens': OUTPUT, 'thinking': False,
                                'output_token_cap': OUTPUT, 'thinking_enabled': False,
                                'request_body_limit_bytes': MAX_BODY,
                                'context_admission': ('pinned_gguf_full_raw_render_no_truncation'
                                     if owner.context_headroom == 0 else 'conservative_utf8_bytes_no_truncation'),
                                **owner.health_metadata})

            def do_POST(self):
                if not self.authorized():
                    return
                if self.path == '/shutdown':
                    self.discard_small_body()
                    if self.headers.get('X-VulsDetector-Session') != owner.session_id:
                        return self.reply(409, {'error': 'session_changed'})
                    self.reply(202, {'status': 'shutdown_accepted'})
                    threading.Thread(target=owner.stop, daemon=True).start()
                    return
                if self.path == '/heartbeat':
                    self.discard_small_body()
                    bound = self.headers.get('X-VulsDetector-Session')
                    if bound is not None and bound != owner.session_id:
                        return self.reply(409, {'error': 'session_changed'})
                    if owner.draining.is_set():
                        return self.reply(503, {'error': 'draining'})
                    owner.last_activity = time.monotonic()
                    return self.reply(200, {'status': 'alive', 'session_id': owner.session_id})
                if self.path != '/api/chat':
                    return self.reply(404, {'error': 'not_found'})
                if owner.draining.is_set():
                    return self.reply(503, {'error': 'draining'})
                if self.headers.get('Transfer-Encoding'):
                    return self.reply(400, {'error': 'chunked_body_not_supported'})
                try:
                    length = int(self.headers.get('Content-Length', '-1'))
                except ValueError:
                    length = -1
                if length > MAX_BODY:
                    return self.reply(413, {'error': 'body_too_large'})
                if length < 1:
                    return self.reply(400, {'error': 'invalid_content_length'})
                try:
                    payload = json.loads(self.rfile.read(length))
                    admitted = owner.validate(payload, owner.context_counter, owner.context_headroom)
                except OverflowError:
                    return self.reply(422, {'error': 'context_overflow', 'context_limit': CONTEXT,
                                           'policy': ('pinned_gguf_full_raw_render_no_truncation'
                                             if owner.context_headroom == 0 else 'conservative_utf8_bytes_no_truncation')})
                except (ValueError, TypeError, UnicodeError):
                    return self.reply(400, {'error': 'invalid_request'})
                if not owner.lock.acquire(blocking=False):
                    return self.reply(409, {'error': 'generation_in_progress'})
                try:
                    if owner.draining.is_set():
                        return self.reply(503, {'error': 'draining'})
                    owner.last_activity = time.monotonic()
                    result = owner.upstream(admitted)
                    self.reply(200, result)
                except Exception:
                    self.reply(502, {'error': 'upstream_failure'})
                finally:
                    owner.last_activity = time.monotonic()
                    owner.lock.release()

        self.server = ThreadingHTTPServer((host, port), Handler)
        self.server.daemon_threads = True

    @staticmethod
    def validate(payload, context_counter=None, context_headroom=HEADROOM):
        if not isinstance(payload, dict) or payload.get('model') != MODEL:
            raise ValueError('wrong model')
        if set(payload) - {'model', 'messages', 'stream', 'format', 'options', 'keep_alive', 'think'}:
            raise ValueError('unsupported fields')
        if payload.get('stream', False) is not False:
            raise ValueError('streaming disabled')
        if payload.get('think', False) is not False:
            raise ValueError('thinking disabled')
        options = payload.get('options', {})
        if not isinstance(options, dict) or set(options) - {'temperature', 'num_predict', 'num_ctx'}:
            raise ValueError('unsupported options')
        prediction = options.get('num_predict', OUTPUT)
        context = options.get('num_ctx', CONTEXT)
        if (isinstance(context, bool) or context != CONTEXT or isinstance(prediction, bool)
                or not isinstance(prediction, int) or not 1 <= prediction <= OUTPUT):
            raise ValueError('fixed token limits')
        temperature = options.get('temperature', 0)
        if isinstance(temperature, bool) or not isinstance(temperature, (int, float)) or not 0 <= temperature <= 2:
            raise ValueError('invalid temperature')
        messages = payload.get('messages')
        if not isinstance(messages, list) or not messages or len(messages) > 8:
            raise ValueError('missing messages')
        for message in messages:
            if (not isinstance(message, dict) or set(message) != {'role', 'content'}
                    or message['role'] not in {'system', 'user', 'assistant'}
                    or not isinstance(message['content'], str)):
                raise ValueError('text messages only')
        estimate = (context_counter(messages) if context_counter is not None
                    else len(json.dumps(messages, ensure_ascii=False).encode('utf-8')))
        if isinstance(estimate, bool) or not isinstance(estimate, int) or estimate < 0:
            raise ValueError('invalid pinned tokenizer result')
        if estimate + context_headroom + OUTPUT > CONTEXT:
            raise OverflowError('context overflow')
        result = {'model': MODEL, 'messages': messages, 'stream': False, 'think': False,
                  'options': {'num_ctx': CONTEXT, 'num_predict': prediction, 'temperature': temperature}}
        if 'format' in payload:
            if payload['format'] != 'json':
                raise ValueError('only JSON format supported')
            result['format'] = 'json'
        return result

    def _ollama(self, payload):
        request = urllib.request.Request('http://127.0.0.1:11434/api/chat',
                                         data=json.dumps(payload).encode(),
                                         headers={'Content-Type': 'application/json'})
        with urllib.request.urlopen(request, timeout=self.upstream_timeout) as response:
            return json.load(response)

    def watchdog(self):
        while not self.closed.wait(0.25):
            now = time.monotonic()
            if now-self.started >= self.max_seconds or (
                    not self.lock.locked() and now-self.last_activity >= self.idle_seconds):
                self.stop()
                return

    def stop(self):
        self.draining.set()
        with self.stop_lock:
            if self.closed.is_set():
                return
            self.closed.set()
        # The callback is the owner supervisor's cleanup boundary. Run it before
        # draining so terminating an owned upstream can unblock active requests.
        try:
            if self.on_shutdown:
                self.on_shutdown()
        finally:
            self.server.shutdown()
            # Request workers are daemon threads; do not let a stuck upstream
            # postpone the supervisor's final process cleanup indefinitely.
            if self.lock.acquire(timeout=self.drain_seconds):
                self.lock.release()
            self.server.server_close()

    def serve(self):
        threading.Thread(target=self.watchdog, daemon=True).start()
        self.server.serve_forever(poll_interval=0.1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8787)
    parser.add_argument('--idle-seconds', type=float, default=900)
    parser.add_argument('--max-seconds', type=float, default=7200)
    parser.add_argument('--dummy', action='store_true', help='CPU-only mock response; no Ollama calls')
    args = parser.parse_args()
    service = Service(os.environ.get('KAGGLE_SERVICE_TOKEN', ''), port=args.port,
                      idle_seconds=args.idle_seconds, max_seconds=args.max_seconds,
                      upstream=(lambda _: {'model': MODEL, 'message': {'role': 'assistant',
                                  'content': 'dummy response'}, 'done': True, 'dummy': True})
                                  if args.dummy else None,
                      health_metadata={'dummy': args.dummy, 'ready': args.dummy,
                                       'manifest_digest': None})
    def shutdown(*_):
        threading.Thread(target=service.stop, daemon=True).start()
    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)
    service.serve()


if __name__ == '__main__':
    main()
