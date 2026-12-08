"""One owned ngrok endpoint with fail-closed bounded transient recovery.

Raw agent lines exist only momentarily in memory. Persist classifications only.
Unknown provider errors, auth/quota and occupied domains stop the session.
"""
import json
import queue
import re
import subprocess
import threading
import time
import urllib.request

DELAYS = (1, 2, 4, 8, 10)


def classify(line):
    text = line.lower()
    try:
        level = json.loads(line).get('lvl', '').lower()
    except (ValueError, AttributeError):
        level = ''
    codes = re.findall(r'err_ngrok_\d+', text)
    if 'err_ngrok_334' in codes or 'already online' in text:
        return 'domain_occupied'
    if any(word in text for word in ('authtoken', 'authentication failed', 'invalid token', 'unauthorized')):
        return 'authentication'
    if any(word in text for word in ('quota', 'limit exceeded', 'too many', 'billing', 'rate limit')):
        return 'quota'
    if any(word in text for word in ('timeout', 'timed out', 'connection reset', 'connection refused',
                                     'network is unreachable', 'temporary failure', 'reconnecting', 'session closed')):
        return 'transient'
    if codes or level in {'eror', 'error', 'fatal', 'crit'} or 'lvl=eror' in text:
        return 'unknown_fatal'
    return None


class TunnelRecovery:
    def __init__(self, owned, executable, domain, env, service, metrics,
                 clock=time.monotonic, sleep=time.sleep):
        self.owned, self.executable, self.domain, self.env = owned, executable, domain, env
        self.service, self.metrics = service, metrics
        self.clock, self.sleep = clock, sleep
        self.errors = queue.Queue(maxsize=32)
        self.child = None
        self.stopped = threading.Event()

    def start_child(self):
        self.child = self.owned.start([self.executable, 'http', 'http://127.0.0.1:8787',
                                      '--url=https://'+self.domain, '--inspect=false',
                                      '--pooling-enabled=false', '--log=stdout', '--log-format=json'],
                                     self.env, capture=True)
        child = self.child
        def read():
            try:
                while not self.stopped.is_set():
                    line = child.stdout.readline(16384)
                    if not line:
                        break
                    category = classify(line.decode('utf-8', 'replace'))
                    if category:
                        try:
                            self.errors.put_nowait(category)
                        except queue.Full:
                            pass
            finally:
                child.stdout.close()
        threading.Thread(target=read, daemon=True).start()

    def reachable(self, timeout=2):
        request = urllib.request.Request('https://'+self.domain+'/health', headers={
                    'Authorization': 'Bearer '+self.service.token, 'ngrok-skip-browser-warning': 'true'})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                result = json.load(response)
                return result.get('session_id') == self.service.session_id and not result.get('draining')
        except Exception:
            return False

    def recover(self):
        began = self.clock()
        for delay in DELAYS:
            if self.stopped.is_set() or self.clock()-began+delay >= 60:
                return False
            self.sleep(delay)
            if self.child:
                self.owned.stop_child(self.child)
            while not self.errors.empty():
                try:
                    category = self.errors.get_nowait()
                    if category != 'transient':
                        self.metrics.setdefault('tunnel_error_categories', []).append(category)
                        return False
                except queue.Empty:
                    break
            self.start_child()
            attempt_deadline = min(began+60, self.clock()+3)
            while self.clock() < attempt_deadline and not self.stopped.is_set():
                try:
                    category = self.errors.get_nowait()
                    self.metrics.setdefault('tunnel_error_categories', []).append(category)
                    if category != 'transient':
                        return False
                except queue.Empty:
                    pass
                if self.reachable(timeout=max(0.01, min(2, attempt_deadline-self.clock()))):
                    self.metrics['tunnel_recovery_seconds'] = self.clock()-began
                    return True
                self.sleep(min(0.25, max(0, attempt_deadline-self.clock())))
        return False

    def monitor(self):
        try:
            self.start_child()
        except Exception:
            self.metrics.setdefault('tunnel_error_categories', []).append('agent_start_failed')
            self.metrics['tunnel_failed'] = True
            self.service.stop()
            return
        while not self.stopped.wait(0.25) and not self.service.closed.is_set():
            try:
                category = self.errors.get_nowait()
            except queue.Empty:
                if self.child.poll() is None:
                    continue
                category = 'unknown_fatal'
            self.metrics.setdefault('tunnel_error_categories', []).append(category)
            try:
                recovered = category == 'transient' and self.recover()
            except Exception:
                recovered = False
                self.metrics.setdefault('tunnel_error_categories', []).append('agent_recovery_failed')
            if not recovered:
                self.metrics['tunnel_failed'] = True
                self.service.stop()
                return

    def stop(self):
        self.stopped.set()
