"""One-time authenticated localhost tunnel test; no Kaggle/model launch."""
import json
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools/kaggle-feasibility'))
from service import Service, MODEL

domain = sys.argv[1].rstrip('/')
if not domain.startswith('https://') or '/' in domain[8:]:
    raise SystemExit('Expected the assigned HTTPS domain only')
token = secrets.token_urlsafe(32)
service = Service(token, port=0, idle_seconds=120, max_seconds=180,
    upstream=lambda _: {'model': MODEL, 'message': {'role': 'assistant', 'content': 'dummy'},
                       'done': True, 'dummy': True}, health_metadata={'dummy': True, 'ready': True})
thread = threading.Thread(target=service.serve, daemon=True)
thread.start()
process = None
result = {'surface': 'local CPU dummy through ngrok; no Kaggle launch', 'passed': False}

def request(route, authentication=None, body=None):
    headers = {'ngrok-skip-browser-warning': '1'}
    if authentication is not None:
        headers['Authorization'] = 'Bearer ' + authentication
    if body is not None:
        headers['Content-Type'] = 'application/json'
    item = urllib.request.Request(domain + route, headers=headers,
        data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(item, timeout=5) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        status = error.code
        error.close()
        return status, {}

try:
    process = subprocess.Popen(['ngrok', 'http', str(service.server.server_address[1]),
        '--url', domain, '--inspect=false'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError('ngrok exited before readiness; check local authentication or domain occupancy')
        try:
            status, health = request('/health', token)
            if status == 200 and health.get('session_id') == service.session_id:
                break
        except Exception:
            pass
        time.sleep(1)
    else:
        raise RuntimeError('assigned domain did not reach this dummy service within30s')
    result['authenticated_health_status'] = status
    result['wrong_token_status'] = request('/health', 'invalid-local-test-token')[0]
    chat_status, chat = request('/api/chat', token, {'model': MODEL,
        'messages': [{'role': 'user', 'content': 'public dummy connectivity test'}]})
    result['authenticated_chat_status'] = chat_status
    result['dummy_response_confirmed'] = chat.get('dummy') is True
    assert result['wrong_token_status'] == 401 and chat_status == 200 and chat.get('dummy') is True
    result['passed'] = True
except Exception as error:
    result['failure_category'] = type(error).__name__
finally:
    started = time.monotonic()
    service.stop()
    thread.join(5)
    if process is not None and process.poll() is None:
        subprocess.run(['taskkill', '/PID', str(process.pid), '/T', '/F'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        process.wait(timeout=5)
    result['cleanup_seconds'] = round(time.monotonic() - started, 3)
    result['owned_processes_stopped'] = not thread.is_alive() and (process is None or process.poll() is not None)
    result['passed'] = result['passed'] and result['owned_processes_stopped']
    (ROOT / 'task-evidence/kaggle-local-dummy-test-2026-10-02.json').write_text(json.dumps(result, indent=2))
    if result['passed']:
        record_path = ROOT / 'task-evidence/kaggle-preflight.json'
        record = json.loads(record_path.read_text())
        record['dummy_tunnel_test_passed'] = True
        record_path.write_text(json.dumps(record, indent=2))
    print(json.dumps(result, indent=2))
raise SystemExit(0 if result['passed'] else 1)
