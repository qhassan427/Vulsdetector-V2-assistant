"""Collect nine warm model calls using exported extension version-2 payloads.

Payload files stay on the client. Results store timings, counters, hashes, HTTP
status and assessments only; prompts and generated code are never persisted.
Lifecycle observations are collected separately and absent values stay absent.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import time
import threading
import urllib.error
import urllib.request

from service import MODEL

ROOT = Path(__file__).resolve().parent


def request_json(base, token, path, payload=None, timeout=120, session_id=None):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(base.rstrip('/')+path, data=data, headers={
        'Content-Type': 'application/json', 'Authorization': 'Bearer '+token,
        'ngrok-skip-browser-warning': 'true'})
    if session_id is not None:
        request.add_header('X-VulsDetector-Session', session_id)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        with error:
            return error.code, json.load(error)


def collect(base, token, payloads, call=request_json, clock=time.monotonic):
    gates = json.loads((ROOT / 'acceptance-gates.json').read_text())
    expected = {case['id'] for case in gates['frozen_cases']}
    if payloads.get('explainer_prompt_version') != 2 or set(payloads.get('cases', {})) != expected:
        raise ValueError('exactly three exported version-2 frozen cases required')
    status, health = call(base, token, '/health')
    if status != 200 or health.get('model') != MODEL or health.get('dummy') is not False:
        raise ValueError('authenticated real model health required')
    lock = json.loads((ROOT / 'model-lock.json').read_text())
    if health.get('manifest_digest') != lock.get('manifest_digest') or lock.get('status') != 'pinned':
        raise ValueError('health must match pinned model manifest')
    report = {'model_manifest_digest': health['manifest_digest'], 'session_id': health['session_id'],
              'explainer_prompt_version': 2,
              'frozen_gates_sha256': hashlib.sha256((ROOT/'acceptance-gates.json').read_bytes()).hexdigest(),
              'samples': []}
    for case_id in sorted(expected):
        payload = payloads['cases'][case_id]
        if payload.get('model') != MODEL:
            raise ValueError('exported payload model mismatch')
        prompt_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        for repetition in range(3):
            sample = {'case_id': case_id, 'phase': 'warm', 'repetition': repetition+1, 'prompt_sha256': prompt_hash}
            began = clock()
            try:
                status, response = call(base, token, '/api/chat', payload)
                elapsed = clock()-began
                sample.update({'http_status': status, 'model_call_seconds': elapsed,
                               'explain_action_scope': 'single_exported_model_call_only'})
                if status == 200:
                    count, duration = response.get('eval_count'), response.get('eval_duration')
                    if (isinstance(count, int) and not isinstance(count, bool) and count >= 0
                            and isinstance(duration, int) and not isinstance(duration, bool) and duration > 0):
                        sample['warm_tokens_per_second'] = count / (duration/1_000_000_000)
                    for key in ('eval_count', 'eval_duration', 'prompt_eval_count', 'prompt_eval_duration',
                                'load_duration', 'total_duration'):
                        value = response.get(key)
                        if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
                            sample[key] = value
                    content = response.get('message', {}).get('content', '')
                    try:
                        explained = json.loads(content)
                        sample['response_json_valid'] = isinstance(explained, dict)
                        verdict = explained.get('verdict')
                        sample['response_valid'] = (explained.get('schema_version') == 2
                            and verdict in {'supported', 'false_positive', 'uncertain'}
                            and isinstance(explained.get('explanation'), str)
                            and bool(explained.get('explanation', '').strip()))
                        if verdict in {'supported', 'false_positive', 'uncertain'}:
                            sample['verdict'] = verdict
                        sample['patch_present'] = bool(explained.get('fix_suggestion'))
                    except (ValueError, TypeError, AttributeError):
                        sample['response_json_valid'] = False
                        sample['response_valid'] = False
                else:
                    sample['error_category'] = 'context_rejected' if status == 422 else 'http_failure'
            except Exception:
                sample['error_category'] = 'transport_failure'
                sample['model_call_seconds'] = clock()-began
            report['samples'].append(sample)
    return report


def collect_probes(base, token, payload, call=request_json):
    """Measure admission/auth probes; no inferred lifecycle/process proof."""
    observations = {}
    def observed(name, path, body=None, credential=token):
        try:
            status, value = call(base, credential, path, body)
            observations[name] = {'http_status': status}
            return status, value
        except Exception:
            observations[name] = {'error_category': 'transport_failure'}
            return None, {}
    status, health = observed('authenticated_health', '/health')
    wrong_status, _ = observed('wrong_token', '/health', credential=token+'-wrong')
    wrong_model = dict(payload); wrong_model['model'] = 'rejected-model'
    model_status, _ = observed('wrong_model', '/api/chat', wrong_model)
    oversized = {'model': MODEL, 'messages': [{'role': 'user', 'content': 'x'*262144}]}
    body_status, _ = observed('oversized_body', '/api/chat', oversized)
    overflow = {'model': MODEL, 'messages': [{'role': 'user', 'content': 'x'*9000}]}
    context_status, _ = observed('context_overflow', '/api/chat', overflow)
    entered = threading.Event()
    first_status = []
    def first():
        entered.set()
        result, _ = observed('generation_first', '/api/chat', payload)
        first_status.append(result)
    caller = threading.Thread(target=first, daemon=True)
    caller.start()
    entered.wait(2)
    time.sleep(0.1)
    second_status, _ = observed('generation_overlap', '/api/chat', payload)
    caller.join(121)
    metrics = {'authenticated_health_success_count': int(status == 200),
               'wrong_token_unauthorized_count': int(wrong_status == 401),
               'concurrent_generation_conflict_count': int(second_status == 409),
               'correct_token_json_success_count': sum(code == 200 for code in (*first_status, second_status)),
               'ollama_context_tokens': health.get('context_tokens'),
               'output_token_cap': health.get('output_token_cap'),
               'request_body_limit_bytes': health.get('request_body_limit_bytes')}
    for name, code, expected in (('unexpected_model_accept_count', model_status, 400),
                                 ('oversized_request_accept_count', body_status, 413),
                                 ('context_overflow_accept_count', context_status, 422)):
        if code in {200, expected}:
            metrics[name] = int(code == 200)
    # Acceptance counts alone are insufficient when transport fails. Preserve
    # the exact expected statuses and require operator review before merging.
    rejection_probes_passed = (wrong_status == 401 and model_status == 400
                              and body_status == 413 and context_status == 422 and second_status == 409)
    return {'lifecycle_partial': metrics, 'probe_observations': observations,
            'rejection_probes_passed': rejection_probes_passed,
            'session_id': health.get('session_id'), 'model_manifest_digest': health.get('manifest_digest')}


def output_hygiene(directory, secret_values=(), prompt_markers=()):
    """Inspect downloaded saved output, preserving counts instead of contents."""
    total, blobs, secrets, prompts = 0, 0, 0, 0
    for path in Path(directory).rglob('*'):
        if not path.is_file():
            continue
        size = path.stat().st_size
        total += size
        if 'blobs' in path.parts or size > 100*1024*1024:
            blobs += 1
        with path.open('rb') as source:
            tail = b''
            needles = [x.encode() for x in (*secret_values, *prompt_markers) if x]
            max_length = max(map(len, needles), default=1)
            found = set()
            for chunk in iter(lambda: source.read(1024*1024), b''):
                data = tail+chunk
                for index, needle in enumerate(needles):
                    if needle in data:
                        found.add(index)
                tail = data[-max_length:]
            boundary = len([x for x in secret_values if x])
            secrets += sum(index < boundary for index in found)
            prompts += sum(index >= boundary for index in found)
    return {'saved_output_mib': total/1024**2, 'saved_model_blob_count': blobs,
            'saved_secret_match_count': secrets, 'saved_prompt_marker_match_count': prompts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    warm = sub.add_parser('warm')
    warm.add_argument('--base-url', required=True)
    warm.add_argument('--payloads', type=Path, required=True)
    warm.add_argument('--out', type=Path, required=True)
    hygiene = sub.add_parser('hygiene')
    hygiene.add_argument('--directory', type=Path, required=True)
    hygiene.add_argument('--markers', type=Path, required=True, help='JSON list of unique source markers')
    hygiene.add_argument('--out', type=Path, required=True)
    probes = sub.add_parser('probes')
    probes.add_argument('--base-url', required=True)
    probes.add_argument('--payloads', type=Path, required=True)
    probes.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command in {'warm', 'probes'}:
            token = os.environ.get('KAGGLE_SERVICE_TOKEN', '')
            if not token:
                raise ValueError('token environment required')
            if not args.base_url.startswith('https://') and not args.base_url.startswith('http://127.0.0.1:'):
                raise ValueError('HTTPS or local test endpoint required')
            payloads = json.loads(args.payloads.read_text())
            result = (collect(args.base_url, token, payloads) if args.command == 'warm'
                      else collect_probes(args.base_url, token, payloads['cases']['cpp-bounds-repair']))
        else:
            markers = json.loads(args.markers.read_text())
            if not isinstance(markers, list) or not markers or any(not isinstance(x, str) or not x for x in markers):
                raise ValueError('nonempty marker list required')
            secrets = tuple(os.environ.get(key, '') for key in ('KAGGLE_SERVICE_TOKEN', 'NGROK_AUTHTOKEN'))
            if not all(secrets):
                raise ValueError('both secrets required for real output hygiene')
            result = output_hygiene(args.directory, secrets, markers)
        args.out.write_text(json.dumps(result, indent=2))
    except Exception:
        raise SystemExit('benchmark collection failed; no prompt or secret diagnostics emitted') from None


if __name__ == '__main__':
    main()
