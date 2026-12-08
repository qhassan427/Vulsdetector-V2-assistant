"""Saved-run secret availability check. No tunnel or model inference."""
import json
from pathlib import Path
from kaggle_secrets import UserSecretsClient

record = {'check': 'saved_run_secret_availability', 'opens_tunnel': False, 'uses_gpu': False, 'secrets': {}}
client = UserSecretsClient()
for name in ('KAGGLE_SERVICE_TOKEN', 'NGROK_AUTHTOKEN'):
    try:
        value = client.get_secret(name)
        record['secrets'][name] = {'available': bool(value), 'length': len(value)}
        del value
    except Exception as error:
        cause = error.__cause__
        body = cause.read(8192).decode('utf-8', errors='replace').lower() if getattr(cause, 'code', None) else ''
        record['secrets'][name] = {
            'available': False, 'error_class': type(error).__name__,
            'cause_class': type(cause).__name__ if cause else None,
            'http_status': getattr(cause, 'code', None),
            'no_secrets_attached': 'no user secrets exist' in body,
            'secret_not_found': 'not found' in body,
            'permission_error': 'permission' in body or 'unauthorized' in body,
        }
record['passed'] = all(item['available'] for item in record['secrets'].values())
Path('/kaggle/working/secret-availability.json').write_text(json.dumps(record))
print('Saved-run secret availability check complete. No secret values recorded.')
