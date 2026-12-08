"""Build one uploadable Kaggle script, without executing or installing anything."""
import argparse
import json
from pathlib import Path
from harness import sanitize

ROOT = Path(__file__).resolve().parent


def build(output, preflight=None, gpu=False, domain='', idle_seconds=60, max_seconds=180):
    record = json.loads(Path(preflight).read_text()) if preflight else {'policy_decision': 'deny'}
    record = sanitize(record)
    files = {name: (ROOT / name).read_text(encoding='utf-8')
             for name in ('service.py', 'supervisor.py', 'harness.py', 'model-lock.json',
                          'runtime_setup.py', 'runtime-download-lock.json', 'tunnel_recovery.py')}
    for name in ('qwen_gguf_tokenizer.py', 'qwen_raw_backend.py'):
        files[name] = (ROOT / name).read_text(encoding='utf-8')
    files['preflight.json'] = json.dumps(record)
    # repr preserves exact source strings. Secret values never enter this bundle.
    script = '''# Generated offline by build_notebook.py; CPU dummy is default.
import json
import os
from pathlib import Path
import sys
import tempfile

FILES = %s
GPU = %s
DOMAIN = %r
IDLE_SECONDS = %r
MAX_SECONDS = %r
CONFIG = {} # VULSDETECTOR_CONFIGURATION

def configure(cfg):
    global GPU, DOMAIN, IDLE_SECONDS, MAX_SECONDS
    if not isinstance(cfg, dict):
        raise ValueError("configuration object required")
    if "gpu" in cfg and not isinstance(cfg["gpu"], bool):
        raise ValueError("GPU boolean required")
    GPU = cfg.get("gpu", GPU)
    DOMAIN = cfg.get("domain", DOMAIN)
    IDLE_SECONDS = cfg.get("idle_seconds", IDLE_SECONDS)
    MAX_SECONDS = cfg.get("max_seconds", MAX_SECONDS)
    for key, filename in (("preflight", "preflight.json"), ("model_lock", "model-lock.json"),
                          ("runtime_lock", "runtime-download-lock.json")):
        if key in cfg:
            value = cfg[key]
            if key == "preflight":
                from_types = value.get("record", value)
                allowed = ("skip_policy_account_preflight", "policy_decision", "policy_reviewed", "kaggle_auth_confirmed",
                           "private_kernel_confirmed", "internet_enabled_confirmed", "ngrok_plan_reviewed",
                           "ngrok_quota_confirmed", "dummy_tunnel_test_passed", "secrets_attached_in_saved_run")
                value = {field: from_types[field] for field in allowed if field in from_types}
            FILES[filename] = json.dumps(value)

def prepare(directory=None):
    root = Path(directory or tempfile.mkdtemp(prefix="vulsdetector-run-", dir="/tmp")).resolve()
    working = Path("/kaggle/working").resolve()
    if root == working or working in root.parents:
        raise ValueError("bundle scratch must be outside outputs")
    root.mkdir(parents=True, exist_ok=True)
    for name, content in FILES.items():
        (root / name).write_text(content, encoding="utf-8")
    return root

def main():
    configure(CONFIG)
    root = prepare()
    sys.path.insert(0, str(root))
    if DOMAIN:
        os.environ["KAGGLE_NGROK_DOMAIN"] = DOMAIN
    from supervisor import main as supervise
    sys.argv = ["supervisor", "--preflight", str(root / "preflight.json"),
                "--model-lock", str(root / "model-lock.json"),
                "--runtime-lock", str(root / "runtime-download-lock.json"),
                "--idle-seconds", str(IDLE_SECONDS), "--max-seconds", str(MAX_SECONDS),
                "--kernel-id", str(CONFIG.get("kernel_id", "")),
                "--model-cache", str(CONFIG.get("model_cache", ""))]
    if GPU:
        sys.argv.append("--gpu")
    supervise()

if __name__ == "__main__":
    main()
''' % (repr(files), repr(bool(gpu)), domain, idle_seconds, max_seconds)
    Path(output).write_text(script, encoding='utf-8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', default=str(ROOT / 'notebook-entry.py'))
    parser.add_argument('--preflight')
    parser.add_argument('--gpu', action='store_true')
    parser.add_argument('--domain', default='')
    parser.add_argument('--idle-seconds', type=float, default=60)
    parser.add_argument('--max-seconds', type=float, default=180)
    args = parser.parse_args()
    build(args.out, args.preflight, args.gpu, args.domain, args.idle_seconds, args.max_seconds)
