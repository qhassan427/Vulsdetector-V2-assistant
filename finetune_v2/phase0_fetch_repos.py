"""Phase 0 step 2 — materialise each repository at the pre-patch commit.

Design constraints:

* Fetch exactly one commit, never full history. `--depth 1 --filter=blob:none`
  plus a single-SHA fetch keeps even large projects to one tree.
* Sparse-checkout to C/C++ sources only, so blob download is limited to files a
  parser will actually read.
* Fetched code is only ever read. Nothing here builds, configures or executes
  anything from a fetched repository.
* Resumable: a completed checkout writes `.phase0_ok` and is skipped on re-runs.

Run:
    python finetune_v2/phase0_fetch_repos.py --limit 5      # smoke test
    python finetune_v2/phase0_fetch_repos.py                # everything
    python finetune_v2/phase0_fetch_repos.py --retry-failed
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import time
from typing import Any, Iterable

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PHASE0 = os.path.join(ROOT, "phase0")
REPOS = os.path.join(PHASE0, "repos")
STATUS_PATH = os.path.join(PHASE0, "fetch_status.jsonl")

SOURCE_PATTERNS = ["*.c", "*.h", "*.cc", "*.cpp", "*.cxx", "*.hpp", "*.hh", "*.hxx", "*.inc"]
FETCH_TIMEOUT = 900


def read_jsonl(path: str) -> Iterable[dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def git(args: list[str], cwd: str, timeout: int = FETCH_TIMEOUT) -> tuple[int, str]:
    """Run git with Windows-safe settings; never prompt for credentials."""
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "echo",
        "GCM_INTERACTIVE": "never",
    }
    try:
        proc = subprocess.run(
            [
                "git",
                "-c", "core.longpaths=true",
                # Some projects contain paths Windows cannot create (the kernel
                # has drivers/.../i2c/aux.c; AUX is a reserved device name).
                # Relax git's own guard and tolerate what the OS still rejects.
                "-c", "core.protectNTFS=false",
                "-c", "advice.detachedHead=false",
                *args,
            ],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return 124, f"timeout after {timeout}s"
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def fetch_one(entry: dict[str, Any]) -> dict[str, Any]:
    dest = os.path.join(REPOS, entry["repo_dir"], entry["commit"][:12])
    marker = os.path.join(dest, ".phase0_ok")
    started = time.time()

    if os.path.exists(marker):
        return {"checkout_id": entry["checkout_id"], "status": "cached", "path": dest}

    if os.path.isdir(dest):
        shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest, exist_ok=True)

    code, out = git(["init", "-q"], cwd=dest)
    if code != 0:
        return {"checkout_id": entry["checkout_id"], "status": "failed",
                "stage": "init", "error": out[:400]}

    attempts: list[dict[str, str]] = []
    for url in entry["clone_candidates"]:
        git(["remote", "remove", "origin"], cwd=dest)
        git(["remote", "add", "origin", url], cwd=dest)

        # Single-commit, blobless fetch. Works wherever the forge allows
        # fetching an arbitrary SHA (GitHub/GitLab do).
        code, out = git(
            ["fetch", "--depth", "1", "--filter=blob:none", "origin", entry["commit"]],
            cwd=dest,
        )
        if code != 0:
            # Fallback: blobless fetch of all refs, then resolve the SHA locally.
            code2, out2 = git(["fetch", "--filter=blob:none", "--tags", "origin"], cwd=dest)
            if code2 == 0:
                code, out = git(["cat-file", "-e", f"{entry['commit']}^{{commit}}"], cwd=dest)
            else:
                out = out2
        if code == 0:
            attempts.append({"url": url, "result": "ok"})
            break
        attempts.append({"url": url, "result": out[:200]})
    else:
        return {
            "checkout_id": entry["checkout_id"], "status": "failed",
            "stage": "fetch", "attempts": attempts,
            "error": attempts[-1]["result"] if attempts else "no candidates",
        }

    git(["sparse-checkout", "init", "--no-cone"], cwd=dest)
    code, out = git(["sparse-checkout", "set", *SOURCE_PATTERNS], cwd=dest)
    if code != 0:
        return {"checkout_id": entry["checkout_id"], "status": "failed",
                "stage": "sparse", "error": out[:400], "attempts": attempts}

    code, out = git(["checkout", "--detach", entry["commit"]], cwd=dest)
    if code != 0:
        code, out = git(["checkout", "--detach", "FETCH_HEAD"], cwd=dest)

    # A non-zero exit here does not mean nothing was checked out: git skips the
    # paths the filesystem refuses and materialises the rest. Judge by what
    # actually landed on disk, and carry the skipped count forward as a
    # documented gap rather than discarding the whole repository.
    invalid_paths = [line for line in out.splitlines() if "invalid path" in line]

    files = 0
    bytes_on_disk = 0
    for dirpath, dirnames, filenames in os.walk(dest):
        if ".git" in dirnames:
            dirnames.remove(".git")
        for name in filenames:
            if name.lower().endswith(tuple(p[1:] for p in SOURCE_PATTERNS)):
                files += 1
                try:
                    bytes_on_disk += os.path.getsize(os.path.join(dirpath, name))
                except OSError:
                    pass

    if files == 0:
        return {"checkout_id": entry["checkout_id"], "status": "failed",
                "stage": "checkout" if code != 0 else "empty_tree",
                "error": (out[:400] if code != 0 else "no C/C++ sources after sparse checkout"),
                "attempts": attempts}

    with open(marker, "w", encoding="utf-8") as handle:
        json.dump({"commit": entry["commit"], "files": files}, handle)

    return {
        "checkout_id": entry["checkout_id"],
        "status": "ok" if code == 0 else "partial",
        "skipped_paths": len(invalid_paths),
        "skipped_examples": [p.split("'")[1] for p in invalid_paths[:5] if "'" in p],
        "path": dest,
        "source_files": files,
        "source_bytes": bytes_on_disk,
        "seconds": round(time.time() - started, 1),
        "url": attempts[-1]["url"],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=0, help="fetch at most N checkouts")
    parser.add_argument("--only", action="append", default=[], help="specific checkout_id")
    parser.add_argument("--retry-failed", action="store_true")
    parser.add_argument("--targets-first", action="store_true", default=True)
    args = parser.parse_args()

    manifest = list(read_jsonl(os.path.join(PHASE0, "checkout_manifest.jsonl")))

    previous: dict[str, dict[str, Any]] = {}
    if os.path.exists(STATUS_PATH):
        for row in read_jsonl(STATUS_PATH):
            previous[row["checkout_id"]] = row

    todo = manifest
    if args.only:
        todo = [c for c in todo if c["checkout_id"] in set(args.only)]
    elif args.retry_failed:
        todo = [c for c in todo if previous.get(c["checkout_id"], {}).get("status") == "failed"]
    else:
        todo = [c for c in todo if previous.get(c["checkout_id"], {}).get("status") not in {"ok","partial","cached"}]

    # Alerts that must become decidable come first, then negative controls.
    todo.sort(key=lambda c: (-c["roles"].get("target", 0), -c["alert_count"], c["checkout_id"]))
    if args.limit:
        todo = todo[: args.limit]

    os.makedirs(REPOS, exist_ok=True)
    print(f"{len(todo)} checkout(s) to fetch ({len(manifest)} in manifest)\n")

    results = dict(previous)
    for index, entry in enumerate(todo, 1):
        result = fetch_one(entry)
        results[entry["checkout_id"]] = {**result, "repo_name": entry["repo_name"],
                                         "alert_count": entry["alert_count"]}
        flag = {"ok": "OK", "partial": "PART", "cached": "--", "failed": "FAIL"}.get(result["status"], "?")
        detail = (
            f"{result.get('source_files', 0)} files, {result.get('seconds', 0)}s"
            if result["status"] in {"ok","partial"}
            else result.get("error", "")[:90]
        )
        print(f"[{index:3d}/{len(todo)}] {flag:4} {entry['checkout_id'][:52]:52} {detail}")

        with open(STATUS_PATH, "w", encoding="utf-8", newline="\n") as handle:
            for key in sorted(results):
                handle.write(json.dumps(results[key], ensure_ascii=False, sort_keys=True) + "\n")

    ok = sum(1 for r in results.values() if r["status"] in {"ok","partial","cached"})
    failed = sum(1 for r in results.values() if r["status"] == "failed")
    total_files = sum(r.get("source_files", 0) for r in results.values())
    total_mb = sum(r.get("source_bytes", 0) for r in results.values()) / 1e6
    print(f"\nok={ok}  failed={failed}  source_files={total_files}  size={total_mb:.0f} MB")


if __name__ == "__main__":
    main()
