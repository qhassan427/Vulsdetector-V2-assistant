"""Stream all MegaVul patch pairs into a sharded target-conditioned dataset.

This exporter does not run Semgrep. It creates scalable silver/proxy training
data from vulnerable/fixed function pairs. Repositories are assigned to one
deterministic split, preventing the most obvious project leakage.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from build_alert_dataset import (
    DEFAULT_INPUT,
    PROJECT_ROOT,
    is_eligible,
    normalize_cwes,
    stream_json_array,
)


DEFAULT_OUTPUT = PROJECT_ROOT / "megavul_patch_dataset"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--cwe",
        action="append",
        default=[],
        help="Only include this CWE; repeat to select several. Default: all.",
    )
    parser.add_argument(
        "--shard-size",
        type=int,
        default=10_000,
        help="Maximum records per JSONL shard (default: 10000).",
    )
    parser.add_argument(
        "--max-pairs",
        type=int,
        default=0,
        help="Stop after this many unique pairs; 0 processes the whole dataset.",
    )
    parser.add_argument(
        "--progress-every",
        type=int,
        default=10_000,
        help="Print progress after this many input records (default: 10000).",
    )
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    if args.shard_size <= 0:
        parser.error("--shard-size must be positive")
    if args.max_pairs < 0:
        parser.error("--max-pairs cannot be negative")
    if args.progress_every <= 0:
        parser.error("--progress-every must be positive")
    args.cwe = sorted(set(normalize_cwes(args.cwe)))
    return args


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def assign_split(repo_name: str) -> str:
    """Stable project-disjoint 80/10/10 split."""
    bucket = int(digest(repo_name.casefold())[:8], 16) % 100
    if bucket < 80:
        return "train"
    if bucket < 90:
        return "validation"
    return "test_proxy"


class ShardWriter:
    def __init__(self, root: Path, shard_size: int) -> None:
        self.root = root
        self.shard_size = shard_size
        self.counts: Counter[str] = Counter()
        self.handles: dict[str, Any] = {}
        self.shard_indices: Counter[str] = Counter()

    def _open_next(self, split: str) -> Any:
        old = self.handles.pop(split, None)
        if old is not None:
            old.close()
        split_dir = self.root / split
        split_dir.mkdir(parents=True, exist_ok=True)
        index = self.shard_indices[split]
        self.shard_indices[split] += 1
        handle = (split_dir / f"part-{index:05d}.jsonl").open(
            "w", encoding="utf-8", newline="\n"
        )
        self.handles[split] = handle
        return handle

    def write(self, split: str, record: dict[str, Any]) -> None:
        if self.counts[split] % self.shard_size == 0:
            handle = self._open_next(split)
        else:
            handle = self.handles[split]
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        self.counts[split] += 1

    def close(self) -> None:
        for handle in self.handles.values():
            handle.close()
        self.handles.clear()


def pair_identity(entry: dict[str, Any], before: str, after: str) -> str:
    metadata = "\0".join(
        str(entry.get(key) or "")
        for key in ("repo_name", "commit_hash", "file_path", "func_name")
    )
    return digest(metadata + "\0" + digest(before) + "\0" + digest(after))


def make_record(
    entry: dict[str, Any], pair_id: str, split: str, revision: str, code: str, label: str
) -> dict[str, Any]:
    return {
        "pair_id": pair_id,
        "split": split,
        "language": "cpp",
        "repo_name": entry.get("repo_name"),
        "cve_id": entry.get("cve_id"),
        "target_cwes": normalize_cwes(entry.get("cwe_ids")),
        "file_path": entry.get("file_path"),
        "func_name": entry.get("func_name"),
        "commit_hash": entry.get("commit_hash"),
        "parent_commit_hash": entry.get("parent_commit_hash"),
        "revision": revision,
        "code": code,
        "label": label,
        "label_source": "megavul_patch_pair",
        "training_tier": "silver_proxy",
        "evaluation_eligible": False,
    }


def main() -> int:
    args = parse_args()
    input_path = args.input.resolve()
    output = args.output.resolve()
    if not input_path.is_file():
        raise FileNotFoundError(input_path)
    if output.exists():
        if not args.force:
            raise FileExistsError(f"{output} exists; use --force to replace it")
        resolved_root = PROJECT_ROOT.resolve()
        if resolved_root != output and resolved_root not in output.parents:
            raise ValueError(f"Refusing to remove output outside {resolved_root}: {output}")
        shutil.rmtree(output)
    output.mkdir(parents=True)

    writer = ShardWriter(output, args.shard_size)
    seen_pairs: set[str] = set()
    repos_by_split: dict[str, set[str]] = {
        "train": set(),
        "validation": set(),
        "test_proxy": set(),
    }
    stats: Counter[str] = Counter()
    cwe_counts: Counter[str] = Counter()

    try:
        for entry in stream_json_array(input_path):
            stats["input_records"] += 1
            if stats["input_records"] % args.progress_every == 0:
                print(
                    f"read={stats['input_records']:,} eligible={stats['eligible_pairs']:,} "
                    f"unique={stats['unique_pairs']:,} records={sum(writer.counts.values()):,}",
                    flush=True,
                )
            if not is_eligible(entry):
                continue
            entry_cwes = normalize_cwes(entry.get("cwe_ids"))
            if args.cwe and not (set(args.cwe) & set(entry_cwes)):
                stats["filtered_by_cwe"] += 1
                continue
            stats["eligible_pairs"] += 1
            before = str(entry["func_before"]).strip()
            after = str(entry["func"]).strip()
            identity = pair_identity(entry, before, after)
            if identity in seen_pairs:
                stats["duplicate_pairs"] += 1
                continue
            seen_pairs.add(identity)
            stats["unique_pairs"] += 1

            repo = str(entry.get("repo_name") or "unknown-repository")
            split = assign_split(repo)
            repos_by_split[split].add(repo)
            for cwe in entry_cwes:
                cwe_counts[cwe] += 1
            writer.write(
                split,
                make_record(entry, identity[:20], split, "vulnerable", before, "true_positive"),
            )
            writer.write(
                split,
                make_record(entry, identity[:20], split, "fixed", after, "false_positive"),
            )
            if args.max_pairs and stats["unique_pairs"] >= args.max_pairs:
                break
    finally:
        writer.close()

    summary = {
        "status": "complete",
        "input": str(input_path),
        "output": str(output),
        "selected_cwes": args.cwe,
        "split_policy": "repository-disjoint deterministic hash split (80/10/10)",
        "label_warning": (
            "Silver patch proxies are for training/validation experiments only; "
            "test_proxy is not a human-verified final benchmark."
        ),
        **dict(stats),
        "output_records": sum(writer.counts.values()),
        "records_by_split": dict(writer.counts),
        "repositories_by_split": {key: len(value) for key, value in repos_by_split.items()},
        "shards_by_split": dict(writer.shard_indices),
        "cwe_pair_counts": dict(cwe_counts.most_common()),
    }
    (output / "stats.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (FileNotFoundError, FileExistsError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)
