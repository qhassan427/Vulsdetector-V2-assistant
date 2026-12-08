"""Phase 0 step 1 — decide exactly what has to be fetched.

Every target alert fired on the *vulnerable* revision, which is the patch's
parent commit, not the fixing commit. Fetching `commit_hash` would materialise
the already-fixed code and every resolver would answer the wrong question.

Two populations are emitted:

    target   the abstentions the context resolver has to make decidable
    control  gold-labelled alerts the resolver must NOT flip (negative control)

`pairs_manifest.git_url` is a human-facing commit-view URL, not a clone URL, so
it is rewritten per forge. Several candidates are produced per repo and the
fetcher tries them in order.

Outputs:
    phase0/targets.jsonl            one row per alert
    phase0/checkout_manifest.jsonl  one row per unique (repo, commit) to fetch
    phase0/manifest_report.json

Run:  python finetune_v2/phase0_build_manifest.py
"""

from __future__ import annotations

import collections
import json
import os
import re
from typing import Any, Iterable
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "corpus")
OUT_DIR = os.path.join(ROOT, "phase0")

SOURCE_SUFFIXES = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".inc")

# Projects whose original forge is retired, rate-limited, or whose bare
# repo_name does not form a valid GitHub path. Consulted before the generic
# "<name>/<name>" GitHub guess, which is wrong for all of these.
GITHUB_MIRRORS = {
    "binutils-gdb": "bminor/binutils-gdb",
    "bash": "bminor/bash",
    "glibc": "bminor/glibc",
    "openssl": "openssl/openssl",
    "systemd": "systemd/systemd",
    "e2fsprogs": "tytso/e2fsprogs",
    "ext2/e2fsprogs": "tytso/e2fsprogs",
    "freetype/freetype2-demos": "freetype/freetype2-demos",
    "qemu": "qemu/qemu",
    "git": "git/git",
    "linux": "torvalds/linux",
}

# Projects that live on GitLab (mostly the freedesktop.org migration) and have
# no usable GitHub path at all.
EXTRA_URLS = {
    # sourceware rate-limits HTTP fetches (429) even when ls-remote succeeds;
    # the git:// endpoint is not subject to the same limit.
    "binutils-gdb": "git://sourceware.org/git/binutils-gdb.git",
    "poppler": "https://gitlab.freedesktop.org/poppler/poppler.git",
    "virglrenderer": "https://gitlab.freedesktop.org/virgl/virglrenderer.git",
    "xorg/xserver": "https://gitlab.freedesktop.org/xorg/xserver.git",
    "xorg/lib/libXfont": "https://gitlab.freedesktop.org/xorg/lib/libxfont.git",
    "systemd": "https://github.com/systemd/systemd.git",
    "mesa": "https://gitlab.freedesktop.org/mesa/mesa.git",
    "libinput": "https://gitlab.freedesktop.org/libinput/libinput.git",
    "gstreamer": "https://gitlab.freedesktop.org/gstreamer/gstreamer.git",
}


def read_jsonl(path: str) -> Iterable[dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def clone_candidates(repo_name: str | None, git_url: str | None) -> list[str]:
    """Rewrite a commit-view URL into clone URLs, best candidate first."""
    candidates: list[str] = []
    url = (git_url or "").strip()

    def add(candidate: str) -> None:
        if candidate and candidate not in candidates:
            candidates.append(candidate)

    if url:
        parsed = urlparse(url)
        host, path, query = parsed.netloc, parsed.path, parsed.query

        if host.endswith("github.com"):
            m = re.match(r"^/([^/]+)/([^/]+)/commit", path)
            if m:
                add(f"https://github.com/{m.group(1)}/{m.group(2)}.git")
        elif host.endswith("gitlab.com"):
            m = re.match(r"^/(.+?)/-/commit", path)
            if m:
                add(f"https://gitlab.com/{m.group(1)}.git")
        elif host.endswith("googlesource.com"):
            m = re.match(r"^/(.+?)/\+/", path)
            if m:
                add(f"https://{host}/{m.group(1)}")
        elif "gitweb" in path or "p=" in query:
            # gitweb: ...?p=<repo>.git;a=commit;h=<sha>
            repo = parse_qs(query.replace(";", "&")).get("p", [None])[0]
            if repo:
                if host.endswith("kernel.org"):
                    add(f"https://git.kernel.org/pub/scm/{repo}")
                elif host.endswith("sourceware.org"):
                    add(f"https://sourceware.org/git/{repo}")
                else:
                    add(f"https://{host}/{repo}")
        else:
            # cgit: <host>[/cgit]/<path>[.git]/commit/?id=<sha>
            m = re.match(r"^(?:/cgit)?/(.+?)/commit/?$", path)
            if m:
                repo_path = m.group(1)
                if not repo_path.endswith(".git"):
                    repo_path += ".git"
                if host.endswith("kernel.org"):
                    # The captured path may already carry the pub/scm prefix.
                    suffix = repo_path[len("pub/scm/"):] if repo_path.startswith("pub/scm/") else repo_path
                    add(f"https://git.kernel.org/pub/scm/{suffix}")
                elif host.endswith("savannah.gnu.org"):
                    add(f"https://git.savannah.gnu.org/git/{repo_path}")
                elif "freedesktop.org" in host:
                    # cgit.freedesktop.org is retired; projects moved to GitLab.
                    add(f"https://gitlab.freedesktop.org/{repo_path}")
                else:
                    add(f"https://{host}/{repo_path}")

    # GitHub fallback: many of these projects are mirrored there, and several
    # original forges (openssl.org, cgit.freedesktop.org) are retired.
    if repo_name:
        if repo_name in EXTRA_URLS:
            add(EXTRA_URLS[repo_name])
        if repo_name in GITHUB_MIRRORS:
            add(f"https://github.com/{GITHUB_MIRRORS[repo_name]}.git")
        elif "/" in repo_name:
            add(f"https://github.com/{repo_name}.git")
        else:
            add(f"https://github.com/{repo_name}/{repo_name}.git")
    return candidates


def safe_dir(repo_name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", repo_name).strip("_") or "repo"


def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)

    alerts = {row["record_id"]: row for row in read_jsonl(os.path.join(CORPUS, "alerts.jsonl"))}
    labels = {row["record_id"]: row for row in read_jsonl(os.path.join(CORPUS, "labels.jsonl"))}
    coded = {row["record_id"]: row for row in read_jsonl(os.path.join(CORPUS, "uncertain_coded.jsonl"))}

    targets: list[dict[str, Any]] = []
    skipped: collections.Counter[str] = collections.Counter()

    for record_id in sorted(alerts):
        alert = alerts[record_id]
        label = labels[record_id]
        provenance = alert["provenance"]

        if label["gate_status"] == "retracted":
            skipped["retracted"] += 1
            continue

        if label["tier"] == "uncertain":
            role = "target"
        elif label["tier"] == "gold_unanimous":
            role = "control"
        else:
            skipped[f"tier:{label['tier']}"] += 1
            continue

        # An alert found on the vulnerable body lives at the patch's parent; one
        # found on the fixed body lives at the patch itself.
        revision = provenance.get("revision")
        repo = provenance.get("repo_name")
        commit = (
            provenance.get("parent_commit_hash")
            if revision == "vulnerable"
            else provenance.get("commit_hash")
        )
        if not repo or not commit:
            skipped[f"no_provenance:{role}"] += 1
            continue
        if not provenance.get("repo_unambiguous"):
            skipped[f"repo_ambiguous:{role}"] += 1
            continue
        if revision not in {"vulnerable", "fixed"}:
            skipped[f"revision:{revision}"] += 1
            continue

        urls = clone_candidates(repo, provenance.get("git_url"))
        if not urls:
            skipped[f"no_clone_url:{role}"] += 1
            continue

        targets.append(
            {
                "record_id": record_id,
                "role": role,
                "tier": label["tier"],
                "label": label["label"],
                "gate_status": label["gate_status"],
                "engine": alert["engine"],
                "rule_id": alert["rule_id"],
                "reported_cwes": alert["reported_cwes"],
                "repo_name": repo,
                "repo_dir": safe_dir(repo),
                "commit": commit,
                "revision": revision,
                "fixing_commit": provenance.get("commit_hash"),
                "file_path": provenance.get("file_path"),
                "func_name": provenance.get("func_name"),
                "start_line": provenance.get("start_line"),
                "cve_id": provenance.get("cve_id"),
                "clone_candidates": urls,
                "commit_unambiguous": provenance.get("commit_unambiguous"),
                "missing_facts": coded.get(record_id, {}).get("missing_facts", []),
                "resolvers_needed": coded.get(record_id, {}).get("resolvers", []),
            }
        )

    # Collapse to unique checkouts.
    checkouts: dict[tuple[str, str], dict[str, Any]] = {}
    for row in targets:
        key = (row["repo_dir"], row["commit"])
        entry = checkouts.setdefault(
            key,
            {
                "repo_name": row["repo_name"],
                "repo_dir": row["repo_dir"],
                "commit": row["commit"],
                "clone_candidates": row["clone_candidates"],
                "record_ids": [],
                "roles": collections.Counter(),
                "file_paths": set(),
            },
        )
        entry["record_ids"].append(row["record_id"])
        entry["roles"][row["role"]] += 1
        if row["file_path"]:
            entry["file_paths"].add(row["file_path"])

    checkout_rows = []
    for (repo_dir, commit), entry in sorted(checkouts.items()):
        checkout_rows.append(
            {
                "checkout_id": f"{repo_dir}@{commit[:12]}",
                "repo_name": entry["repo_name"],
                "repo_dir": repo_dir,
                "commit": commit,
                "clone_candidates": entry["clone_candidates"],
                "record_ids": sorted(entry["record_ids"]),
                "alert_count": len(entry["record_ids"]),
                "roles": dict(sorted(entry["roles"].items())),
                "file_paths": sorted(entry["file_paths"]),
                "sparse_patterns": list(SOURCE_SUFFIXES),
            }
        )

    role_counts = collections.Counter(row["role"] for row in targets)
    report = {
        "alerts_total": len(targets),
        "by_role": dict(sorted(role_counts.items())),
        "unique_checkouts": len(checkout_rows),
        "unique_repos": len({row["repo_dir"] for row in targets}),
        "checkouts_target_only": sum(1 for c in checkout_rows if c["roles"].get("target")),
        "skipped": dict(sorted(skipped.items())),
        "forges": dict(
            collections.Counter(
                urlparse(c["clone_candidates"][0]).netloc for c in checkout_rows
            ).most_common()
        ),
        "largest_checkouts": [
            {"checkout_id": c["checkout_id"], "alerts": c["alert_count"]}
            for c in sorted(checkout_rows, key=lambda c: -c["alert_count"])[:10]
        ],
    }

    with open(os.path.join(OUT_DIR, "targets.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for row in targets:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    with open(os.path.join(OUT_DIR, "checkout_manifest.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for row in checkout_rows:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    with open(os.path.join(OUT_DIR, "manifest_report.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False, sort_keys=True)

    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
