"""
preprocess_v5.py
================
VulsDetector FYP - Updated Preprocessing Pipeline

Changes from v4:
  - Adds 80% of DiverseVul dataset as additional training data
    (20% held out as a clean benchmark — preserves academic validity)
  - Adds hard negatives from your test corpus (vulnerable + clean functions
    extracted from synthetic/ and clean/ folders)
  - Targeted CWE resampling: weak CWEs (CWE-134, CWE-78) get ALL samples;
    strong CWEs (CWE-120, CWE-119) capped at MAX_STRONG_CWE samples
  - Everything else unchanged from v4 (same format, same balance, same split)

Run on your local machine first to generate the JSONL files,
then upload to Kaggle as a dataset.

Usage:
    python preprocess_v5.py

Outputs: D:/fyp/processed_v5/
    classifier/  train.jsonl  val.jsonl  test.jsonl
    explainer/   train.jsonl  val.jsonl  test.jsonl
    stats.json
"""

import argparse
import hashlib
import json
import random
import os
import re
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
try:
    from tqdm import tqdm
except ImportError:  # Progress bars are optional; preprocessing still works without them.
    def tqdm(iterable=None, **_kwargs):
        return iterable

# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────
PROJECT_ROOT      = Path(__file__).resolve().parent.parent
MEGAVUL_PATH      = PROJECT_ROOT / "megavul.json"
HARD_NEG_DIR      = PROJECT_ROOT / "test-corpus"
OUTPUT_DIR        = PROJECT_ROOT / "processed_v5"
RANDOM_SEED       = 42
BALANCE_RATIO     = 1          # 1 vuln : 1 clean
SPLIT_RATIOS      = (0.8, 0.1, 0.1)
DIVERSEVUL_TRAIN_RATIO = 0.8   # 80% of DiverseVul → training, 20% held out
DIVERSEVUL_DATASET = "claudios/DiverseVul"

# CWE resampling caps
WEAK_CWES   = {'CWE-134', 'CWE-78', 'CWE-89', 'CWE-22', 'CWE-416', 'CWE-415'}
MAX_STRONG  = 3000   # cap per non-weak CWE to prevent majority-class domination

CPP_EXTENSIONS = {".c", ".cpp", ".cc", ".cxx", ".c++", ".h", ".hpp", ".hh"}

ALLOWED_CWE_IDS = {
    "CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-123", "CWE-124",
    "CWE-125", "CWE-126", "CWE-127", "CWE-128",
    "CWE-416", "CWE-415", "CWE-401",
    "CWE-476",
    "CWE-190", "CWE-191",
    "CWE-22", "CWE-23", "CWE-36", "CWE-73",
    "CWE-78",
    "CWE-134",
    "CWE-732", "CWE-362", "CWE-369",
    "CWE-20", "CWE-200", "CWE-201",
    "CWE-189",
    "CWE-264", "CWE-269",
    "CWE-399",
}

BLOCKED_CWE = re.compile(
    r"(NVD-CWE-Other|NVD-CWE-noinfo|CWE-Other)", re.IGNORECASE
)
CWE_ID_RE = re.compile(r"^(?:CWE-)?0*(\d+)$", re.IGNORECASE)

CLASSIFIER_SYSTEM = (
    "You are a C/C++ vulnerability classifier. "
    "Given a function, respond with exactly one word: "
    "'vulnerable' if it contains a security vulnerability, "
    "or 'clean' if it does not."
)

EXPLAINER_SYSTEM = (
    "You are a C/C++ security expert. "
    "Given a vulnerable function, its CWE type, and optionally the fixed version, "
    "explain the taint flow (source -> propagator -> sink), describe why it is vulnerable, "
    "and suggest a concrete fix. Be concise and technical."
)

# ─────────────────────────────────────────────
# HELPERS (unchanged from v4)
# ─────────────────────────────────────────────

def canonicalize_function(text):
    """Normalize only non-semantic line-ending/trailing-space differences."""
    normalized = str(text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    return re.sub(r"[ \t]+$", "", normalized, flags=re.MULTILINE)


def sha256(text):
    return hashlib.sha256(canonicalize_function(text).encode("utf-8")).hexdigest()


def normalize_cwe_id(value):
    """Return a canonical CWE ID (for example, CWE-078 -> CWE-78)."""
    raw = str(value or "").strip()
    match = CWE_ID_RE.fullmatch(raw)
    return f"CWE-{int(match.group(1))}" if match else raw


def get_cwe_ids(entry):
    values = entry.get("cwe_ids") or []
    if not isinstance(values, (list, tuple, set)):
        values = [values]
    result = []
    for value in values:
        normalized = normalize_cwe_id(value)
        if normalized and normalized not in result:
            result.append(normalized)
    return result

def is_cpp(entry):
    ext = os.path.splitext(entry.get("file_path", ""))[1].lower()
    return ext in CPP_EXTENSIONS

def get_label(entry):
    val = entry.get("is_vul")
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, (int, float)) and val in (0, 1):
        return int(val)
    if isinstance(val, str):
        normalized = val.strip().casefold()
        if normalized in {"1", "true", "vulnerable", "vuln"}:
            return 1
        if normalized in {"0", "false", "clean", "safe"}:
            return 0
    return -1

def get_func(entry):
    label = get_label(entry)
    if label == 1:
        return (entry.get("func_before") or "").strip()
    else:
        return (entry.get("func") or "").strip()

def get_fix(entry):
    return (entry.get("func") or "").strip()

def get_cwe(entry):
    ids = get_cwe_ids(entry)
    return ", ".join(ids) if ids else "unknown"

def get_commit_msg(entry):
    return (entry.get("commit_msg") or "").strip()

def is_allowed_cwe(entry):
    ids = [cwe for cwe in get_cwe_ids(entry) if not BLOCKED_CWE.search(cwe)]
    return any(cwe in ALLOWED_CWE_IDS for cwe in ids)


def deduplicate_entries(entries):
    """Deduplicate functions and drop hashes carrying contradictory labels."""
    first_by_hash = {}
    labels_by_hash = defaultdict(set)
    empty = 0

    for entry in entries:
        func = get_func(entry)
        if not func:
            empty += 1
            continue
        digest = sha256(func)
        labels_by_hash[digest].add(get_label(entry))
        first_by_hash.setdefault(digest, entry)

    conflicting = {
        digest for digest, labels in labels_by_hash.items()
        if len(labels) > 1 or -1 in labels
    }
    unique = [
        entry for digest, entry in first_by_hash.items()
        if digest not in conflicting
    ]
    stats = {
        "duplicates": len(entries) - empty - len(first_by_hash),
        "conflicting_hashes": len(conflicting),
        "empty_functions": empty,
    }
    return unique, stats

# ─────────────────────────────────────────────
# STAGE 1: Load and filter MegaVul
# ─────────────────────────────────────────────

def load_megavul(path):
    print(f"\n[1/6] Loading MegaVul from {path}...")
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    print(f"      Raw entries: {len(raw):,}")

    stats = Counter()
    kept = []

    for entry in tqdm(raw, desc="Filtering MegaVul"):
        if not is_cpp(entry):
            stats["dropped_not_cpp"] += 1
            continue
        label = get_label(entry)
        if label == -1:
            stats["dropped_no_label"] += 1
            continue
        func = get_func(entry)
        if not func:
            stats["dropped_no_func"] += 1
            continue
        if label == 1 and not is_allowed_cwe(entry):
            stats["dropped_cwe_other"] += 1
            continue
        stats["kept"] += 1
        stats[f"label_{label}"] += 1
        kept.append(entry)

    print(f"      After filter: {stats['kept']:,} "
          f"(vuln={stats['label_1']:,}, clean={stats['label_0']:,})")
    return kept, dict(stats)

# ─────────────────────────────────────────────
# STAGE 2: CWE-targeted resampling of MegaVul
# ─────────────────────────────────────────────

def targeted_resample(entries, seed=RANDOM_SEED):
    print(f"\n[2/6] CWE-targeted resampling...")
    rng = random.Random(seed)

    # Separate vulnerable entries by CWE
    vuln_by_cwe = defaultdict(list)
    clean_entries = []

    for e in entries:
        label = get_label(e)
        if label == 0:
            clean_entries.append(e)
            continue
        cwe_str = get_cwe(e)
        # Use first CWE for bucketing
        first_cwe = cwe_str.split(",")[0].strip()
        vuln_by_cwe[first_cwe].append(e)

    # Print CWE distribution
    print("      CWE distribution (top 10):")
    for cwe, samples in sorted(vuln_by_cwe.items(), key=lambda x: -len(x[1]))[:10]:
        tag = " ← WEAK (keep all)" if cwe in WEAK_CWES else f" (cap {MAX_STRONG})"
        print(f"        {cwe}: {len(samples):,}{tag}")

    # Resample
    resampled_vuln = []
    for cwe, samples in vuln_by_cwe.items():
        if cwe in WEAK_CWES:
            resampled_vuln.extend(samples)  # keep all weak CWE samples
        else:
            rng.shuffle(samples)
            resampled_vuln.extend(samples[:MAX_STRONG])  # cap strong CWEs

    print(f"      After resampling: {len(resampled_vuln):,} vuln, "
          f"{len(clean_entries):,} clean")
    return resampled_vuln, clean_entries

# ─────────────────────────────────────────────
# STAGE 3: Load DiverseVul (80% train, 20% held out)
# ─────────────────────────────────────────────

def load_diversevul(seed=RANDOM_SEED, revision=None, allow_missing=False):
    """
    Load DiverseVul from HuggingFace. Uses 80% for training, holds out 20%.
    The held-out 20% is saved separately as diversevul_test.jsonl for benchmarking.
    """
    print(f"\n[3/6] Loading DiverseVul from HuggingFace...")
    try:
        from datasets import load_dataset
        kwargs = {"split": "test"}
        if revision:
            kwargs["revision"] = revision
        dv = load_dataset(DIVERSEVUL_DATASET, **kwargs)
        dv_list = list(dv)
        print(f"      Loaded {len(dv_list):,} DiverseVul entries")
    except Exception as e:
        message = f"Could not load {DIVERSEVUL_DATASET}: {e}"
        if allow_missing:
            print(f"      WARNING: {message}")
            print("      Continuing because --allow-missing-diversevul was set.")
            return [], []
        raise RuntimeError(
            f"{message}. Install dependencies or explicitly use "
            "--skip-diversevul/--allow-missing-diversevul; silently changing "
            "the training corpus would make the run non-reproducible."
        ) from e

    # Filter: C/C++ only, known CWE, non-empty function
    filtered = []
    invalid_targets = 0
    for s in tqdm(dv_list, desc="Filtering DiverseVul"):
        # DiverseVul uses 'func' and 'target' (1=vuln, 0=clean)
        func = (s.get("func") or "").strip()
        if len(func) < 50:
            continue
        label = get_label({"is_vul": s.get("target")})
        if label == -1:
            invalid_targets += 1
            continue
        # Accept all entries — NVD-CWE entries are normalized to CWE-unknown
        # Classifier only needs vuln/clean label, not a specific CWE
        cwe = s.get("cwe_id") or ""
        if "NVD-CWE-noinfo" in cwe or "NVD-CWE-Other" in cwe or not cwe:
            cwe = "CWE-unknown"
        else:
            cwe = normalize_cwe_id(cwe)
        filtered.append({
            "is_vul":      bool(label),
            "func":        func,
            "func_before": func if label else None,
            "cwe_ids":     [cwe],
            "commit_msg":  s.get("message", ""),
            "func_name":   s.get("func_name", ""),
            "repo_name":   s.get("project", ""),
            "cve_id":      s.get("cve_id", ""),
            "file_path":   s.get("file_path") or "diversevul.c",
            "_source":     "diversevul",
        })

    filtered, dedup_stats = deduplicate_entries(filtered)
    print(f"      After filter/dedup: {len(filtered):,} entries "
          f"({dedup_stats['duplicates']:,} duplicates, "
          f"{dedup_stats['conflicting_hashes']:,} conflicting hashes, "
          f"{invalid_targets:,} invalid targets removed)")

    # 80/20 split — deterministic
    rng = random.Random(seed)
    rng.shuffle(filtered)
    split = int(len(filtered) * DIVERSEVUL_TRAIN_RATIO)
    dv_train = filtered[:split]
    dv_test  = filtered[split:]

    print(f"      DiverseVul train: {len(dv_train):,} | held-out test: {len(dv_test):,}")

    return dv_train, dv_test

# ─────────────────────────────────────────────
# STAGE 4: Extract hard negatives from test corpus
# ─────────────────────────────────────────────

def extract_hard_negatives(corpus_dir):
    """
    Extract function-level examples from your test corpus:
    - synthetic/ files → labeled vulnerable
    - clean/ files → labeled clean (hard negatives)
    The returned examples are unique inputs. The previous 3x list repetition was
    removed because the pipeline immediately deduplicated it, so it never changed
    the generated training set.
    """
    print(f"\n[4/6] Extracting hard negatives from {corpus_dir}...")

    # Simple function extractor
    func_pattern = re.compile(
        r'(?:(?:void|int|char\s*\*|bool|size_t|unsigned\s+\w+|struct\s+\w+\s*\*?)\s+'
        r'\w+\s*\([^)]*\)\s*\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\})',
        re.DOTALL
    )

    hard_neg_entries = []

    # Vulnerable functions from synthetic/
    synthetic_dir = os.path.join(corpus_dir, "synthetic")
    if os.path.exists(synthetic_dir):
        for fname in sorted(os.listdir(synthetic_dir)):
            if Path(fname).suffix.lower() not in CPP_EXTENSIONS:
                continue
            cwe_match = re.search(r'cwe(\d+)', fname, re.IGNORECASE)
            if not cwe_match:
                continue
            cwe = f"CWE-{cwe_match.group(1)}"
            fpath = os.path.join(synthetic_dir, fname)
            with open(fpath, "r", encoding="utf-8") as f:
                content = f.read()
            funcs = func_pattern.findall(content)
            for func in funcs:
                func = func.strip()
                if len(func) < 30:
                    continue
                hard_neg_entries.append({
                    "is_vul":     True,
                    "func":       func,
                    "func_before": func,
                    "cwe_ids":    [cwe],
                    "commit_msg": f"Contains {cwe} vulnerability",
                    "func_name":  "",
                    "repo_name":  "vulsdetector-synthetic",
                    "cve_id":     "",
                    "file_path":  fname,
                    "_source":    "hard_negative",
                })

    # Clean functions from clean/
    clean_dir = os.path.join(corpus_dir, "clean")
    if os.path.exists(clean_dir):
        for fname in sorted(os.listdir(clean_dir)):
            if Path(fname).suffix.lower() not in CPP_EXTENSIONS:
                continue
            fpath = os.path.join(clean_dir, fname)
            with open(fpath, "r", encoding="utf-8") as f:
                content = f.read()
            funcs = func_pattern.findall(content)
            for func in funcs:
                func = func.strip()
                if len(func) < 30:
                    continue
                hard_neg_entries.append({
                    "is_vul":     False,
                    "func":       func,
                    "func_before": None,
                    "cwe_ids":    [],
                    "commit_msg": "",
                    "func_name":  "",
                    "repo_name":  "vulsdetector-clean",
                    "cve_id":     "",
                    "file_path":  fname,
                    "_source":    "hard_negative",
                })

    vuln_count  = sum(1 for e in hard_neg_entries if e["is_vul"])
    clean_count = sum(1 for e in hard_neg_entries if not e["is_vul"])
    print(f"      Extracted {len(hard_neg_entries):,} hard negative examples "
          f"(vuln={vuln_count}, clean={clean_count})")

    return hard_neg_entries

# ─────────────────────────────────────────────
# STAGE 5: Deduplicate + balance + split
# ─────────────────────────────────────────────

def deduplicate(entries, return_stats=False):
    print(f"\n[5/6] Deduplicating by function hash...")
    unique, stats = deduplicate_entries(entries)
    print(f"      Removed {stats['duplicates']:,} duplicates, "
          f"{stats['conflicting_hashes']:,} contradictory-label hashes, and "
          f"{stats['empty_functions']:,} empty functions "
          f"-> {len(unique):,} unique entries")
    return (unique, stats) if return_stats else unique

def balance(entries, ratio=BALANCE_RATIO, seed=RANDOM_SEED):
    print(f"\n      Balancing 1:{ratio}...")
    rng = random.Random(seed)
    vuln  = [e for e in entries if get_label(e) == 1]
    clean = [e for e in entries if get_label(e) == 0]
    print(f"      Before: vuln={len(vuln):,}, clean={len(clean):,}")

    target_clean = len(vuln) * ratio
    if len(clean) > target_clean:
        clean = rng.sample(clean, int(target_clean))

    balanced = vuln + clean
    rng.shuffle(balanced)
    print(f"      After:  vuln={len(vuln):,}, clean={len(clean):,}, "
          f"total={len(balanced):,}")
    return balanced

def stratified_split(entries, ratios=SPLIT_RATIOS, seed=RANDOM_SEED):
    print(f"      Stratified split {ratios}...")
    if len(ratios) != 3 or any(r < 0 for r in ratios) or abs(sum(ratios) - 1.0) > 1e-9:
        raise ValueError("Split ratios must be three non-negative values summing to 1.0")
    rng = random.Random(seed)
    by_label = defaultdict(list)
    for e in entries:
        by_label[get_label(e)].append(e)

    train, val, test = [], [], []
    for label, group in by_label.items():
        rng.shuffle(group)
        n       = len(group)
        n_train = int(n * ratios[0])
        n_val   = int(n * ratios[1])
        train  += group[:n_train]
        val    += group[n_train:n_train + n_val]
        test   += group[n_train + n_val:]

    rng.shuffle(train); rng.shuffle(val); rng.shuffle(test)
    print(f"      train={len(train):,}  val={len(val):,}  test={len(test):,}")
    return train, val, test


def remove_hash_overlaps(entries, excluded_entries):
    """Remove training candidates that exactly overlap a held-out benchmark."""
    excluded_hashes = {sha256(get_func(entry)) for entry in excluded_entries if get_func(entry)}
    kept = [entry for entry in entries if sha256(get_func(entry)) not in excluded_hashes]
    return kept, len(entries) - len(kept)


def assert_disjoint_splits(named_splits):
    hashes = {
        name: {sha256(get_func(entry)) for entry in entries if get_func(entry)}
        for name, entries in named_splits.items()
    }
    names = list(hashes)
    for index, left in enumerate(names):
        for right in names[index + 1:]:
            overlap = hashes[left] & hashes[right]
            if overlap:
                raise ValueError(
                    f"Data leakage detected: {len(overlap)} function hashes overlap "
                    f"between {left} and {right}"
                )

# ─────────────────────────────────────────────
# STAGE 6: Format and write
# ─────────────────────────────────────────────

def format_classifier(entry):
    func  = get_func(entry)
    label = get_label(entry)
    cwe   = get_cwe(entry)

    user_msg      = f"Classify this C/C++ function:\n\n```cpp\n{func}\n```"
    assistant_msg = "vulnerable" if label == 1 else "clean"

    return {
        "messages": [
            {"role": "system",    "content": CLASSIFIER_SYSTEM},
            {"role": "user",      "content": user_msg},
            {"role": "assistant", "content": assistant_msg},
        ],
        "meta": {
            "label":   label,
            "cwe":     cwe,
            "hash":    sha256(func),
            "source":  entry.get("_source", "megavul"),
            "cve":     entry.get("cve_id", ""),
        }
    }

def format_explainer(entry):
    label = get_label(entry)
    if label == 0:
        return None

    func       = get_func(entry)
    fix        = get_fix(entry)
    cwe        = get_cwe(entry)
    commit_msg = get_commit_msg(entry)

    explanation = commit_msg[:600] if commit_msg else f"This function contains a {cwe} vulnerability."

    user_parts = [f"CWE: {cwe}", f"Vulnerable function:\n```cpp\n{func}\n```"]
    if fix and fix != func:
        user_parts.append(f"Fixed version:\n```cpp\n{fix}\n```")
    if commit_msg:
        user_parts.append(f"Commit message: {commit_msg[:300]}")
    user_msg  = "\n\n".join(user_parts)
    user_msg += "\n\nExplain the vulnerability and taint flow, then suggest a fix."

    assistant_msg = json.dumps({
        "cwe": cwe,
        "explanation": explanation,
        "taint_flow": {
            "source":     "user-controlled input parameter",
            "propagator": "assignment / arithmetic / memory operation",
            "sink":       "memory write / system call / output"
        },
        "fix_suggestion": (fix[:500] if fix and fix != func
                          else "Apply bounds checking and validate all inputs before use."),
        "commit_hint": commit_msg[:200] if commit_msg else ""
    }, indent=2)

    return {
        "messages": [
            {"role": "system",    "content": EXPLAINER_SYSTEM},
            {"role": "user",      "content": user_msg},
            {"role": "assistant", "content": assistant_msg},
        ],
        "meta": {
            "label":   label,
            "cwe":     cwe,
            "hash":    sha256(func),
            "source":  entry.get("_source", "megavul"),
            "cve":     entry.get("cve_id", ""),
        }
    }

def write_jsonl(records, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", newline="\n", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as f:
            tmp_path = Path(f.name)
            for record in records:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    finally:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink()
    print(f"        Wrote {len(records):,} -> {path}")


def write_json(data, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", newline="\n", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as f:
            tmp_path = Path(f.name)
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    finally:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink()

def format_and_write(split_name, entries, out_base):
    clf  = [format_classifier(e) for e in entries]
    # Explainer: only use entries with a known CWE — CWE-unknown entries
    # (mostly DiverseVul with NVD-CWE labels) produce generic placeholder
    # taint flows that hurt explainer quality
    expl = [r for r in (format_explainer(e) for e in entries
            if get_cwe(e) != "CWE-unknown") if r is not None]
    write_jsonl(clf,  os.path.join(out_base, "classifier", f"{split_name}.jsonl"))
    write_jsonl(expl, os.path.join(out_base, "explainer",  f"{split_name}.jsonl"))
    return len(clf), len(expl)

# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Build VulsDetector v5 training datasets.")
    parser.add_argument("--megavul", type=Path, default=MEGAVUL_PATH,
                        help=f"MegaVul JSON input (default: {MEGAVUL_PATH})")
    parser.add_argument("--hard-negative-dir", type=Path, default=HARD_NEG_DIR,
                        help=f"Curated test-corpus root (default: {HARD_NEG_DIR})")
    parser.add_argument("--output-dir", type=Path, default=OUTPUT_DIR,
                        help=f"Output directory (default: {OUTPUT_DIR})")
    parser.add_argument("--seed", type=int, default=RANDOM_SEED)
    parser.add_argument("--balance-ratio", type=float, default=BALANCE_RATIO,
                        help="Clean examples per vulnerable example")
    parser.add_argument("--diversevul-revision",
                        default=os.environ.get("DIVERSEVUL_REVISION"),
                        help="Optional Hugging Face dataset revision/commit to pin")
    parser.add_argument("--skip-diversevul", action="store_true",
                        help="Explicitly build without DiverseVul (offline runs)")
    parser.add_argument("--allow-missing-diversevul", action="store_true",
                        help="Continue if DiverseVul cannot be downloaded")
    parser.add_argument("--skip-hard-negatives", action="store_true",
                        help="Do not include curated test-corpus examples")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    print("=" * 65)
    print("  VulsDetector -- Preprocessing Pipeline  (v5)")
    print("  MegaVul (targeted) + DiverseVul 80% + Hard Negatives")
    print("=" * 65)

    if args.balance_ratio < 0:
        raise ValueError("--balance-ratio must be non-negative")
    if not args.megavul.is_file():
        raise FileNotFoundError(f"MegaVul input not found: {args.megavul}")

    megavul_entries, filter_stats = load_megavul(args.megavul)
    vuln_resampled, clean_megavul = targeted_resample(megavul_entries, seed=args.seed)

    if args.skip_diversevul:
        print("\n[3/6] DiverseVul explicitly skipped.")
        dv_train, dv_test = [], []
    else:
        dv_train, dv_test = load_diversevul(
            seed=args.seed,
            revision=args.diversevul_revision,
            allow_missing=args.allow_missing_diversevul,
        )

    if dv_test:
        dv_test_formatted = [format_classifier(e) for e in dv_test]
        write_jsonl(dv_test_formatted, args.output_dir / "diversevul_test.jsonl")
        print(f"      Saved {len(dv_test_formatted):,} held-out DiverseVul examples "
              "-> diversevul_test.jsonl")

    if args.skip_hard_negatives:
        print("\n[4/6] Curated test-corpus examples explicitly skipped.")
        hard_negatives = []
    else:
        hard_negatives = extract_hard_negatives(args.hard_negative_dir)

    print("\n[5/6] Combining all sources...")
    dv_vuln = [e for e in dv_train if get_label(e) == 1]
    dv_clean = [e for e in dv_train if get_label(e) == 0]
    hn_vuln = [e for e in hard_negatives if get_label(e) == 1]
    hn_clean = [e for e in hard_negatives if get_label(e) == 0]
    all_vuln = vuln_resampled + dv_vuln + hn_vuln
    all_clean = clean_megavul + dv_clean + hn_clean

    print("      Sources:")
    print(f"        MegaVul vuln (resampled) : {len(vuln_resampled):,}")
    print(f"        MegaVul clean            : {len(clean_megavul):,}")
    print(f"        DiverseVul vuln          : {len(dv_vuln):,}")
    print(f"        DiverseVul clean         : {len(dv_clean):,}")
    print(f"        Hard neg vuln            : {len(hn_vuln):,}")
    print(f"        Hard neg clean           : {len(hn_clean):,}")

    all_entries, heldout_overlaps_removed = remove_hash_overlaps(
        all_vuln + all_clean, dv_test
    )
    if heldout_overlaps_removed:
        print(f"      Removed {heldout_overlaps_removed:,} training candidates that "
              "overlapped the held-out DiverseVul benchmark")

    unique, dedup_stats = deduplicate(all_entries, return_stats=True)
    balanced = balance(unique, ratio=args.balance_ratio, seed=args.seed)
    train, val, test = stratified_split(balanced, seed=args.seed)
    assert_disjoint_splits({
        "train": train,
        "validation": val,
        "test": test,
        "diversevul_held_out": dv_test,
    })

    print("\n[6/6] Formatting and writing JSONL files...")
    c_tr, e_tr = format_and_write("train", train, args.output_dir)
    c_v, e_v = format_and_write("val", val, args.output_dir)
    c_te, e_te = format_and_write("test", test, args.output_dir)

    print("\n      Writing DiverseVul-only classifier split (for v1 continued fine-tuning)...")
    dv_only_train = [e for e in train if e.get("_source") == "diversevul"]
    dv_only_val = [e for e in val if e.get("_source") == "diversevul"]
    write_jsonl([format_classifier(e) for e in dv_only_train],
                args.output_dir / "classifier" / "diversevul_only_train.jsonl")
    write_jsonl([format_classifier(e) for e in dv_only_val],
                args.output_dir / "classifier" / "diversevul_only_val.jsonl")

    stats = {
        "config": {
            "megavul": str(args.megavul.resolve()),
            "hard_negative_dir": str(args.hard_negative_dir.resolve()),
            "output_dir": str(args.output_dir.resolve()),
            "seed": args.seed,
            "balance_ratio": args.balance_ratio,
            "split_ratios": SPLIT_RATIOS,
            "diversevul_dataset": DIVERSEVUL_DATASET,
            "diversevul_revision": args.diversevul_revision,
            "skip_diversevul": args.skip_diversevul,
            "skip_hard_negatives": args.skip_hard_negatives,
        },
        "filter": filter_stats,
        "vuln_resampled": len(vuln_resampled),
        "diversevul_train": len(dv_train),
        "diversevul_held_out": len(dv_test),
        "hard_negatives": len(hard_negatives),
        "heldout_overlaps_removed": heldout_overlaps_removed,
        "dedup": dedup_stats,
        "total_after_dedup": len(unique),
        "total_balanced": len(balanced),
        "splits": {"train": len(train), "val": len(val), "test": len(test)},
        "classifier_records": {"train": c_tr, "val": c_v, "test": c_te},
        "explainer_records": {"train": e_tr, "val": e_v, "test": e_te},
    }
    write_json(stats, args.output_dir / "stats.json")

    print("\n" + "=" * 65)
    print("  DONE")
    print(f"  Classifier : train={c_tr:,}  val={c_v:,}  test={c_te:,}")
    print(f"  Explainer  : train={e_tr:,}  val={e_v:,}  test={e_te:,}")
    print(f"  DiverseVul held-out test: {len(dv_test):,}")
    print(f"  Output dir : {args.output_dir}")
    print("=" * 65)

if __name__ == "__main__":
    main()
