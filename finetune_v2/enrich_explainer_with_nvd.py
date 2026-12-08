"""
enrich_explainer_with_nvd.py  (v2 - NVD API 2.0)
=================================================
VulsDetector FYP - Replace placeholder explanations with real NVD descriptions.

NVD deprecated JSON 1.1 bulk feeds in 2023. This uses NVD REST API 2.0.
No API key required (5 req/30s free). Key = 10x faster (50 req/30s).

Strategy: only fetch CVE IDs that appear in your explainer JSONL files.

Inputs  : D:/fyp/processed/explainer/{train,val,test}.jsonl
Outputs : D:/fyp/processed/explainer_enriched/{train,val,test}.jsonl
Cache   : D:/fyp/nvd_cache/cve_lookup.json  (reused on re-run)

Optional free API key: https://nvd.nist.gov/developers/request-an-api-key
    set NVD_API_KEY=your-key
    python enrich_explainer_with_nvd.py
"""

import json, os, re, sys, time
from pathlib import Path
from collections import Counter
import requests
try:
    from tqdm import tqdm
except ImportError:
    class _PlainProgress:
        @staticmethod
        def write(message):
            print(message)

        def __init__(self, iterable=None, **_kwargs):
            self._iterable = iterable

        def __iter__(self):
            return iter(self._iterable) if self._iterable is not None else iter(())

    def tqdm(iterable=None, **kwargs):
        if iterable is None:
            return _PlainProgress()
        return _PlainProgress(iterable, **kwargs)

INPUT_DIR  = Path(r"D:\fyp\processed_v5\explainer")
OUTPUT_DIR = Path(r"D:\fyp\processed_v5\explainer_enriched")
NVD_CACHE  = Path(r"D:\fyp\nvd_cache")
CACHE_FILE = NVD_CACHE / "cve_lookup.json"

NVD_API_URL    = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY    = os.environ.get("NVD_API_KEY", "")
SLEEP_SECS     = 0.7 if NVD_API_KEY else 6.5
MIN_DESC_LEN   = 30
REJECT_MARKERS = ("** REJECT **", "** DISPUTED **", "** UNSUPPORTED", "Rejected reason")
CVE_RE         = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def load_cache():
    if CACHE_FILE.exists():
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        print(f"      Loaded {len(d):,} cached CVE descriptions")
        return d
    return {}

def save_cache(lookup):
    NVD_CACHE.mkdir(parents=True, exist_ok=True)
    with open(CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(lookup, f, indent=2)

def extract_cve_ids(meta):
    v = meta.get("cve", "")
    if not v:
        return []
    s = " ".join(str(c) for c in v) if isinstance(v, list) else str(v)
    return list(dict.fromkeys(m.upper() for m in CVE_RE.findall(s)))

def collect_all_cve_ids():
    ids = set()
    for split in ("train", "val", "test"):
        p = INPUT_DIR / f"{split}.jsonl"
        if not p.exists():
            continue
        with open(p, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    for cid in extract_cve_ids(json.loads(line).get("meta", {})):
                        ids.add(cid)
                except Exception:
                    pass
    return ids

def fetch_cve(cve_id, session, headers):
    for attempt in range(3):
        try:
            r = session.get(NVD_API_URL, params={"cveId": cve_id},
                            headers=headers, timeout=30)
            if r.status_code in (429, 403):
                wait = 35 + attempt * 10
                tqdm.write(f"  Rate limited. Sleeping {wait}s...")
                time.sleep(wait)
                continue
            r.raise_for_status()
            vulns = r.json().get("vulnerabilities", [])
            if not vulns:
                return None
            descs   = vulns[0].get("cve", {}).get("descriptions", [])
            english = next((d["value"] for d in descs if d.get("lang") == "en"), "")
            if len(english) < MIN_DESC_LEN:
                return None
            if any(m in english for m in REJECT_MARKERS):
                return None
            return english.strip()
        except Exception:
            time.sleep(10)
    return None

def build_cve_lookup(all_cve_ids):
    lookup  = load_cache()
    missing = [c for c in sorted(all_cve_ids) if c not in lookup]
    if not missing:
        print(f"      All {len(all_cve_ids):,} CVEs already cached.")
        return lookup
    est = (len(missing) * SLEEP_SECS) / 60
    if NVD_API_KEY:
        print(f"      API key found. ~{est:.0f} min for {len(missing):,} CVEs.")
    else:
        print(f"      No API key — rate: 5 req/30s. ~{est:.0f} min for {len(missing):,} CVEs.")
        print(f"      Tip: free key at https://nvd.nist.gov/developers/request-an-api-key")
        print(f"           set NVD_API_KEY=your-key  →  cuts time to ~{est/9:.0f} min")
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    session = requests.Session()
    failed  = 0
    for i, cve_id in enumerate(tqdm(missing, desc="      Fetching")):
        desc = fetch_cve(cve_id, session, headers)
        if desc:
            lookup[cve_id] = desc
        else:
            failed += 1
        time.sleep(SLEEP_SECS)
        if (i + 1) % 100 == 0:
            save_cache(lookup)
    save_cache(lookup)
    print(f"      Done: {len(missing)-failed:,} fetched, {failed:,} not in NVD")
    return lookup

def enrich_record(record, lookup, stats):
    cve_ids = extract_cve_ids(record.get("meta", {}))
    desc, used = None, None
    for cid in cve_ids:
        if cid in lookup:
            desc, used = lookup[cid], cid
            break
    if not desc:
        stats["no_nvd_match"] += 1
        return None
    for msg in record.get("messages", []):
        if msg.get("role") != "assistant":
            continue
        try:
            payload = json.loads(msg["content"])
        except Exception:
            stats["bad_json"] += 1
            return None
        payload["explanation"] = desc
        msg["content"] = json.dumps(payload, indent=2)
    record["meta"]["nvd_cve"]         = used
    record["meta"]["nvd_description"] = True
    stats["enriched"] += 1
    return record

def enrich_file(in_path, out_path, lookup):
    stats = Counter()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    total = sum(1 for _ in open(in_path, "r", encoding="utf-8"))
    with open(in_path, "r", encoding="utf-8") as fin, \
         open(out_path, "w", encoding="utf-8") as fout:
        for line in tqdm(fin, total=total, desc=f"      {in_path.name}"):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except Exception:
                stats["bad_input"] += 1
                continue
            stats["total"] += 1
            enriched = enrich_record(record, lookup, stats)
            if enriched:
                fout.write(json.dumps(enriched, ensure_ascii=False) + "\n")
    return stats

def main():
    print("=" * 60)
    print("  VulsDetector — NVD Enrichment v2 (API 2.0)")
    print("=" * 60)

    if not INPUT_DIR.exists():
        sys.exit(f"Not found: {INPUT_DIR}")

    print(f"\n[1/3] Collecting CVE IDs ...")
    all_cve_ids = collect_all_cve_ids()
    print(f"      {len(all_cve_ids):,} unique CVE IDs across all splits")

    if not all_cve_ids:
        sys.exit("No CVE IDs found in meta fields.")

    print(f"\n[2/3] Fetching NVD descriptions ...")
    lookup = build_cve_lookup(all_cve_ids)
    print(f"      Lookup: {len(lookup):,} CVEs with descriptions")

    print(f"\n[3/3] Enriching JSONL files ...")
    all_stats = {}
    for split in ("train", "val", "test"):
        in_p  = INPUT_DIR  / f"{split}.jsonl"
        out_p = OUTPUT_DIR / f"{split}.jsonl"
        if not in_p.exists():
            continue
        s = enrich_file(in_p, out_p, lookup)
        all_stats[split] = dict(s)
        pct = 100 * s["enriched"] / s["total"] if s["total"] else 0
        print(f"        {split}: {s['enriched']:,}/{s['total']:,} kept ({pct:.1f}%)")

    print("\n" + "=" * 60)
    print("  DONE")
    print(f"  Output : {OUTPUT_DIR}")
    print(f"  Cache  : {CACHE_FILE}")
    print("=" * 60)
    print("\nNext steps:")
    print("  1. Open explainer_enriched/train.jsonl — verify 'explanation'")
    print("     now has real NVD text (not 'This function contains...')")
    print("  2. Upload explainer_enriched/ to Kaggle as new dataset.")
    print("  3. Update DATASET_BASE in explainer notebook and retrain.")

    with open(OUTPUT_DIR / "enrichment_stats.json", "w") as f:
        json.dump(all_stats, f, indent=2)

if __name__ == "__main__":
    main()
