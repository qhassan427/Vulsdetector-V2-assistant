import argparse
import csv
import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path


CLASSIFIER_SYSTEM = (
    "You are a C/C++ vulnerability classifier. Given a function, respond with exactly one word: "
    "'vulnerable' if it contains a security vulnerability, or 'clean' if it does not."
)

SOURCE_DIRS = ("clean", "synthetic", "cve-samples")
SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}
EXPECTED_CWE_ALIASES = {
    "synthetic/cwe122_heap_overflow.cpp": {"CWE-119", "CWE-122"},
    "synthetic/cwe125_oob_read.cpp": {"CWE-119", "CWE-125"},
}


def extract_cwe(value):
    if isinstance(value, list) and value:
        value = value[0]
    match = re.search(r"CWE-\d+", str(value or ""), re.IGNORECASE)
    return match.group(0).upper() if match else "CWE-unknown"


def expected_cwe(path):
    if path.parent.name == "clean":
        return "NONE"
    match = re.search(r"cwe(\d+)", path.name, re.IGNORECASE)
    if match:
        return f"CWE-{int(match.group(1))}"
    if path.name.lower().startswith("cve_"):
        return "CVE"
    return "UNKNOWN"


def expected_cwe_set(corpus_root, path):
    normalized = path.relative_to(corpus_root).as_posix()
    expected = expected_cwe(path)
    return EXPECTED_CWE_ALIASES.get(normalized, {expected})


def iter_source_files(corpus_root):
    for dirname in SOURCE_DIRS:
        folder = corpus_root / dirname
        if not folder.exists():
            continue
        for path in sorted(folder.iterdir()):
            if path.is_file() and path.suffix.lower() in SOURCE_SUFFIXES:
                yield path


def run_semgrep(path, semgrep_command, rules_path):
    cmd = [
        semgrep_command,
        "--config",
        str(rules_path),
        "--json",
        "--metrics=off",
        "--disable-version-check",
        str(path),
    ]
    try:
        completed = subprocess.run(
            cmd,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=75,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Semgrep timed out after 75s for {path}") from exc
    if not completed.stdout.strip():
        if completed.returncode not in (0, 1):
            raise RuntimeError((completed.stderr or completed.stdout or "Semgrep failed").strip())
        return []
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Could not parse Semgrep JSON for {path}: {exc}") from exc

    findings = []
    for result in payload.get("results", []):
        extra = result.get("extra", {})
        metadata = extra.get("metadata", {})
        findings.append(
            {
                "file": str(path),
                "startLine": int(result.get("start", {}).get("line", 1)),
                "endLine": int(result.get("end", {}).get("line", result.get("start", {}).get("line", 1))),
                "ruleId": result.get("check_id", ""),
                "cwe": extract_cwe(metadata.get("cwe") or result.get("check_id", "")),
                "message": clean_display_text(extra.get("message", "")),
                "confidence": metadata.get("confidence", ""),
            }
        )
    return findings


def deduplicate_findings(findings):
    seen = {}
    for finding in findings:
        key = (finding["startLine"], finding["endLine"])
        existing = seen.get(key)
        if existing is None or (existing["cwe"] == "CWE-unknown" and finding["cwe"] != "CWE-unknown"):
            seen[key] = finding
    return list(seen.values())


def read_lines(path):
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def extract_function_source(lines, start_line):
    func_start = max(0, start_line - 1)
    while func_start > 0:
        line = lines[func_start]
        signature_like = re.search(r"\)\s*\{?\s*$", line) or re.search(r"^\s*\w[\w\s*]*\w\s*\([^)]*\)\s*\{?\s*$", line)
        if signature_like:
            next_has_brace = func_start + 1 < len(lines) and lines[func_start + 1].strip().startswith("{")
            if "{" in line or next_has_brace:
                break
        func_start -= 1

    depth = 0
    started = False
    func_end = func_start
    for i in range(func_start, len(lines)):
        for ch in lines[i]:
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
        if started and depth == 0:
            func_end = i
            break
    return "\n".join(lines[func_start : func_end + 1])


def extract_line_range_source(lines, start_line, end_line):
    start = max(0, start_line - 1)
    end = min(len(lines), max(start_line, end_line))
    return "\n".join(lines[start:end])


def get_first_call_argument(code, function_name):
    match = re.search(rf"\b{re.escape(function_name)}\s*\(\s*([A-Za-z_]\w*)", code or "")
    return match.group(1) if match else None


def writes_into_stack_array(finding, function_name):
    destination = get_first_call_argument(finding.get("findingCode", ""), function_name)
    if not destination:
        return False
    return bool(re.search(rf"\b(?:char|unsigned\s+char|signed\s+char)\s+{re.escape(destination)}\s*\[", finding.get("code", "")))


def normalize_expression(value):
    return re.sub(r"[()\s]+", "", value or "")


def get_memset_arguments(code):
    match = re.search(r"\bmemset\s*\(\s*([A-Za-z_]\w*)\s*,\s*[^,]+,\s*([^)]+)\)", code or "")
    if not match:
        return None
    return {"destination": match.group(1), "size": match.group(2).strip()}


def memset_size_matches_allocation(finding):
    args = get_memset_arguments(finding.get("findingCode", ""))
    if not args:
        return False
    destination = re.escape(args["destination"])
    size = normalize_expression(args["size"])
    matches = re.finditer(rf"\b{destination}\s*=\s*(?:\([^)]*\)\s*)?malloc\s*\(([^;]+)\)", finding.get("code", ""))
    return any(normalize_expression(match.group(1)) == size for match in matches)

def is_high_confidence(finding):
    cwe = finding["cwe"].upper()
    rule_id = finding["ruleId"].lower()
    definitive_cwes = {"CWE-416", "CWE-415", "CWE-121", "CWE-476", "CWE-134", "CWE-78"}
    return (
        cwe in definitive_cwes
        or ("memset-overflow" in rule_id and not memset_size_matches_allocation(finding))
        or "strncpy-no-null-term" in rule_id
        or "unbounded-indexed-write" in rule_id
        or "pointer-increment-write" in rule_id
        or "length-subtraction-as-size" in rule_id
        or (cwe == "CWE-120" and writes_into_stack_array(finding, "strcpy"))
        or ("memcpy-no-bounds" in rule_id and writes_into_stack_array(finding, "memcpy"))
        or "malloc-multiplication" in rule_id
        or ("sprintf-unsafe" in rule_id and writes_into_stack_array(finding, "sprintf"))
        or "printf-non-literal" in rule_id
        or "system-non-literal" in rule_id
        or "double-free" in rule_id
        or "use-after-free" in rule_id
    )


def clean_display_text(value):
    return (
        str(value or "")
        .replace("ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â", "-")
        .replace("ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“", "-")
        .replace("ÃƒÂ¢Ã¢â€šÂ¬Ã‹Å“", "'")
        .replace("ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢", "'")
        .replace("ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ", '"')
        .replace("ÃƒÂ¢Ã¢â€šÂ¬Ã¯Â¿Â½", '"')
        .replace("Ã¢â‚¬â€˜", "-")
        .replace("Ã¢â‚¬â€œ", "-")
        .replace("Ã¢â‚¬â€", "-")
        .replace("Ã¢â€ â€™", "->")
    )


class HfClassifier:
    def __init__(self, model_path, threshold):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.torch = torch
        self.threshold = threshold
        self.model_path = Path(model_path)
        label_config = json.loads((self.model_path / "label_config.json").read_text(encoding="utf-8"))
        self.labels = label_config["target_cwes"]
        self.optimized_thresholds = label_config.get("optimized_thresholds", {})
        self.tokenizer = AutoTokenizer.from_pretrained(str(self.model_path))
        self.model = AutoModelForSequenceClassification.from_pretrained(str(self.model_path))
        self.model.eval()

    def classify_many(self, findings):
        decisions = {}
        with self.torch.no_grad():
            for finding in findings:
                inputs = self.tokenizer(finding.get("code", ""), return_tensors="pt", truncation=True, max_length=512)
                logits = self.model(**inputs).logits[0]
                probs = self.torch.sigmoid(logits).tolist()
                scores = {label: float(score) for label, score in zip(self.labels, probs)}
                cwe = finding["cwe"]
                cwe_score = scores.get(cwe)
                best_label, best_score = max(scores.items(), key=lambda item: item[1])
                safe_score = scores.get("safe", 0.0)
                cwe_threshold = float(self.optimized_thresholds.get(cwe, self.threshold))

                if cwe_score is None:
                    confirmed = best_label != "safe" and best_score >= self.threshold
                    reason = f"hf:cwe_not_supported best={best_label}:{best_score:.3f} safe={safe_score:.3f}"
                else:
                    confirmed = cwe_score >= min(cwe_threshold, self.threshold) or (
                        best_label == cwe and best_score >= self.threshold
                    )
                    reason = f"hf:cwe_score={cwe_score:.3f} best={best_label}:{best_score:.3f} safe={safe_score:.3f}"

                if safe_score >= 0.85 and best_label == "safe":
                    confirmed = False
                    reason = f"hf:safe_score best={best_label}:{best_score:.3f} safe={safe_score:.3f}"

                decisions[id(finding)] = (bool(confirmed), reason)
        return decisions


def classify_ollama(finding, ollama_url, ollama_model):
    body = {
        "model": ollama_model,
        "messages": [
            {"role": "system", "content": CLASSIFIER_SYSTEM},
            {
                "role": "user",
                "content": f"CWE: {finding['cwe']}\n\nClassify this C/C++ function:\n\n```cpp\n{finding.get('code', '')}\n```",
            },
        ],
        "stream": False,
        "options": {"temperature": 0, "num_predict": 3},
    }
    request = urllib.request.Request(
        ollama_url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            payload = json.loads(response.read().decode("utf-8", errors="replace"))
        reply = payload.get("message", {}).get("content", "").strip().lower()
        return ("vulnerable" in reply, f"ollama:{reply or 'empty'}")
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return (True, f"ollama_error_fail_open:{exc}")


def decide_provider(provider, findings, hf_classifier, args):
    decisions = {}
    ambiguous = []
    for finding in findings:
        if provider == "semgrep":
            decisions[id(finding)] = (True, "semgrep_raw")
        elif is_high_confidence(finding):
            decisions[id(finding)] = (True, "deterministic_high_confidence")
        else:
            ambiguous.append(finding)

    if provider == "huggingface" and ambiguous:
        decisions.update(hf_classifier.classify_many(ambiguous))
    elif provider == "ollama":
        for finding in ambiguous:
            decisions[id(finding)] = classify_ollama(finding, args.ollama_url, args.ollama_model)

    return decisions


def write_csv(path, rows, fieldnames):
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description="Evaluate VulsDetector classifier modes on the local test corpus.")
    parser.add_argument("--providers", default="semgrep,huggingface", help="Comma-separated: semgrep,huggingface,ollama")
    parser.add_argument("--corpus-root", default=r"D:\FYP\test-corpus")
    parser.add_argument("--semgrep-command", default=r"C:\Users\sfaiq\AppData\Local\Python\pythoncore-3.14-64\Scripts\semgrep.exe")
    parser.add_argument("--rules-path", default=r"D:\FYP\vulsdetector-semgrep-rules-v2.yaml")
    parser.add_argument("--hf-model-path", default=r"D:\FYP\models\hf-graphcodebert-vuln-classifier")
    parser.add_argument("--hf-threshold", type=float, default=0.3)
    parser.add_argument("--ollama-url", default="http://localhost:11434/api/chat")
    parser.add_argument("--ollama-model", default="vulsdetector-classifier")
    args = parser.parse_args()

    providers = [provider.strip().lower() for provider in args.providers.split(",") if provider.strip()]
    valid_providers = {"semgrep", "huggingface", "ollama"}
    unknown = sorted(set(providers) - valid_providers)
    if unknown:
        raise SystemExit(f"Unknown provider(s): {', '.join(unknown)}")

    corpus_root = Path(args.corpus_root)
    rules_path = Path(args.rules_path)
    files = list(iter_source_files(corpus_root))
    if not files:
        raise SystemExit(f"No source files found under {corpus_root}")

    print("=== VulsDetector Classifier Evaluation ===", flush=True)
    print(f"Corpus: {corpus_root}", flush=True)
    print(f"Files: {len(files)}", flush=True)
    print(f"Providers: {', '.join(providers)}", flush=True)

    hf_classifier = None
    if "huggingface" in providers:
        print("Loading HuggingFace classifier...", flush=True)
        hf_classifier = HfClassifier(args.hf_model_path, args.hf_threshold)

    summary_rows = []
    finding_rows = []
    provider_totals = {
        provider: {
            "RawFindings": 0,
            "FlaggedLocations": 0,
            "Confirmed": 0,
            "Filtered": 0,
            "SyntheticDetected": 0,
            "SyntheticTotal": 0,
            "CveDetected": 0,
            "CveTotal": 0,
            "CleanFilesWithConfirmedFindings": 0,
            "CleanTotal": 0,
        }
        for provider in providers
    }

    for index, file_path in enumerate(files, start=1):
        rel = str(file_path.relative_to(corpus_root))
        expected = expected_cwe(file_path)
        print(f"[{index}/{len(files)}] {rel} expected={expected}", flush=True)

        semgrep_findings = run_semgrep(file_path, args.semgrep_command, rules_path)
        lines = read_lines(file_path)
        for finding in semgrep_findings:
            finding["code"] = extract_function_source(lines, finding["startLine"])
            finding["findingCode"] = extract_line_range_source(lines, finding["startLine"], finding["endLine"])

        flagged_findings = deduplicate_findings(semgrep_findings)
        for provider in providers:
            decisions = decide_provider(provider, flagged_findings, hf_classifier, args)
            confirmed = []
            filtered = []

            for finding in flagged_findings:
                is_confirmed, reason = decisions.get(id(finding), (True, "missing_decision_fail_open"))
                row = {
                    "Provider": provider,
                    "File": rel,
                    "ExpectedCWE": expected,
                    "StartLine": finding["startLine"],
                    "EndLine": finding["endLine"],
                    "RuleId": finding["ruleId"],
                    "CWE": finding["cwe"],
                    "Decision": "confirmed" if is_confirmed else "filtered",
                    "Reason": reason,
                    "Message": finding["message"],
                }
                finding_rows.append(row)
                if is_confirmed:
                    confirmed.append(finding)
                else:
                    filtered.append(finding)

            confirmed_cwes = sorted({finding["cwe"] for finding in confirmed})
            detected_cwes = sorted({finding["cwe"] for finding in flagged_findings})
            expected_set = expected_cwe_set(corpus_root, file_path)
            if expected == "NONE":
                expected_detected = not confirmed
                clean_pass = not confirmed
            elif expected == "CVE":
                expected_detected = bool(confirmed)
                clean_pass = ""
            else:
                expected_detected = bool(expected_set.intersection(confirmed_cwes))
                clean_pass = ""

            summary_rows.append(
                {
                    "Provider": provider,
                    "File": rel,
                    "ExpectedCWE": expected,
                    "RawFindings": len(semgrep_findings),
                    "FlaggedLocations": len(flagged_findings),
                    "Confirmed": len(confirmed),
                    "Filtered": len(filtered),
                    "DetectedCWEs": ";".join(detected_cwes),
                    "ConfirmedCWEs": ";".join(confirmed_cwes),
                    "ExpectedDetected": expected_detected,
                    "CleanPass": clean_pass,
                }
            )

            totals = provider_totals[provider]
            totals["RawFindings"] += len(semgrep_findings)
            totals["FlaggedLocations"] += len(flagged_findings)
            totals["Confirmed"] += len(confirmed)
            totals["Filtered"] += len(filtered)
            if file_path.parent.name == "synthetic":
                totals["SyntheticTotal"] += 1
                totals["SyntheticDetected"] += int(bool(expected_detected))
            elif file_path.parent.name == "cve-samples":
                totals["CveTotal"] += 1
                totals["CveDetected"] += int(bool(expected_detected))
            elif file_path.parent.name == "clean":
                totals["CleanTotal"] += 1
                totals["CleanFilesWithConfirmedFindings"] += int(bool(confirmed))

    aggregate_rows = []
    for provider, totals in provider_totals.items():
        aggregate_rows.append(
            {
                "Provider": provider,
                "TotalFiles": len(files),
                "SyntheticDetected": totals["SyntheticDetected"],
                "SyntheticTotal": totals["SyntheticTotal"],
                "CveDetected": totals["CveDetected"],
                "CveTotal": totals["CveTotal"],
                "CleanFilesWithConfirmedFindings": totals["CleanFilesWithConfirmedFindings"],
                "CleanTotal": totals["CleanTotal"],
                "RawFindings": totals["RawFindings"],
                "FlaggedLocations": totals["FlaggedLocations"],
                "Confirmed": totals["Confirmed"],
                "Filtered": totals["Filtered"],
            }
        )

    write_csv(
        corpus_root / "eval-results.csv",
        summary_rows,
        [
            "Provider",
            "File",
            "ExpectedCWE",
            "RawFindings",
            "FlaggedLocations",
            "Confirmed",
            "Filtered",
            "DetectedCWEs",
            "ConfirmedCWEs",
            "ExpectedDetected",
            "CleanPass",
        ],
    )
    write_csv(
        corpus_root / "eval-findings.csv",
        finding_rows,
        ["Provider", "File", "ExpectedCWE", "StartLine", "EndLine", "RuleId", "CWE", "Decision", "Reason", "Message"],
    )
    write_csv(
        corpus_root / "eval-summary.csv",
        aggregate_rows,
        [
            "Provider",
            "TotalFiles",
            "SyntheticDetected",
            "SyntheticTotal",
            "CveDetected",
            "CveTotal",
            "CleanFilesWithConfirmedFindings",
            "CleanTotal",
            "RawFindings",
            "FlaggedLocations",
            "Confirmed",
            "Filtered",
        ],
    )

    print("", flush=True)
    print("=== Summary ===", flush=True)
    for row in aggregate_rows:
        print(
            f"{row['Provider']}: synthetic {row['SyntheticDetected']}/{row['SyntheticTotal']}, "
            f"cve {row['CveDetected']}/{row['CveTotal']}, clean files with confirmed findings "
            f"{row['CleanFilesWithConfirmedFindings']}/{row['CleanTotal']}, confirmed "
            f"{row['Confirmed']}/{row['FlaggedLocations']}",
            flush=True,
        )
    print("", flush=True)
    print(f"Wrote {corpus_root / 'eval-results.csv'}", flush=True)
    print(f"Wrote {corpus_root / 'eval-findings.csv'}", flush=True)
    print(f"Wrote {corpus_root / 'eval-summary.csv'}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)


