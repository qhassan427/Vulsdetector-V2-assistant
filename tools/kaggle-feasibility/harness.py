#!/usr/bin/env python3
"""Offline, stdlib-only gate evaluator for the Kaggle inference feasibility study."""
from __future__ import annotations

import argparse
import hashlib
from datetime import datetime, timezone
import json
import math
import re
import sys
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
GATES_PATH = ROOT / "acceptance-gates.json"
LOCK_PATH = ROOT / "model-lock.json"
SECRET_KEY = re.compile(r"(secret|token|password|credential|api.?key|authorization|private.?key)", re.I)
SECRET_VALUE = re.compile(r"(?i)\b(ngrok_[A-Za-z0-9_-]{12,}|KAGGLE_[A-Za-z0-9_-]{12,}|Bearer\s+\S+|(?:sk|key)-[A-Za-z0-9_-]{16,})\b")


def read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def manifest_pin(data: dict[str, Any], expected_name: str, expected_bytes: int,
                 response_digest: str | None = None) -> dict[str, Any]:
    """Validate registry-style metadata without downloading or opening model blobs."""
    raw = data.get("registry_manifest", data)
    name = data.get("name") or data.get("model") or data.get("reference")
    if isinstance(name, str):
        name = name.rsplit("/", 1)[-1]
    digest = data.get("manifest_digest") or data.get("digest") or response_digest
    layers = raw.get("layers")
    config = raw.get("config")
    if config is not None:
        layers = [config, *(layers or [])]
    if name != expected_name:
        raise ValueError(f"model name mismatch: expected {expected_name!r}")
    if not _digest(digest):
        raise ValueError("manifest digest must be a sha256 digest")
    if not isinstance(layers, list) or not layers:
        raise ValueError("manifest must include non-empty layers metadata")
    normalized = []
    for layer in layers:
        if not isinstance(layer, dict) or not _digest(layer.get("digest")):
            raise ValueError("each layer needs a sha256 digest")
        size = layer.get("size")
        if not isinstance(size, int) or size < 0:
            raise ValueError("each layer needs a non-negative integer size")
        normalized.append({"digest": layer["digest"].lower(), "size": size})
    total = sum(x["size"] for x in normalized)
    if total != expected_bytes:
        raise ValueError(f"reported payload size mismatch: expected {expected_bytes}, got {total}")
    return {"model": expected_name, "manifest_digest": digest.lower(), "payload_bytes": total,
            "layers": sorted(normalized, key=lambda x: (x["digest"], x["size"]))}


def _digest(value: Any) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"sha256:[0-9a-fA-F]{64}", value))


def compare_manifest(data: dict[str, Any], lock: dict[str, Any], expected_name: str, expected_bytes: int) -> dict[str, Any]:
    current = manifest_pin(data, expected_name, expected_bytes, data.get("manifest_digest"))
    if lock.get("status") != "pinned":
        raise ValueError("model lock is not pinned; capture and review registry metadata first")
    pinned = {k: lock.get(k) for k in ("model", "manifest_digest", "payload_bytes", "layers")}
    if current != pinned:
        raise ValueError("registry metadata differs from the frozen model lock")
    return current


def _https_get(url: str, headers: dict[str, str] | None = None) -> tuple[bytes, Any]:
    if urlparse(url).scheme != "https":
        raise ValueError("registry requests and authentication realms must use HTTPS")
    request = Request(url, headers=headers or {})
    try:
        response = urlopen(request, timeout=25)
    except HTTPError as exc:
        if exc.code != 401:
            raise ValueError(f"registry request failed with HTTP {exc.code}") from None
        challenge = exc.headers.get("WWW-Authenticate", "")
        match = re.search(r'Bearer\s+realm="([^"]+)"(?:,\s*service="([^"]*)")?(?:,\s*scope="([^"]*)")?', challenge, re.I)
        if not match:
            raise ValueError("registry requires unsupported authentication") from None
        realm, service, scope = match.groups()
        if urlparse(realm).scheme != "https":
            raise ValueError("registry authentication realm must use HTTPS")
        query = {k: v[0] for k, v in parse_qs(urlparse(realm).query).items()}
        if service:
            query["service"] = service
        if scope:
            query["scope"] = scope
        token_url = realm.split("?", 1)[0] + "?" + urlencode(query)
        token_bytes, _ = _https_get(token_url)
        token_data = json.loads(token_bytes)
        token = token_data.get("token") or token_data.get("access_token")
        if not isinstance(token, str) or not token:
            raise ValueError("registry token response lacked a bearer token")
        response = urlopen(Request(url, headers={**(headers or {}), "Authorization": "Bearer " + token}), timeout=25)
    with response:
        if urlparse(response.geturl()).scheme != "https":
            raise ValueError("registry redirected away from HTTPS")
        payload = response.read(2 * 1024 * 1024 + 1)
        if len(payload) > 2 * 1024 * 1024:
            raise ValueError("manifest response exceeded 2 MiB metadata limit")
        return payload, response.headers


def capture_ollama_manifest(output_path: Path, expected_bytes: int) -> dict[str, Any]:
    reference = "library/qwen3.8:27b-q4_K_M"
    url = "https://registry.ollama.ai/v2/library/qwen3.8/manifests/27b-q4_K_M"
    accept = ", ".join(("application/vnd.oci.image.manifest.v1+json",
                         "application/vnd.docker.distribution.manifest.v2+json"))
    body, headers = _https_get(url, {"Accept": accept})
    parsed = json.loads(body)
    manifest_digest = headers.get("Docker-Content-Digest") or "sha256:" + hashlib.sha256(body).hexdigest()
    components = [parsed.get("config"), *(parsed.get("layers") or [])]
    if any(not isinstance(x, dict) or not _digest(x.get("digest")) or not isinstance(x.get("size"), int) for x in components):
        raise ValueError("registry manifest did not contain config and layer digest/size metadata")
    total = sum(x["size"] for x in components)
    evidence = {"reference": reference, "manifest_digest": manifest_digest,
                "payload_bytes": total,
                "components": [{"digest": x["digest"].lower(), "size": x["size"]} for x in components],
                "registry_manifest": parsed,
                "registry_url": url,
                "captured_at_utc": datetime.now(timezone.utc).isoformat(),
                "metadata_only": True,
                "expected_payload_bytes": expected_bytes,
                "payload_size_matches_reported": total == expected_bytes}
    write_json(output_path, evidence)
    return evidence


def _check_metrics(sample: dict[str, Any], rules: dict[str, Any], label: str) -> list[str]:
    failures = []
    for metric, bounds in rules.items():
        value = sample.get(metric)
        try:
            finite = isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
        except OverflowError:
            finite = False
        if not finite:
            failures.append(f"missing_or_invalid:{metric}")
        elif value < 0:
            failures.append(f"negative:{metric}")
        elif "max" in bounds and value > bounds["max"]:
            failures.append(f"{metric}>{bounds['max']}")
        elif "min" in bounds and value < bounds["min"]:
            failures.append(f"{metric}<{bounds['min']}")
    return failures


def evaluate_samples(report: dict[str, Any], gates: dict[str, Any], lock: dict[str, Any] | None = None) -> dict[str, Any]:
    samples = report.get("samples")
    if not isinstance(samples, list) or not samples:
        raise ValueError("evidence must contain a non-empty samples array")
    expected_ids = {case["id"] for case in gates["frozen_cases"]}
    coverage: dict[str, int] = {case_id: 0 for case_id in expected_ids}
    results = []
    for index, sample in enumerate(samples):
        if not isinstance(sample, dict):
            results.append({"sample": index, "passed": False, "failures": ["sample must be an object"]})
            continue
        failures = []
        if sample.get('http_status') != 200:
            failures.append('warm_model_http_success_required')
        if sample.get('response_valid') is not True:
            failures.append('warm_valid_explainer_response_required')
        case_id = sample.get("case_id")
        if sample.get("phase") != "warm":
            failures.append("sample_phase_must_be_explicitly_warm")
        if case_id not in expected_ids:
            failures.append("unknown_or_missing_case_id")
        elif sample.get("phase") == "warm":
            coverage[case_id] += 1
        failures.extend(_check_metrics(sample, gates["warm_sample_metrics"], "warm"))
        results.append({"sample": sample.get("id", index), "passed": not failures, "failures": failures})
    coverage_failures = {case_id: count for case_id, count in coverage.items()
                         if count != gates["repetitions"]["warm_runs_per_case"]}
    if coverage_failures:
        results.append({"sample": "suite_coverage", "passed": False,
                        "failures": [f"{case_id}:expected_{gates['repetitions']['warm_runs_per_case']}_warm_samples_got_{count}" for case_id, count in sorted(coverage_failures.items())]})

    lifecycle = report.get("lifecycle")
    if not isinstance(lifecycle, dict):
        results.append({"sample": "lifecycle", "passed": False, "failures": ["missing_lifecycle_evidence"]})
    else:
        failures = _check_metrics(lifecycle, gates["lifecycle_metrics"], "lifecycle")
        results.append({"sample": "lifecycle", "passed": not failures, "failures": failures})

    retries = report.get("retry_samples")
    if not isinstance(retries, list) or not retries:
        results.append({"sample": "retry_path", "passed": False, "failures": ["missing_maximum_retry_path_evidence"]})
    else:
        for index, sample in enumerate(retries):
            failures = _check_metrics(sample, gates["retry_metrics"], "retry") if isinstance(sample, dict) else ["sample_must_be_object"]
            results.append({"sample": sample.get("id", index) if isinstance(sample, dict) else index,
                            "passed": not failures, "failures": failures})

    probes = report.get("gpu_probes")
    gpu_failures = []
    expected_probes = gates["gpu_probe"]["count"]
    if not isinstance(probes, list) or len(probes) != expected_probes:
        gpu_failures.append(f"expected_{expected_probes}_gpu_probes")
    else:
        parsed_times = []
        for index, probe in enumerate(probes):
            if not isinstance(probe, dict):
                gpu_failures.append(f"probe_{index}_must_be_object"); continue
            if probe.get("gpu_model") != gates["gpu_probe"]["required_model"]:
                gpu_failures.append(f"probe_{index}_gpu_model_mismatch")
            if probe.get("gpu_count") != gates["gpu_probe"]["required_gpu_count"]:
                gpu_failures.append(f"probe_{index}_gpu_count_mismatch")
            queue = probe.get("queue_seconds")
            if isinstance(queue, bool) or not isinstance(queue, (int, float)) or not math.isfinite(queue) or queue < 0:
                gpu_failures.append(f"probe_{index}_invalid_queue_seconds")
            elif queue > gates["gpu_probe"]["queue_seconds_max"]:
                gpu_failures.append(f"probe_{index}_queue_seconds_over_limit")
            try:
                timestamp = datetime.fromisoformat(probe["timestamp"].replace("Z", "+00:00"))
                if timestamp.tzinfo is None:
                    raise ValueError("timezone required")
                parsed_times.append(timestamp)
            except (KeyError, TypeError, ValueError, AttributeError):
                gpu_failures.append(f"probe_{index}_invalid_timestamp")
        if len(parsed_times) == expected_probes:
            spacing = abs((parsed_times[1] - parsed_times[0]).total_seconds()) / 3600
            if spacing < gates["gpu_probe"]["minimum_spacing_hours"]:
                gpu_failures.append("gpu_probes_too_close")
    results.append({"sample": "gpu_probes", "passed": not gpu_failures, "failures": gpu_failures})
    lock = read_json(LOCK_PATH) if lock is None else lock
    binding_failures = []
    if report.get('explainer_prompt_version') != 2:
        binding_failures.append('explainer_prompt_version_2_required')
    if lock.get("status") != "pinned" or not _digest(lock.get("manifest_digest")):
        binding_failures.append("model_lock_not_pinned")
    if report.get("model_manifest_digest") != lock.get("manifest_digest"):
        binding_failures.append("evidence_model_manifest_mismatch")
    gates_digest = hashlib.sha256(GATES_PATH.read_bytes()).hexdigest()
    if "frozen_gates_sha256" in report and report["frozen_gates_sha256"] != gates_digest:
        binding_failures.append("evidence_frozen_gates_mismatch")
    results.append({"sample": "evidence_binding", "passed": not binding_failures, "failures": binding_failures})
    return {"samples_checked": len(samples), "coverage": coverage, "passed": all(x["passed"] for x in results),
            "model_manifest_digest": lock.get("manifest_digest"), "frozen_gates_sha256": gates_digest,
            "evidence_sha256": hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest(),
            "results": results}


def sanitize(value: Any, key: str = "") -> Any:
    if key in PREREQUISITES and isinstance(value, (bool, int, float)):
        return value
    if SECRET_KEY.search(key):
        return "[REDACTED]" if value not in (None, "", False) else value
    if isinstance(value, dict):
        return {str(k): sanitize(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize(v, key) for v in value]
    if isinstance(value, str):
        return SECRET_VALUE.sub("[REDACTED]", value)
    return value


PREREQUISITES = ("policy_reviewed", "kaggle_auth_confirmed", "private_kernel_confirmed",
                 "internet_enabled_confirmed", "ngrok_plan_reviewed", "ngrok_quota_confirmed",
                 "dummy_tunnel_test_passed", "secrets_attached_in_saved_run")


def launch_preflight(record: dict[str, Any]) -> dict[str, Any]:
    missing = [key for key in PREREQUISITES if record.get(key) is not True]
    policy = record.get("policy_decision")
    if policy != "allow":
        missing.insert(0, "policy_decision_must_be_allow")
    return {"launch_authorized": not missing, "missing_or_failed": missing,
            "note": "This harness never launches a notebook, GPU, or tunnel."}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("show-gates", help="print the frozen acceptance thresholds")
    pre = sub.add_parser("preflight", help="sanitize a recorded preflight and evaluate launch prerequisites")
    pre.add_argument("evidence", type=Path)
    pre.add_argument("--out", required=True, type=Path)
    insp = sub.add_parser("inspect-manifest", help="check registry metadata only; no model blobs are read")
    insp.add_argument("manifest", type=Path)
    insp.add_argument("--pin", action="store_true", help="write the reviewed metadata digests to model-lock.json")
    insp.add_argument("--lock", type=Path, default=LOCK_PATH)
    capture = sub.add_parser("capture-manifest", help="fetch only the pinned model manifest metadata from the HTTPS registry")
    capture.add_argument("--out", required=True, type=Path)
    ev = sub.add_parser("evaluate", help="check every sample against every frozen sample gate")
    ev.add_argument("evidence", type=Path)
    ev.add_argument("--out", type=Path)
    args = p.parse_args(argv)
    gates = read_json(GATES_PATH)
    model = gates["model"]
    try:
        if args.command == "show-gates":
            print(json.dumps(gates, indent=2)); return 0
        if args.command == "preflight":
            raw = read_json(args.evidence)
            result = {"record": sanitize(raw), "decision": launch_preflight(raw)}
            write_json(args.out, result)
            print(json.dumps(result["decision"], indent=2))
            return 0 if result["decision"]["launch_authorized"] else 2
        if args.command == "inspect-manifest":
            raw = read_json(args.manifest)
            pin = manifest_pin(raw, model["tag"], model["reported_payload_bytes"])
            if args.pin:
                write_json(args.lock, {"status": "pinned", **pin,
                                       "captured_at_utc": raw.get("captured_at_utc"),
                                       "registry_url": raw.get("registry_url")})
                print(f"Pinned metadata only in {args.lock}; no blobs downloaded.")
            else:
                lock = read_json(args.lock)
                compare_manifest(raw, lock, model["tag"], model["reported_payload_bytes"])
                print("Registry metadata matches frozen model lock.")
            return 0
        if args.command == "capture-manifest":
            evidence = capture_ollama_manifest(args.out, model["reported_payload_bytes"])
            print(json.dumps({"saved": str(args.out), "metadata_only": True,
                              "payload_bytes": evidence["payload_bytes"],
                              "payload_size_matches_reported": evidence["payload_size_matches_reported"],
                              "manifest_digest": evidence["manifest_digest"]}, indent=2))
            return 0 if evidence["payload_size_matches_reported"] else 2
        if args.command == "evaluate":
            result = evaluate_samples(read_json(args.evidence), gates)
            result["evidence_sha256"] = hashlib.sha256(args.evidence.read_bytes()).hexdigest()
            if args.out:
                write_json(args.out, result)
            print(json.dumps(result, indent=2))
            return 0 if result["passed"] else 2
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
