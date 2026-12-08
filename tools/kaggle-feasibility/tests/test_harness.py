import importlib.util
import json
import math
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("harness", BASE / "harness.py")
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)
GATES = harness.read_json(BASE / "acceptance-gates.json")


def passing_sample():
    return {"phase": "warm", "http_status": 200, "response_valid": True,
            **{key: (bounds.get("max", 0) if "max" in bounds else bounds["min"])
            for key, bounds in GATES["warm_sample_metrics"].items()}}


def passing_report():
    samples = []
    for case_id in (case["id"] for case in GATES["frozen_cases"]):
        for run in range(3):
            sample = passing_sample()
            sample.update(case_id=case_id, id=f"{case_id}-{run + 1}")
            samples.append(sample)
    lifecycle = {key: (bounds.get("max", 0) if "max" in bounds else bounds["min"])
                 for key, bounds in GATES["lifecycle_metrics"].items()}
    retry = {key: (bounds.get("max", 0) if "max" in bounds else bounds["min"])
             for key, bounds in GATES["retry_metrics"].items()}
    return {"model_manifest_digest": harness.read_json(BASE / "model-lock.json")["manifest_digest"],
            "explainer_prompt_version": 2,
            "samples": samples, "lifecycle": lifecycle, "retry_samples": [retry],
            "gpu_probes": [
                {"timestamp": "2026-10-01T00:00:00Z", "gpu_model": "Tesla T4", "gpu_count": 2, "queue_seconds": 120},
                {"timestamp": "2026-10-01T03:00:00Z", "gpu_model": "Tesla T4", "gpu_count": 2, "queue_seconds": 120}
            ]}


class ManifestTests(unittest.TestCase):
    def test_metadata_pin_and_match_without_blobs(self):
        metadata = {"reference": "library/" + GATES["model"]["tag"],
                    "manifest_digest": "sha256:" + "a" * 64,
                    "registry_manifest": {"config": {"digest": "sha256:" + "b" * 64, "size": 12},
                                          "layers": [{"digest": "sha256:" + "c" * 64,
                                                      "size": GATES["model"]["reported_payload_bytes"] - 12}]}}
        pin = harness.manifest_pin(metadata, GATES["model"]["tag"], GATES["model"]["reported_payload_bytes"])
        self.assertEqual(harness.compare_manifest(metadata, {"status": "pinned", **pin}, GATES["model"]["tag"], GATES["model"]["reported_payload_bytes"]), pin)
        metadata["registry_manifest"]["layers"][0]["digest"] = "sha256:" + "d" * 64
        with self.assertRaisesRegex(ValueError, "differs"):
            harness.compare_manifest(metadata, {"status": "pinned", **pin}, GATES["model"]["tag"], GATES["model"]["reported_payload_bytes"])

    def test_rejects_wrong_model_or_size(self):
        bad = {"name": "other", "digest": "sha256:" + "a" * 64,
               "layers": [{"digest": "sha256:" + "b" * 64, "size": 2}]}
        with self.assertRaises(ValueError):
            harness.manifest_pin(bad, GATES["model"]["tag"], GATES["model"]["reported_payload_bytes"])

    def test_captured_registry_metadata_matches_checked_in_pin(self):
        metadata = harness.read_json(BASE / "registry-manifest.json")
        lock = harness.read_json(BASE / "model-lock.json")
        pin = harness.compare_manifest(metadata, lock, GATES["model"]["tag"], GATES["model"]["reported_payload_bytes"])
        self.assertEqual(pin["payload_bytes"], 17741872132)
        self.assertEqual(len(pin["layers"]), 5)


class EvidenceTests(unittest.TestCase):
    def test_fast_http_failure_cannot_pass_timing_gates(self):
        report = passing_report()
        report['samples'][0]['http_status'] = 500
        report['samples'][0]['response_valid'] = False
        result = harness.evaluate_samples(report, GATES)
        self.assertFalse(result['passed'])
        self.assertIn('warm_model_http_success_required', result['results'][0]['failures'])
    def test_model_evidence_binding_fails_closed(self):
        report = passing_report()
        report['model_manifest_digest'] = 'sha256:'+'0'*64
        result = harness.evaluate_samples(report, GATES)
        self.assertFalse(result['passed'])
        self.assertIn('evidence_model_manifest_mismatch', result['results'][-1]['failures'])
        self.assertEqual(len(result['frozen_gates_sha256']), 64)
        self.assertEqual(len(result['evidence_sha256']), 64)
    def test_every_sample_must_pass_every_gate(self):
        report = passing_report()
        report["samples"][4]["warm_tokens_per_second"] = 9.99
        result = harness.evaluate_samples(report, GATES)
        self.assertFalse(result["passed"])
        self.assertEqual(result["results"][4]["failures"], ["warm_tokens_per_second<10"])
        self.assertTrue(result["results"][0]["passed"])

    def test_missing_metrics_fail_closed(self):
        result = harness.evaluate_samples({"samples": [{}]}, GATES)
        self.assertFalse(result["passed"])
        self.assertIn("unknown_or_missing_case_id", result["results"][0]["failures"])
        lifecycle = next(x for x in result["results"] if x["sample"] == "lifecycle")
        self.assertIn("missing_lifecycle_evidence", lifecycle["failures"])

    def test_warm_metrics_are_separate_from_lifecycle_and_gpu_probes(self):
        result = harness.evaluate_samples(passing_report(), GATES)
        self.assertTrue(result["passed"], result)
        self.assertEqual(result["coverage"], {case["id"]: 3 for case in GATES["frozen_cases"]})

    def test_rejects_nonfinite_negative_and_nonwarm_coverage(self):
        report = passing_report()
        report["samples"][0]["warm_tokens_per_second"] = math.nan
        report["samples"][1]["model_call_seconds"] = -0.01
        report["samples"][2]["phase"] = "cold"
        result = harness.evaluate_samples(report, GATES)
        self.assertFalse(result["passed"])
        self.assertIn("missing_or_invalid:warm_tokens_per_second", result["results"][0]["failures"])
        self.assertIn("negative:model_call_seconds", result["results"][1]["failures"])
        self.assertIn("sample_phase_must_be_explicitly_warm", result["results"][2]["failures"])
        coverage = next(x for x in result["results"] if x["sample"] == "suite_coverage")
        self.assertTrue(any("expected_3_warm_samples_got_2" in x for x in coverage["failures"]))

    def test_rejects_infinite_measurement(self):
        report = passing_report()
        report["samples"][0]["model_call_seconds"] = math.inf
        result = harness.evaluate_samples(report, GATES)
        self.assertIn("missing_or_invalid:model_call_seconds", result["results"][0]["failures"])

    def test_gpu_probes_must_be_two_t4s_three_hours_apart(self):
        report = passing_report()
        report["gpu_probes"][1]["timestamp"] = "2026-10-01T02:59:59Z"
        result = harness.evaluate_samples(report, GATES)
        self.assertFalse(result["passed"])
        gpu_result = next(x for x in result["results"] if x["sample"] == "gpu_probes")
        self.assertIn("gpu_probes_too_close", gpu_result["failures"])

    def test_preflight_requires_each_explicit_prerequisite(self):
        record = {key: True for key in harness.PREREQUISITES}
        record["policy_decision"] = "allow"
        self.assertTrue(harness.launch_preflight(record)["launch_authorized"])
        record["ngrok_quota_confirmed"] = False
        self.assertIn("ngrok_quota_confirmed", harness.launch_preflight(record)["missing_or_failed"])

    def test_secret_values_and_fields_are_redacted(self):
        raw = {"inference_token": "do-not-write", "notes": "Bearer abcdef0123456789"}
        safe = harness.sanitize(raw)
        self.assertNotIn("do-not-write", json.dumps(safe))
        self.assertNotIn("abcdef0123456789", json.dumps(safe))

    def test_sanitized_approved_flags_remain_authorized(self):
        raw = {key: True for key in harness.PREREQUISITES}
        raw['policy_decision'] = 'allow'
        self.assertTrue(harness.launch_preflight(harness.sanitize(raw))['launch_authorized'])
        raw['secrets_attached_in_saved_run'] = 'true'
        self.assertFalse(harness.launch_preflight(harness.sanitize(raw))['launch_authorized'])


if __name__ == "__main__":
    unittest.main()
