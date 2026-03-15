"""
Tests for RT3 runtime duration anomaly detection logic.
These tests validate the compound condition logic without needing Docker.
"""
import unittest


def classify_runtime_anomaly(duration_sec: float, combined_output: str, exit_code: int = 0) -> dict:
    """
    Replicate the compound anomaly logic from run_evidence_scan.py RT3 section.
    Returns a runtime_meta dict with anomaly flags if applicable.
    """
    runtime_meta = {
        "duration_sec": round(duration_sec, 2),
        "exit_code": exit_code,
    }

    _error_kws = ["error", "connection refused", "timed out", "403", "invalid", "no parameter"]
    has_error_kw = any(kw in combined_output.lower() for kw in _error_kws)

    if duration_sec < 0.3:
        runtime_meta["runtime_anomaly"] = True
        runtime_meta["anomaly_level"] = "strong"
    elif duration_sec < 1.0 and has_error_kw:
        runtime_meta["runtime_anomaly"] = True
        runtime_meta["anomaly_level"] = "warning"

    return runtime_meta


class TestRuntimeAnomalyStrong(unittest.TestCase):
    """Duration < 0.3s always triggers strong anomaly."""

    def test_very_fast_execution(self):
        meta = classify_runtime_anomaly(0.1, "some output")
        self.assertTrue(meta.get("runtime_anomaly"))
        self.assertEqual(meta["anomaly_level"], "strong")

    def test_zero_duration(self):
        meta = classify_runtime_anomaly(0.0, "")
        self.assertTrue(meta.get("runtime_anomaly"))
        self.assertEqual(meta["anomaly_level"], "strong")

    def test_just_under_threshold(self):
        meta = classify_runtime_anomaly(0.29, "no errors here")
        self.assertTrue(meta.get("runtime_anomaly"))
        self.assertEqual(meta["anomaly_level"], "strong")


class TestRuntimeAnomalyWarning(unittest.TestCase):
    """Duration < 1.0s with error keywords triggers warning."""

    def test_fast_with_error(self):
        meta = classify_runtime_anomaly(0.5, "connection refused by host")
        self.assertTrue(meta.get("runtime_anomaly"))
        self.assertEqual(meta["anomaly_level"], "warning")

    def test_fast_with_403(self):
        meta = classify_runtime_anomaly(0.8, "HTTP 403 Forbidden")
        self.assertTrue(meta.get("runtime_anomaly"))
        self.assertEqual(meta["anomaly_level"], "warning")

    def test_fast_with_timeout(self):
        meta = classify_runtime_anomaly(0.9, "connection timed out")
        self.assertTrue(meta.get("runtime_anomaly"))
        self.assertEqual(meta["anomaly_level"], "warning")


class TestRuntimeNormal(unittest.TestCase):
    """Normal execution should NOT trigger anomaly."""

    def test_normal_duration(self):
        meta = classify_runtime_anomaly(5.0, "all parameters appear to be tested")
        self.assertNotIn("runtime_anomaly", meta)

    def test_fast_but_no_error_keywords(self):
        """Duration < 1.0 but no error keywords → no anomaly."""
        meta = classify_runtime_anomaly(0.7, "testing parameter id (GET)")
        self.assertNotIn("runtime_anomaly", meta)

    def test_slow_with_errors(self):
        """Duration > 1.0 even with error keywords → no anomaly."""
        meta = classify_runtime_anomaly(2.5, "connection refused after retry")
        self.assertNotIn("runtime_anomaly", meta)

    def test_exit_code_preserved(self):
        meta = classify_runtime_anomaly(5.0, "output", exit_code=1)
        self.assertEqual(meta["exit_code"], 1)
        self.assertEqual(meta["duration_sec"], 5.0)


if __name__ == "__main__":
    unittest.main()
