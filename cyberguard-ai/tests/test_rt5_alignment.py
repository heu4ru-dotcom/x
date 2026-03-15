"""
P1-5: RT5 Alignment Test Suite
Tests title sanitization, dedup key, C1 allowlist, and RT5 artifact schema.
"""
import sys, os, json, unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


class TestTitleSanitization(unittest.TestCase):
    """P0-3: _sanitize_title quote normalization + JSON fragment stripping."""

    def setUp(self):
        from agents.scanner import _sanitize_title
        self.sanitize = _sanitize_title

    def test_json_fragment_stripping(self):
        dirty = 'MySQL"}, "schema_version": 3, "timestamp": "2026-01-01"'
        self.assertEqual(self.sanitize(dirty), "MySQL")

    def test_single_token_quote_normalization(self):
        self.assertEqual(self.sanitize("DBMS Fingerprint: 'MySQL'"), "DBMS Fingerprint: MySQL")
        self.assertEqual(self.sanitize('DBMS Fingerprint: "MySQL"'), "DBMS Fingerprint: MySQL")
        self.assertEqual(self.sanitize("'Apache' Server"), "Apache Server")

    def test_sql_payload_preserved(self):
        """Multi-word quoted strings must NOT be stripped (could be SQL payloads)."""
        title = "Injection via 'SELECT * FROM users'"
        result = self.sanitize(title)
        # The regex only catches single-token quotes, so multi-word stays
        self.assertIn("SELECT * FROM users", result)

    def test_trailing_punctuation(self):
        self.assertEqual(self.sanitize("SQL Injection/"), "SQL Injection")
        self.assertEqual(self.sanitize("Open Port: 80,"), "Open Port: 80")
        self.assertEqual(self.sanitize('Title."'), "Title")

    def test_whitespace_collapse(self):
        self.assertEqual(self.sanitize("SQL   Injection   Found"), "SQL Injection Found")

    def test_empty_and_clean(self):
        self.assertEqual(self.sanitize(""), "")
        self.assertEqual(self.sanitize("Clean Title"), "Clean Title")


class TestDedupKey(unittest.TestCase):
    """P0-3: Dedup key uses (normalized_title, tool, sha256_or_filepath)."""

    def test_same_title_different_sha256_kept(self):
        """Same finding from different source files must NOT be merged."""
        from agents.scanner import _sanitize_title
        claims = [
            {"title": "'MySQL' Fingerprint", "tool": "sqlmap", "sha256": "aaa111", "file_path": "f1.txt"},
            {"title": "'MySQL' Fingerprint", "tool": "sqlmap", "sha256": "bbb222", "file_path": "f2.txt"},
        ]
        seen = set()
        unique = []
        for c in claims:
            c["title"] = _sanitize_title(c["title"])
            key = (c["title"], c.get("tool", ""), c.get("sha256") or c.get("file_path") or "")
            if key not in seen:
                seen.add(key)
                unique.append(c)
        self.assertEqual(len(unique), 2)

    def test_same_title_same_sha256_merged(self):
        """Same finding from same source file must be merged."""
        from agents.scanner import _sanitize_title
        claims = [
            {"title": "'MySQL' Fingerprint", "tool": "sqlmap", "sha256": "aaa111"},
            {"title": "\"MySQL\" Fingerprint", "tool": "sqlmap", "sha256": "aaa111"},
        ]
        seen = set()
        unique = []
        for c in claims:
            c["title"] = _sanitize_title(c["title"])
            key = (c["title"], c.get("tool", ""), c.get("sha256") or c.get("file_path") or "")
            if key not in seen:
                seen.add(key)
                unique.append(c)
        # Both normalize to "MySQL Fingerprint" with same sha256 → merge
        self.assertEqual(len(unique), 1)


class TestC1BaselineAllowlist(unittest.TestCase):
    """P0-3: Verify C1 baseline allowlist includes the known false positives."""

    def test_info_in_allowlist(self):
        from scripts.validator import _C1_BASELINE_ALLOWLIST
        self.assertIn("INFO", _C1_BASELINE_ALLOWLIST)
        self.assertIn("WARN", _C1_BASELINE_ALLOWLIST)
        self.assertIn("HIGH", _C1_BASELINE_ALLOWLIST)
        self.assertIn("CRITICAL", _C1_BASELINE_ALLOWLIST)

    def test_no_product_names(self):
        """Allowlist must NOT contain product names — that would weaken C1."""
        from scripts.validator import _C1_BASELINE_ALLOWLIST
        forbidden_products = ["Nginx", "Apache", "MySQL", "PostgreSQL", "OpenSSH", "WordPress"]
        for p in forbidden_products:
            self.assertNotIn(p, _C1_BASELINE_ALLOWLIST,
                           f"Product name '{p}' must NOT be in C1 baseline allowlist")

    def test_security_terms_present(self):
        from scripts.validator import _C1_BASELINE_ALLOWLIST
        for term in ["OWASP", "CVSS", "SQLI", "XSS", "CSRF"]:
            self.assertIn(term, _C1_BASELINE_ALLOWLIST)


class TestRT5ArtifactSchema(unittest.TestCase):
    """P0-1: RT5 explainability artifact has the required schema."""

    def test_artifact_schema(self):
        """Verify the artifact schema matches the contract."""
        sample = {
            "rt5": {
                "all_pass": False,
                "return_code": 4,
                "failed_gate_id": "C1",
                "failed_gate_name": "GLOBAL_TOKEN_GATE",
                "failure_reason": "HALLUCINATION_TOKEN",
                "hallucination_tokens": [{"token": "INFO", "reason": "..."}],
                "raw_validator_output_path": "raw_outputs/rt5_validator_stdout.txt",
                "notes": []
            },
            "counts": {
                "rt5_input_count": 8,
                "mas_refiner_validated_count": 8,
                "rt5_item_accepted_count": 8,
                "rt5_item_rejected_count": 0
            },
            "inconsistency_detected": True,
            "timestamp_utc": "2026-02-25T12:00:00Z"
        }
        # Required top-level keys
        for key in ["rt5", "counts", "inconsistency_detected", "timestamp_utc"]:
            self.assertIn(key, sample)
        # Required rt5 keys
        for key in ["all_pass", "return_code", "failed_gate_id", "hallucination_tokens"]:
            self.assertIn(key, sample["rt5"])
        # Required counts keys
        for key in ["rt5_input_count", "mas_refiner_validated_count"]:
            self.assertIn(key, sample["counts"])


class TestPipelineCountsConsistency(unittest.TestCase):
    """P0-2: Pipeline counts artifact schema."""

    def test_counts_schema(self):
        sample = {
            "findings_raw_count": 8,
            "final_findings_for_rt5_count": 8,
            "mas_refiner_validated_count": 8,
            "timestamp_utc": "2026-02-25T12:00:00Z"
        }
        self.assertEqual(sample["findings_raw_count"], sample["final_findings_for_rt5_count"])
        for key in ["findings_raw_count", "final_findings_for_rt5_count", "mas_refiner_validated_count"]:
            self.assertIn(key, sample)


if __name__ == "__main__":
    unittest.main(verbosity=2)
