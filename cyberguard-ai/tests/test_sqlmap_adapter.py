"""
Tests for SqlmapAdapter v3 — robust extraction.
Covers: positive, negative, DBMS-only, always-emit, and stats logging.
"""
import unittest
import logging
from core.tool_adapters.sqlmap_adapter import SqlmapAdapter


class TestSqlmapAdapterPositive(unittest.TestCase):
    """Fixture with injectable parameter, payload, and DBMS."""

    FIXTURE = (
        "[INFO] testing 'AND boolean-based blind'\n"
        "Parameter: id (GET)\n"
        "    Type: boolean-based blind\n"
        "    Payload: id=1 AND 5678=5678\n"
        "the back-end DBMS is MySQL\n"
        "web application technology: PHP 5.6\n"
    )

    def setUp(self):
        self.adapter = SqlmapAdapter()

    def test_observations_count(self):
        obs = self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", self.FIXTURE)
        # Expect: VULNERABLE_PARAMETER, SQL_INJECTION_PAYLOAD, DBMS_FINGERPRINT,
        #         SQLMAP_INFO (web app tech), SQLMAP_RESULT_POSITIVE (summary)
        self.assertGreaterEqual(len(obs), 4)

    def test_has_vulnerable_parameter(self):
        obs = self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", self.FIXTURE)
        types = [o["observation_type"] for o in obs]
        self.assertIn("VULNERABLE_PARAMETER", types)

    def test_has_payload(self):
        obs = self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", self.FIXTURE)
        types = [o["observation_type"] for o in obs]
        self.assertIn("SQL_INJECTION_PAYLOAD", types)

    def test_has_dbms(self):
        obs = self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", self.FIXTURE)
        types = [o["observation_type"] for o in obs]
        self.assertIn("DBMS_FINGERPRINT", types)

    def test_has_positive_summary(self):
        obs = self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", self.FIXTURE)
        types = [o["observation_type"] for o in obs]
        self.assertIn("SQLMAP_RESULT_POSITIVE", types)


class TestSqlmapAdapterNegative(unittest.TestCase):
    """Fixture with only 'not injectable' output."""

    FIXTURE = (
        "[WARNING] heuristic test shows that parameter 'q' might not be injectable\n"
        "[INFO] testing 'AND boolean-based blind'\n"
        "all tested parameters appear to be not injectable\n"
    )

    def setUp(self):
        self.adapter = SqlmapAdapter()

    def test_has_negative_result(self):
        obs = self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", self.FIXTURE)
        types = [o["observation_type"] for o in obs]
        self.assertIn("SQLMAP_RESULT_NEGATIVE", types)

    def test_no_positive(self):
        obs = self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", self.FIXTURE)
        types = [o["observation_type"] for o in obs]
        self.assertNotIn("SQLMAP_RESULT_POSITIVE", types)
        self.assertNotIn("VULNERABLE_PARAMETER", types)


class TestSqlmapAdapterDBMSOnly(unittest.TestCase):
    """Fixture with only DBMS fingerprint, no injection."""

    FIXTURE = (
        "[INFO] the back-end DBMS is MySQL\n"
        "web server operating system: Linux Ubuntu\n"
    )

    def setUp(self):
        self.adapter = SqlmapAdapter()

    def test_has_dbms_fingerprint(self):
        obs = self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", self.FIXTURE)
        types = [o["observation_type"] for o in obs]
        self.assertIn("DBMS_FINGERPRINT", types)

    def test_has_info(self):
        obs = self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", self.FIXTURE)
        types = [o["observation_type"] for o in obs]
        self.assertIn("SQLMAP_INFO", types)

    def test_no_positive(self):
        obs = self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", self.FIXTURE)
        types = [o["observation_type"] for o in obs]
        self.assertNotIn("SQLMAP_RESULT_POSITIVE", types)


class TestSqlmapAdapterAlwaysEmits(unittest.TestCase):
    """Empty stdout must still produce at least one observation."""

    def setUp(self):
        self.adapter = SqlmapAdapter()

    def test_empty_stdout(self):
        obs = self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", "")
        self.assertGreaterEqual(len(obs), 1)
        self.assertEqual(obs[0]["observation_type"], "SQLMAP_RUNTIME_WARNING")

    def test_empty_stdout_reason(self):
        obs = self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", "")
        self.assertEqual(obs[0]["meta"]["reason"], "EMPTY_OUTPUT")

    def test_garbage_stdout(self):
        obs = self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", "random noise no matches here")
        self.assertGreaterEqual(len(obs), 1)
        self.assertEqual(obs[0]["observation_type"], "SQLMAP_RUNTIME_WARNING")
        self.assertEqual(obs[0]["meta"]["reason"], "ADAPTER_REGEX_NO_MATCH")


class TestSqlmapAdapterWAF(unittest.TestCase):
    """WAF/protection detection."""

    FIXTURE = (
        "[WARNING] WAF/IPS product identified\n"
        "[CRITICAL] connection timed out to the target URL\n"
    )

    def setUp(self):
        self.adapter = SqlmapAdapter()

    def test_has_runtime_warning(self):
        obs = self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", self.FIXTURE)
        types = [o["observation_type"] for o in obs]
        self.assertIn("SQLMAP_RUNTIME_WARNING", types)


class TestSqlmapAdapterStatsLogging(unittest.TestCase):
    """Stats logging uses caplog to check substring presence."""

    FIXTURE = (
        "Parameter: id (GET)\n"
        "    Type: boolean-based blind\n"
        "    Payload: id=1 AND 5678=5678\n"
    )

    def setUp(self):
        self.adapter = SqlmapAdapter()

    def test_stats_logged(self):
        with self.assertLogs("core.tool_adapters.sqlmap_adapter", level="INFO") as cm:
            self.adapter.parse("pack", "raw_outputs/sqlmap_0.txt", self.FIXTURE)
        # Check for substring, not exact match (avoids fragile formatting issues)
        found = any("SQLMAP_ADAPTER_STATS" in msg for msg in cm.output)
        self.assertTrue(found, f"Expected SQLMAP_ADAPTER_STATS in logs, got: {cm.output}")


if __name__ == "__main__":
    unittest.main()
