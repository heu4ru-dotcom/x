"""
Security Headers Evidence Binding Tests (C3_SNIPPET_INTEGRITY compliance).

Verifies that every finding produced by security_headers_analyzer contains
an evidence_snippet that is a verbatim substring of the referenced raw file.
This is the contract required by the RT5 Validator's C3 gate.

Also verifies:
- Missing-header findings are downgraded to LEAD (not CONFIRMED).
- CORS wildcard findings remain CONFIRMED with exact raw line snippet.
- file_path / evidence_file point to clean paths (no 'tool=' suffixes).
"""
import os
import re
import sys
import json
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.tool_adapters.security_headers_analyzer import (
    analyze_security_headers,
    _clean_raw_content,
)

# ANSI escape code stripper (matches validator.py)
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")

# Sample raw header content (simulates Docker curl -I output with ANSI codes
# and \r\r\n line endings, matching real production artifacts)
_RAW_HEADERS = (
    "HTTP/1.1 200 OK\r\r\n"
    "\x1b[1mServer\x1b[0m: nginx/1.19.0\r\r\n"
    "\x1b[1mDate\x1b[0m: Thu, 26 Feb 2026 12:50:52 GMT\r\r\n"
    "\x1b[1mContent-Type\x1b[0m: text/html; charset=utf-8\r\r\n"
    "\x1b[1mContent-Length\x1b[0m: 6940\r\r\n"
    "\x1b[1mConnection\x1b[0m: keep-alive\r\r\n"
    "\x1b[1mAccess-Control-Allow-Origin\x1b[0m: *\r\r\n"
    "\r\r\n"
    "\r\n"
)


class _EvidencePackMixin:
    """Helper to create a temporary evidence pack with raw headers."""

    def _create_pack(self, raw_content: str = _RAW_HEADERS) -> str:
        pack_dir = tempfile.mkdtemp(prefix="test_pack_")
        raw_dir = os.path.join(pack_dir, "raw_outputs")
        os.makedirs(raw_dir, exist_ok=True)
        raw_path = os.path.join(raw_dir, "rt1_security_headers.txt")
        # Write in BINARY mode to preserve \r\r\n exactly as Docker produces.
        # Python text mode would translate \r → platform line endings, breaking
        # the byte sequence that _clean_raw_content expects to normalize.
        with open(raw_path, "wb") as f:
            f.write(raw_content.encode("utf-8"))
        return pack_dir

    def _load_raw_normalized(self, pack_dir: str) -> str:
        """Load raw file with same normalization pipeline as the validator."""
        raw_path = os.path.join(pack_dir, "raw_outputs", "rt1_security_headers.txt")
        with open(raw_path, "rb") as f:
            raw_text = f.read().decode("utf-8", errors="ignore")
        raw_text = _ANSI_RE.sub("", raw_text)
        raw_text = raw_text.replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n")
        return raw_text


class TestC3SnippetIntegrity(unittest.TestCase, _EvidencePackMixin):
    """Core test: each evidence_snippet MUST be a verbatim substring of the raw file."""

    def test_all_snippets_are_verbatim(self):
        pack_dir = self._create_pack()
        normalized_raw = self._load_raw_normalized(pack_dir)
        findings = analyze_security_headers(pack_dir)

        self.assertGreater(len(findings), 0, "Should produce at least one finding")

        for f in findings:
            snippet = f["evidence_snippet"]
            # Normalize snippet the same way the validator does
            norm_snippet = snippet.replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n")
            norm_snippet = _ANSI_RE.sub("", norm_snippet)
            self.assertIn(
                norm_snippet, normalized_raw,
                f"C3_SNIPPET_INTEGRITY FAIL: evidence_snippet for '{f['title']}' "
                f"is NOT a verbatim substring of the raw file.\n"
                f"Snippet: {repr(snippet[:200])}\n"
                f"Raw (first 500): {repr(normalized_raw[:500])}"
            )


class TestMissingHeadersAreLeads(unittest.TestCase, _EvidencePackMixin):
    """Missing headers must be LEAD, not CONFIRMED."""

    def test_missing_header_confidence_is_lead(self):
        pack_dir = self._create_pack()
        findings = analyze_security_headers(pack_dir)
        missing_findings = [f for f in findings if "Missing" in f["title"]]
        self.assertGreater(len(missing_findings), 0)
        for f in missing_findings:
            self.assertEqual(
                f["confidence_label"], "LEAD",
                f"Missing-header finding '{f['title']}' should be LEAD, got {f['confidence_label']}"
            )
            self.assertEqual(f["status"], "lead")


class TestCORSWildcardIsConfirmed(unittest.TestCase, _EvidencePackMixin):
    """CORS wildcard finding must be CONFIRMED with exact raw line."""

    def test_cors_wildcard_confirmed(self):
        pack_dir = self._create_pack()
        findings = analyze_security_headers(pack_dir)
        cors_findings = [f for f in findings if "CORS" in f["title"]]
        self.assertEqual(len(cors_findings), 1, "Should detect CORS wildcard")
        cors = cors_findings[0]
        self.assertEqual(cors["confidence_label"], "CONFIRMED")
        self.assertIn("Access-Control-Allow-Origin", cors["evidence_snippet"])
        self.assertIn("*", cors["evidence_snippet"])

    def test_cors_snippet_is_exact_raw_line(self):
        pack_dir = self._create_pack()
        normalized_raw = self._load_raw_normalized(pack_dir)
        findings = analyze_security_headers(pack_dir)
        cors_findings = [f for f in findings if "CORS" in f["title"]]
        self.assertEqual(len(cors_findings), 1)
        snippet = cors_findings[0]["evidence_snippet"]
        norm_snippet = _ANSI_RE.sub("", snippet).replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n")
        self.assertIn(norm_snippet, normalized_raw)


class TestCleanFilePaths(unittest.TestCase, _EvidencePackMixin):
    """file_path and evidence_file must be clean paths, no 'tool=' suffix."""

    def test_no_tool_suffix_in_paths(self):
        pack_dir = self._create_pack()
        findings = analyze_security_headers(pack_dir)
        for f in findings:
            self.assertNotIn("tool=", f.get("file_path", ""),
                           f"file_path should not contain 'tool=': {f['file_path']}")
            self.assertNotIn("tool=", f.get("evidence_file", ""),
                           f"evidence_file should not contain 'tool=': {f['evidence_file']}")
            self.assertNotIn("tool=", f.get("source_file", ""),
                           f"source_file should not contain 'tool=': {f['source_file']}")


class TestNoFindingsWithoutHeaders(unittest.TestCase, _EvidencePackMixin):
    """If raw file has no parseable headers, return empty list."""

    def test_empty_raw_file(self):
        pack_dir = self._create_pack(raw_content="")
        findings = analyze_security_headers(pack_dir)
        self.assertEqual(len(findings), 0)

    def test_garbage_raw_file(self):
        pack_dir = self._create_pack(raw_content="This is just random text\nwith no headers\n")
        findings = analyze_security_headers(pack_dir)
        self.assertEqual(len(findings), 0)


class TestAllHeadersPresent(unittest.TestCase, _EvidencePackMixin):
    """If all security headers are present, only CORS issues (if any) should appear."""

    def test_all_present_no_missing_findings(self):
        raw = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Security-Policy: default-src 'self'\r\n"
            "Strict-Transport-Security: max-age=31536000\r\n"
            "X-Frame-Options: DENY\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Permissions-Policy: camera=()\r\n"
            "\r\n"
        )
        pack_dir = self._create_pack(raw_content=raw)
        findings = analyze_security_headers(pack_dir)
        missing = [f for f in findings if "Missing" in f["title"]]
        self.assertEqual(len(missing), 0, "No missing-header findings expected")


if __name__ == "__main__":
    unittest.main(verbosity=2)
