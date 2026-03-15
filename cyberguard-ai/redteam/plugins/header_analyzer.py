"""
redteam/plugins/header_analyzer.py
Security Header Analyzer — the first real Red Team plugin.

Checks HTTP response headers for missing or misconfigured security headers.
This is intentionally the simplest possible real plugin to prove the
full pipeline: orchestrator → plugin → result → evidence → finding.

Uses ToolAdapterBridge to execute curl and parse headers.
Falls back to raw string parsing if ToolAdapterBridge is unavailable
(e.g., in tests with mocked tool output).

MITRE ATT&CK: T1190 (Exploit Public-Facing Application)
"""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timezone
from typing import Dict, List

from redteam.models import (
    AttackResult,
    ExecutionOutcome,
    PluginCapability,
    PluginExecutionContext,
    RedTeamFinding,
)
from redteam.plugin_base import RedTeamPlugin

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Expected security headers and their descriptions
# ---------------------------------------------------------------------------

SECURITY_HEADERS: Dict[str, Dict[str, str]] = {
    "Strict-Transport-Security": {
        "severity": "High",
        "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' header.",
    },
    "Content-Security-Policy": {
        "severity": "High",
        "remediation": "Implement a Content-Security-Policy header to prevent XSS and injection attacks.",
    },
    "X-Content-Type-Options": {
        "severity": "Medium",
        "remediation": "Add 'X-Content-Type-Options: nosniff' header.",
    },
    "X-Frame-Options": {
        "severity": "Medium",
        "remediation": "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' header to prevent clickjacking.",
    },
    "X-XSS-Protection": {
        "severity": "Low",
        "remediation": "Add 'X-XSS-Protection: 1; mode=block' header (legacy but still useful).",
    },
    "Referrer-Policy": {
        "severity": "Low",
        "remediation": "Add 'Referrer-Policy: strict-origin-when-cross-origin' header.",
    },
    "Permissions-Policy": {
        "severity": "Low",
        "remediation": "Add a Permissions-Policy header to control browser feature access.",
    },
}


class HeaderAnalyzerPlugin(RedTeamPlugin):
    """Analyzes HTTP response headers for security misconfigurations."""

    def name(self) -> str:
        return "header_analyzer"

    def category(self) -> str:
        return "web"

    def mitre_ids(self) -> List[str]:
        return ["T1190"]

    def capabilities(self) -> PluginCapability:
        return PluginCapability(
            requires_network=True,
            requires_docker=False,
            safe_mode_supported=True,
            destructive=False,
            evidence_level="stdout",
            supports_scope_filtering=True,
            supports_timeout_override=True,
            default_timeout=30,
        )

    def run(self, context: PluginExecutionContext) -> AttackResult:
        """Fetch headers and analyze for missing security headers."""
        t0 = time.time()
        target_url = context.base_url or f"http://{context.target_host}"

        # Use tool_runner if available, otherwise return error
        if context.tool_runner:
            command = f"curl -s -I -w \" %{{http_code}}\" --max-time {context.timeout} {target_url}"
            tool_result = context.tool_runner.run_tool("curl", command, timeout=context.timeout)
            raw_headers = tool_result.raw_output
        else:
            # In test mode: check if raw_headers are injected via config
            raw_headers = context.config.get("_mock_headers", "")
            if not raw_headers:
                return AttackResult(
                    outcome=ExecutionOutcome.TOOL_FAILURE,
                    plugin_name=self.name(),
                    target=target_url,
                    error_message="No tool_runner available and no mock headers provided",
                    duration_sec=round(time.time() - t0, 3),
                )

        # Parse headers
        findings = self._analyze_headers(raw_headers, target_url)

        # Write evidence file if evidence_dir is set
        evidence_files = []
        if context.evidence_dir and raw_headers:
            evidence_path = os.path.join(
                context.evidence_dir, f"header_analysis_{context.target_host}.txt"
            )
            try:
                os.makedirs(context.evidence_dir, exist_ok=True)
                with open(evidence_path, "w", encoding="utf-8") as f:
                    f.write(f"# Header Analysis: {target_url}\n")
                    f.write(f"# Timestamp: {datetime.now(timezone.utc).isoformat()}\n\n")
                    f.write(raw_headers)
                evidence_files.append(evidence_path)
                # Set evidence path on findings
                for finding in findings:
                    finding.evidence_path = evidence_path
            except OSError as e:
                logger.warning(f"[HeaderAnalyzer] Could not write evidence: {e}")

        duration = round(time.time() - t0, 3)

        if findings:
            outcome = ExecutionOutcome.SUCCESS
        else:
            outcome = ExecutionOutcome.NO_SIGNAL

        return AttackResult(
            outcome=outcome,
            plugin_name=self.name(),
            target=target_url,
            findings=findings,
            raw_output=raw_headers,
            evidence_files=evidence_files,
            duration_sec=duration,
            started_at=datetime.fromtimestamp(t0, tz=timezone.utc).isoformat(),
            finished_at=datetime.now(timezone.utc).isoformat(),
        )

    def _analyze_headers(self, raw_headers: str, target_url: str) -> List[RedTeamFinding]:
        """Parse raw header string and identify missing security headers."""
        findings = []

        # Parse present headers (case-insensitive)
        present_headers = set()
        for line in raw_headers.split("\n"):
            line = line.strip()
            if ":" in line:
                header_name = line.split(":")[0].strip()
                present_headers.add(header_name.lower())

        # Check each expected security header
        for header_name, info in SECURITY_HEADERS.items():
            if header_name.lower() not in present_headers:
                findings.append(RedTeamFinding(
                    title=f"Missing Security Header: {header_name}",
                    severity=info["severity"],
                    finding_type="Missing-Header",
                    url=target_url,
                    evidence_snippet=f"Header '{header_name}' not found in server response",
                    mitre_ids=["T1190"],
                    remediation=info["remediation"],
                    confidence="CONFIRMED",
                ))

        return findings
