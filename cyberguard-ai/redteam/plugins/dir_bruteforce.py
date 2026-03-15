"""
redteam/plugins/dir_bruteforce.py
Directory Brute-Force Plugin.

Wraps dirb/gobuster via ToolAdapterBridge for directory enumeration.
Falls back to curl-based probing if dirb is unavailable.

Discovers hidden directories, backup files, admin panels,
and common sensitive paths.

MITRE ATT&CK: T1083 (File and Directory Discovery)
"""

from __future__ import annotations

import logging
import os
import re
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
# Common paths to check when tool-based brute-force isn't available
# ---------------------------------------------------------------------------

DEFAULT_WORDLIST: List[str] = [
    "/admin", "/administrator", "/login", "/wp-admin", "/wp-login.php",
    "/phpmyadmin", "/cpanel", "/.env", "/.git/config", "/.htaccess",
    "/backup", "/backup.zip", "/backup.sql", "/db.sql", "/dump.sql",
    "/config.php", "/config.yml", "/config.json", "/web.config",
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/api", "/api/v1", "/swagger.json", "/api-docs",
    "/server-status", "/server-info", "/.DS_Store",
    "/debug", "/test", "/staging", "/dev", "/old",
    "/wp-content/uploads", "/uploads", "/files",
    "/console", "/shell", "/cmd",
]

# HTTP status codes that indicate a discovered path
INTERESTING_CODES = {200, 201, 301, 302, 307, 308, 401, 403}

# Status codes that indicate high-value discoveries
HIGH_VALUE_CODES = {200, 201}


class DirBruteforcePlugin(RedTeamPlugin):
    """Directory brute-force / sensitive path discovery."""

    def name(self) -> str:
        return "dir_bruteforce"

    def category(self) -> str:
        return "web"

    def mitre_ids(self) -> List[str]:
        return ["T1083"]

    def capabilities(self) -> PluginCapability:
        return PluginCapability(
            requires_network=True,
            requires_docker=False,
            safe_mode_supported=True,
            destructive=False,
            evidence_level="stdout",
            supports_scope_filtering=True,
            supports_timeout_override=True,
            default_timeout=120,
        )

    def run(self, context: PluginExecutionContext) -> AttackResult:
        """Probe common directories and sensitive paths."""
        t0 = time.time()
        target_url = context.base_url or f"http://{context.target_host}"
        findings: List[RedTeamFinding] = []
        all_raw_output: List[str] = []
        evidence_files: List[str] = []

        wordlist = context.config.get("_wordlist", DEFAULT_WORDLIST)
        mock_responses = context.config.get("_mock_responses", None)

        for path in wordlist:
            if context.cancel_event and context.cancel_event.is_set():
                break

            full_url = f"{target_url.rstrip('/')}{path}"

            # Execute check
            if mock_responses is not None:
                # Test mode
                status_code = mock_responses.get(path, 404)
                response_line = f"{full_url} => HTTP {status_code}"
            elif context.tool_runner:
                command = (
                    f'curl -s -o /dev/null -w "%{{http_code}}" '
                    f'--max-time 5 "{full_url}"'
                )
                result = context.tool_runner.run_tool("curl", command, timeout=10)
                try:
                    status_code = int(result.raw_output.strip().split()[-1])
                except (ValueError, IndexError):
                    status_code = 0
                response_line = f"{full_url} => HTTP {status_code}"
            else:
                continue

            all_raw_output.append(response_line)

            # Analyze result
            if status_code in INTERESTING_CODES:
                severity = self._classify_severity(path, status_code)
                findings.append(RedTeamFinding(
                    title=f"Discovered path: {path} (HTTP {status_code})",
                    severity=severity,
                    finding_type="Directory-Discovery",
                    url=full_url,
                    evidence_snippet=response_line,
                    mitre_ids=["T1083"],
                    remediation=self._get_remediation(path, status_code),
                    confidence="CONFIRMED" if status_code in HIGH_VALUE_CODES else "LIKELY",
                ))

        # Write evidence
        if context.evidence_dir and all_raw_output:
            evidence_path = os.path.join(
                context.evidence_dir, f"dir_scan_{context.target_host}.txt"
            )
            try:
                os.makedirs(context.evidence_dir, exist_ok=True)
                with open(evidence_path, "w", encoding="utf-8") as f:
                    f.write(f"# Directory Brute-Force: {target_url}\n")
                    f.write(f"# Timestamp: {datetime.now(timezone.utc).isoformat()}\n")
                    f.write(f"# Paths tested: {len(wordlist)}\n\n")
                    f.write("\n".join(all_raw_output))
                evidence_files.append(evidence_path)
                for finding in findings:
                    finding.evidence_path = evidence_path
            except OSError as e:
                logger.warning(f"[DirBruteforce] Could not write evidence: {e}")

        duration = round(time.time() - t0, 3)
        outcome = ExecutionOutcome.SUCCESS if findings else ExecutionOutcome.NO_SIGNAL

        return AttackResult(
            outcome=outcome,
            plugin_name=self.name(),
            target=target_url,
            findings=findings,
            raw_output="\n".join(all_raw_output[:20]),
            evidence_files=evidence_files,
            duration_sec=duration,
            started_at=datetime.fromtimestamp(t0, tz=timezone.utc).isoformat(),
            finished_at=datetime.now(timezone.utc).isoformat(),
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _classify_severity(path: str, status_code: int) -> str:
        """Classify finding severity based on path and status code."""
        critical_paths = {".env", ".git/config", "backup.sql", "dump.sql", "db.sql"}
        high_paths = {"admin", "phpmyadmin", "cpanel", "wp-admin", ".htaccess", "config.php",
                      "config.yml", "web.config", "console", "shell", "cmd"}

        path_lower = path.lstrip("/").lower()

        if path_lower in critical_paths and status_code in HIGH_VALUE_CODES:
            return "Critical"
        for hp in high_paths:
            if hp in path_lower:
                return "High" if status_code in HIGH_VALUE_CODES else "Medium"
        if status_code in HIGH_VALUE_CODES:
            return "Medium"
        return "Low"

    @staticmethod
    def _get_remediation(path: str, status_code: int) -> str:
        """Context-sensitive remediation advice."""
        if ".env" in path or ".git" in path:
            return "Remove sensitive files from web root. Block access via server configuration."
        if "backup" in path.lower() or "dump" in path.lower():
            return "Remove backup files from publicly accessible directories."
        if "admin" in path.lower() or "cpanel" in path.lower():
            return "Restrict admin panel access to authorized IPs. Use strong authentication."
        if status_code == 403:
            return "Access is forbidden but the path exists. Verify this is intentional."
        if status_code in (301, 302):
            return "Path redirects — verify the redirect target is appropriate."
        return "Restrict or remove unnecessary directories from web root."
