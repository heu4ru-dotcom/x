"""
redteam/plugins/credential_checker.py
Brute-Force Login Detection Plugin.

Tests authentication endpoints for:
  1. Weak/common password acceptance
  2. Missing rate limiting / account lockout
  3. Verbose error messages revealing valid usernames

MITRE ATT&CK: T1110 (Brute Force)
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
# Common weak passwords for testing
# ---------------------------------------------------------------------------

COMMON_PASSWORDS: List[str] = [
    "admin", "password", "123456", "12345678", "password1",
    "admin123", "root", "toor", "letmein", "welcome",
    "qwerty", "abc123", "monkey", "master", "dragon",
    "login", "princess", "access", "hello", "charlie",
    "test", "test123", "guest", "guest123", "default",
]

COMMON_USERNAMES: List[str] = [
    "admin", "administrator", "root", "user", "test",
    "guest", "demo", "info", "support", "webmaster",
]


class CredentialCheckerPlugin(RedTeamPlugin):
    """Tests login endpoints for weak credentials and auth weaknesses."""

    def name(self) -> str:
        return "credential_checker"

    def category(self) -> str:
        return "auth"

    def mitre_ids(self) -> List[str]:
        return ["T1110"]

    def capabilities(self) -> PluginCapability:
        return PluginCapability(
            requires_network=True,
            requires_docker=False,
            safe_mode_supported=True,
            destructive=False,
            evidence_level="stdout",
            supports_scope_filtering=True,
            supports_timeout_override=True,
            default_timeout=60,
        )

    def run(self, context: PluginExecutionContext) -> AttackResult:
        """Test login endpoints for weak credentials."""
        t0 = time.time()
        target_url = context.base_url or f"http://{context.target_host}"
        findings: List[RedTeamFinding] = []
        evidence_files: List[str] = []
        raw_lines: List[str] = []

        login_paths = context.config.get("_login_paths", ["/login", "/admin/login", "/api/auth"])
        usernames = context.config.get("_usernames", COMMON_USERNAMES[:5])
        passwords = context.config.get("_passwords", COMMON_PASSWORDS[:10])
        mock_responses = context.config.get("_mock_responses", None)

        for path in login_paths:
            if context.cancel_event and context.cancel_event.is_set():
                break

            login_url = f"{target_url.rstrip('/')}{path}"
            failed_responses = set()
            rate_limit_detected = False

            for username in usernames:
                if context.cancel_event and context.cancel_event.is_set():
                    break

                for password in passwords:
                    # Execute login attempt
                    if mock_responses is not None:
                        key = f"{path}_{username}_{password}"
                        response = mock_responses.get(key, {"status": 401, "body": "Invalid credentials"})
                    elif context.tool_runner:
                        command = (
                            f'curl -s -o /dev/null -w "%{{http_code}}" '
                            f'-X POST -d "username={username}&password={password}" '
                            f'--max-time 5 "{login_url}"'
                        )
                        result = context.tool_runner.run_tool("curl", command, timeout=10)
                        try:
                            status = int(result.raw_output.strip())
                        except (ValueError, IndexError):
                            status = 0
                        response = {"status": status, "body": result.raw_output}
                    else:
                        continue

                    status_code = response.get("status", 0)
                    body = response.get("body", "")
                    raw_lines.append(f"{login_url} {username}:{password} => HTTP {status_code}")

                    # Check for successful login with weak credentials
                    if status_code in (200, 302, 303) and "invalid" not in body.lower():
                        findings.append(RedTeamFinding(
                            title=f"Weak credentials accepted: {username}:{password}",
                            severity="Critical",
                            finding_type="Weak-Credentials",
                            url=login_url,
                            parameter=f"username={username}",
                            evidence_snippet=(
                                f"Login succeeded with {username}:{password} "
                                f"(HTTP {status_code}). Immediate account compromise risk."
                            ),
                            mitre_ids=["T1110"],
                            remediation=(
                                "Enforce strong password policies. Implement MFA. "
                                "Block common passwords via a deny list."
                            ),
                            confidence="CONFIRMED",
                        ))

                    # Check for rate limiting
                    if status_code == 429:
                        rate_limit_detected = True

                    # Track failed response patterns for username enumeration
                    if status_code == 401:
                        failed_responses.add(body.strip()[:100])

            # Check for username enumeration
            if len(failed_responses) > 1:
                findings.append(RedTeamFinding(
                    title=f"Username enumeration possible on {path}",
                    severity="Medium",
                    finding_type="Username-Enumeration",
                    url=login_url,
                    evidence_snippet=(
                        f"Different error messages for valid vs invalid usernames: "
                        f"{len(failed_responses)} unique responses detected."
                    ),
                    mitre_ids=["T1110"],
                    remediation=(
                        "Use generic error messages like 'Invalid credentials' "
                        "regardless of whether the username exists."
                    ),
                    confidence="LIKELY",
                ))

            # Check for missing rate limiting
            if not rate_limit_detected and len(raw_lines) > 5:
                findings.append(RedTeamFinding(
                    title=f"No rate limiting on {path}",
                    severity="High",
                    finding_type="Missing-RateLimit",
                    url=login_url,
                    evidence_snippet=(
                        f"Sent {len(raw_lines)} login attempts without "
                        f"receiving HTTP 429. Brute-force attacks are feasible."
                    ),
                    mitre_ids=["T1110"],
                    remediation=(
                        "Implement rate limiting (max 5-10 attempts per minute). "
                        "Add progressive delays and account lockout after failures."
                    ),
                    confidence="LIKELY",
                ))

        # Write evidence
        if context.evidence_dir and raw_lines:
            evidence_path = os.path.join(
                context.evidence_dir, f"cred_check_{context.target_host}.txt"
            )
            try:
                os.makedirs(context.evidence_dir, exist_ok=True)
                with open(evidence_path, "w", encoding="utf-8") as f:
                    f.write(f"# Credential Check: {target_url}\n")
                    f.write(f"# Timestamp: {datetime.now(timezone.utc).isoformat()}\n\n")
                    f.write("\n".join(raw_lines))
                evidence_files.append(evidence_path)
                for finding in findings:
                    finding.evidence_path = evidence_path
            except OSError as e:
                logger.warning(f"[CredentialChecker] Could not write evidence: {e}")

        duration = round(time.time() - t0, 3)
        outcome = ExecutionOutcome.SUCCESS if findings else ExecutionOutcome.NO_SIGNAL

        return AttackResult(
            outcome=outcome,
            plugin_name=self.name(),
            target=target_url,
            findings=findings,
            raw_output="\n".join(raw_lines[:20]),
            evidence_files=evidence_files,
            duration_sec=duration,
            started_at=datetime.fromtimestamp(t0, tz=timezone.utc).isoformat(),
            finished_at=datetime.now(timezone.utc).isoformat(),
        )
