"""
redteam/plugins/csrf_detector.py
CSRF Detection Plugin.

Fetches HTML pages, extracts forms, and checks for:
  1. Missing CSRF tokens (hidden fields with csrf/token patterns)
  2. Missing SameSite cookie attribute
  3. Forms with POST method lacking token protection

Uses ToolAdapterBridge for consistent execution.
MITRE ATT&CK: T1189 (Drive-by Compromise)
"""

from __future__ import annotations

import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import Dict, List, Tuple

from redteam.models import (
    AttackResult,
    ExecutionOutcome,
    PluginCapability,
    PluginExecutionContext,
    RedTeamFinding,
)
from redteam.plugin_base import RedTeamPlugin

logger = logging.getLogger(__name__)

# Patterns that commonly indicate CSRF token fields
CSRF_TOKEN_PATTERNS = [
    r'name=["\']?csrf',
    r'name=["\']?_token',
    r'name=["\']?authenticity_token',
    r'name=["\']?__RequestVerificationToken',
    r'name=["\']?csrfmiddlewaretoken',
    r'name=["\']?_csrf',
    r'name=["\']?anti.?csrf',
    r'name=["\']?xsrf',
]


class CSRFDetectorPlugin(RedTeamPlugin):
    """Detects missing CSRF protections in web forms."""

    def name(self) -> str:
        return "csrf_detector"

    def category(self) -> str:
        return "web"

    def mitre_ids(self) -> List[str]:
        return ["T1189"]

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
        """Fetch target page, extract forms, check for CSRF protection."""
        t0 = time.time()
        target_url = context.base_url or f"http://{context.target_host}"
        findings: List[RedTeamFinding] = []
        all_raw_output: List[str] = []
        evidence_files: List[str] = []

        # Paths to check for forms
        paths = context.config.get("_test_paths", ["/", "/login", "/register", "/contact"])

        for path in paths:
            if context.cancel_event and context.cancel_event.is_set():
                break

            full_url = f"{target_url.rstrip('/')}{path}"

            # Fetch page
            if context.tool_runner:
                command = f'curl -s -D - --max-time {context.timeout} "{full_url}"'
                result = context.tool_runner.run_tool("curl", command, timeout=context.timeout)
                response = result.raw_output
            else:
                mock_responses = context.config.get("_mock_responses", {})
                response = mock_responses.get(path, "")

            if not response:
                continue

            all_raw_output.append(f"--- {full_url} ---\n{response[:1000]}")

            # Split headers and body
            headers_section, _, body = response.partition("\r\n\r\n")
            if not body:
                headers_section, _, body = response.partition("\n\n")

            # Check SameSite cookie attribute
            cookie_headers = [
                line for line in headers_section.split("\n")
                if line.lower().strip().startswith("set-cookie:")
            ]
            for cookie_line in cookie_headers:
                if "samesite" not in cookie_line.lower():
                    cookie_name = self._extract_cookie_name(cookie_line)
                    findings.append(RedTeamFinding(
                        title=f"Cookie missing SameSite attribute: {cookie_name}",
                        severity="Medium",
                        finding_type="CSRF-Cookie",
                        url=full_url,
                        evidence_snippet=f"Set-Cookie header lacks SameSite: {cookie_line.strip()[:120]}",
                        mitre_ids=["T1189"],
                        remediation="Add 'SameSite=Strict' or 'SameSite=Lax' to all Set-Cookie headers.",
                        confidence="CONFIRMED",
                    ))

            # Extract and check forms
            forms = self._extract_forms(body)
            for form_idx, form in enumerate(forms):
                method = form.get("method", "GET").upper()
                action = form.get("action", path)

                # Only POST/PUT/DELETE forms need CSRF tokens
                if method not in ("POST", "PUT", "DELETE", "PATCH"):
                    continue

                has_token = self._has_csrf_token(form["html"])
                if not has_token:
                    findings.append(RedTeamFinding(
                        title=f"POST form without CSRF token on {path}",
                        severity="High",
                        finding_type="CSRF-Form",
                        url=full_url,
                        parameter=f"form[{form_idx}] action={action}",
                        evidence_snippet=(
                            f"Form #{form_idx} uses {method} method but has no "
                            f"CSRF token field. Action: {action}"
                        ),
                        mitre_ids=["T1189"],
                        remediation=(
                            "Add a hidden CSRF token field to all state-changing forms. "
                            "Use a framework-provided CSRF middleware (e.g., Django's "
                            "{% csrf_token %}, Express csurf, Spring Security CSRF)."
                        ),
                        confidence="LIKELY",
                    ))

        # Write evidence
        if context.evidence_dir and all_raw_output:
            evidence_path = os.path.join(
                context.evidence_dir, f"csrf_scan_{context.target_host}.txt"
            )
            try:
                os.makedirs(context.evidence_dir, exist_ok=True)
                with open(evidence_path, "w", encoding="utf-8") as f:
                    f.write(f"# CSRF Scan: {target_url}\n")
                    f.write(f"# Timestamp: {datetime.now(timezone.utc).isoformat()}\n")
                    f.write(f"# Paths checked: {', '.join(paths)}\n\n")
                    f.write("\n\n".join(all_raw_output))
                evidence_files.append(evidence_path)
                for finding in findings:
                    finding.evidence_path = evidence_path
            except OSError as e:
                logger.warning(f"[CSRFDetector] Could not write evidence: {e}")

        duration = round(time.time() - t0, 3)
        outcome = ExecutionOutcome.SUCCESS if findings else ExecutionOutcome.NO_SIGNAL

        return AttackResult(
            outcome=outcome,
            plugin_name=self.name(),
            target=target_url,
            findings=findings,
            raw_output="\n".join(all_raw_output[:3]),
            evidence_files=evidence_files,
            duration_sec=duration,
            started_at=datetime.fromtimestamp(t0, tz=timezone.utc).isoformat(),
            finished_at=datetime.now(timezone.utc).isoformat(),
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_forms(html_body: str) -> List[Dict]:
        """Extract form tags from HTML body."""
        forms = []
        form_pattern = re.compile(r'<form\s[^>]*>(.*?)</form>', re.DOTALL | re.IGNORECASE)
        for match in form_pattern.finditer(html_body):
            form_tag = match.group(0)
            method_match = re.search(r'method=["\']?(\w+)', form_tag, re.IGNORECASE)
            action_match = re.search(r'action=["\']?([^"\'>\s]+)', form_tag, re.IGNORECASE)
            forms.append({
                "method": method_match.group(1) if method_match else "GET",
                "action": action_match.group(1) if action_match else "",
                "html": form_tag,
            })
        return forms

    @staticmethod
    def _has_csrf_token(form_html: str) -> bool:
        """Check if form HTML contains a CSRF token field."""
        form_lower = form_html.lower()
        for pattern in CSRF_TOKEN_PATTERNS:
            if re.search(pattern, form_lower):
                return True
        return False

    @staticmethod
    def _extract_cookie_name(cookie_line: str) -> str:
        """Extract cookie name from Set-Cookie header line."""
        parts = cookie_line.split(":", 1)
        if len(parts) > 1:
            cookie_part = parts[1].strip().split(";")[0].split("=")[0].strip()
            return cookie_part
        return "unknown"
