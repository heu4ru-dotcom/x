"""
redteam/plugins/tech_fingerprint.py
Technology Fingerprinting Plugin.

Identifies web technologies by analyzing:
  1. HTTP response headers (Server, X-Powered-By, etc.)
  2. HTML meta tags and page content
  3. Known file paths and signatures

MITRE ATT&CK: T1592 (Gather Victim Host Information)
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

# ---------------------------------------------------------------------------
# Technology signatures
# ---------------------------------------------------------------------------

# Header-based detection: (header_name, pattern, tech_name, category)
HEADER_SIGNATURES: List[Tuple[str, str, str, str]] = [
    ("server", r"apache[/\s]?([\d.]+)?", "Apache", "web_server"),
    ("server", r"nginx[/\s]?([\d.]+)?", "Nginx", "web_server"),
    ("server", r"microsoft-iis[/\s]?([\d.]+)?", "Microsoft IIS", "web_server"),
    ("server", r"litespeed", "LiteSpeed", "web_server"),
    ("server", r"cloudflare", "Cloudflare", "cdn"),
    ("x-powered-by", r"php[/\s]?([\d.]+)?", "PHP", "language"),
    ("x-powered-by", r"asp\.net", "ASP.NET", "framework"),
    ("x-powered-by", r"express", "Express.js", "framework"),
    ("x-powered-by", r"next\.js", "Next.js", "framework"),
    ("x-aspnet-version", r"([\d.]+)", "ASP.NET", "framework"),
    ("x-drupal-cache", r".*", "Drupal", "cms"),
    ("x-generator", r"wordpress", "WordPress", "cms"),
    ("x-generator", r"drupal", "Drupal", "cms"),
    ("x-generator", r"joomla", "Joomla", "cms"),
    ("set-cookie", r"wp_", "WordPress", "cms"),
    ("set-cookie", r"PHPSESSID", "PHP", "language"),
    ("set-cookie", r"JSESSIONID", "Java", "language"),
    ("set-cookie", r"ASP\.NET_SessionId", "ASP.NET", "framework"),
    ("set-cookie", r"connect\.sid", "Express.js", "framework"),
    ("x-varnish", r".*", "Varnish Cache", "cache"),
    ("x-cache", r".*cloudfront.*", "AWS CloudFront", "cdn"),
    ("via", r".*cloudfront.*", "AWS CloudFront", "cdn"),
]

# Body-based detection: (pattern, tech_name, category)
BODY_SIGNATURES: List[Tuple[str, str, str]] = [
    (r'<meta\s+name=["\']generator["\'].*?wordpress', "WordPress", "cms"),
    (r'<meta\s+name=["\']generator["\'].*?drupal', "Drupal", "cms"),
    (r'<meta\s+name=["\']generator["\'].*?joomla', "Joomla", "cms"),
    (r'wp-content/', "WordPress", "cms"),
    (r'wp-includes/', "WordPress", "cms"),
    (r'/sites/default/files/', "Drupal", "cms"),
    (r'Joomla!', "Joomla", "cms"),
    (r'<script[^>]*react', "React", "js_framework"),
    (r'ng-app=', "Angular", "js_framework"),
    (r'__NEXT_DATA__', "Next.js", "framework"),
    (r'__nuxt', "Nuxt.js", "framework"),
    (r'data-vue-', "Vue.js", "js_framework"),
    (r'jquery[.-](\d[\d.]+)\.min\.js', "jQuery", "js_library"),
    (r'bootstrap[.-](\d[\d.]+)', "Bootstrap", "css_framework"),
    (r'tailwindcss', "Tailwind CSS", "css_framework"),
]

# Version exposure severity
VERSION_SEVERITY: Dict[str, str] = {
    "web_server": "Medium",
    "language": "Medium",
    "framework": "Medium",
    "cms": "High",
    "js_framework": "Low",
    "js_library": "Low",
    "css_framework": "Info",
    "cdn": "Info",
    "cache": "Info",
}


class TechFingerprintPlugin(RedTeamPlugin):
    """Identifies web technologies and reports version exposure risks."""

    def name(self) -> str:
        return "tech_fingerprint"

    def category(self) -> str:
        return "recon"

    def mitre_ids(self) -> List[str]:
        return ["T1592"]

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
        """Fetch target and identify technologies from headers and body."""
        t0 = time.time()
        target_url = context.base_url or f"http://{context.target_host}"
        findings: List[RedTeamFinding] = []
        evidence_files: List[str] = []
        detected_techs: Dict[str, Dict] = {}  # tech_name → {version, category, source}

        # Fetch page with headers
        if context.tool_runner:
            command = f'curl -s -D - --max-time {context.timeout} "{target_url}"'
            result = context.tool_runner.run_tool("curl", command, timeout=context.timeout)
            raw_response = result.raw_output
        else:
            raw_response = context.config.get("_mock_response", "")

        if not raw_response:
            return AttackResult(
                outcome=ExecutionOutcome.TOOL_FAILURE,
                plugin_name=self.name(),
                target=target_url,
                error_message="No response data available",
                duration_sec=round(time.time() - t0, 3),
            )

        # Split headers and body
        headers_section, _, body = raw_response.partition("\r\n\r\n")
        if not body:
            headers_section, _, body = raw_response.partition("\n\n")

        # Parse headers into dict
        headers: Dict[str, str] = {}
        for line in headers_section.split("\n"):
            if ":" in line:
                key, _, val = line.partition(":")
                headers[key.strip().lower()] = val.strip()

        # Header-based detection
        for header_name, pattern, tech_name, category in HEADER_SIGNATURES:
            header_val = headers.get(header_name, "")
            if header_val:
                match = re.search(pattern, header_val, re.IGNORECASE)
                if match:
                    version = match.group(1) if match.lastindex else ""
                    if tech_name not in detected_techs:
                        detected_techs[tech_name] = {
                            "version": version,
                            "category": category,
                            "source": f"Header: {header_name}: {header_val[:80]}",
                        }

        # Body-based detection
        for pattern, tech_name, category in BODY_SIGNATURES:
            match = re.search(pattern, body, re.IGNORECASE)
            if match:
                version = match.group(1) if match.lastindex else ""
                if tech_name not in detected_techs:
                    detected_techs[tech_name] = {
                        "version": version,
                        "category": category,
                        "source": f"Body pattern: {pattern[:60]}",
                    }

        # Build raw output summary
        raw_lines = [
            f"# Technology Fingerprint: {target_url}",
            f"# Detected: {len(detected_techs)} technologies\n",
        ]

        # Generate findings
        for tech_name, info in sorted(detected_techs.items()):
            version = info["version"]
            category = info["category"]
            source = info["source"]
            severity = VERSION_SEVERITY.get(category, "Info")

            display = f"{tech_name}" + (f" {version}" if version else "")
            raw_lines.append(f"  [{category}] {display} — {source}")

            # Skip Info if not requested
            if severity == "Info" and not context.config.get("include_info", False):
                continue

            findings.append(RedTeamFinding(
                title=f"Technology detected: {display}",
                severity=severity,
                finding_type="Tech-Fingerprint",
                url=target_url,
                evidence_snippet=f"{display} detected via {source}",
                mitre_ids=["T1592"],
                remediation=self._get_remediation(tech_name, category, version),
                confidence="CONFIRMED" if version else "LIKELY",
            ))

        # Write evidence
        if context.evidence_dir:
            evidence_path = os.path.join(
                context.evidence_dir, f"tech_fingerprint_{context.target_host}.txt"
            )
            try:
                os.makedirs(context.evidence_dir, exist_ok=True)
                with open(evidence_path, "w", encoding="utf-8") as f:
                    f.write("\n".join(raw_lines))
                evidence_files.append(evidence_path)
                for finding in findings:
                    finding.evidence_path = evidence_path
            except OSError as e:
                logger.warning(f"[TechFingerprint] Could not write evidence: {e}")

        duration = round(time.time() - t0, 3)
        outcome = ExecutionOutcome.SUCCESS if findings else ExecutionOutcome.NO_SIGNAL

        return AttackResult(
            outcome=outcome,
            plugin_name=self.name(),
            target=target_url,
            findings=findings,
            raw_output="\n".join(raw_lines),
            evidence_files=evidence_files,
            duration_sec=duration,
            started_at=datetime.fromtimestamp(t0, tz=timezone.utc).isoformat(),
            finished_at=datetime.now(timezone.utc).isoformat(),
            metadata={"technologies_detected": len(detected_techs)},
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _get_remediation(tech: str, category: str, version: str) -> str:
        """Context-sensitive remediation advice."""
        if category == "web_server":
            return (
                f"Remove version information from {tech} server header. "
                f"Use 'ServerTokens Prod' (Apache) or 'server_tokens off' (Nginx)."
            )
        if category == "language":
            return (
                f"Hide {tech} version from X-Powered-By header. "
                f"Set 'expose_php = Off' (PHP) or equivalent."
            )
        if category == "cms":
            advice = f"Keep {tech} updated to the latest version."
            if version:
                advice += f" Current: {version}. Check for known CVEs."
            return advice
        if category == "framework":
            return f"Remove {tech} version disclosure. Keep framework updated."
        return f"Review {tech} exposure. Remove unnecessary version information."
