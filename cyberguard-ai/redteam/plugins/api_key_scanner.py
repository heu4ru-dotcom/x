"""
redteam/plugins/api_key_scanner.py
API Key / Secret Exposure Scanner Plugin.

Scans HTTP responses and common paths for exposed:
  1. API keys and tokens in headers/body
  2. Cloud provider credentials (AWS, GCP, Azure)
  3. Secret files (.env, config files with credentials)

MITRE ATT&CK: T1552 (Unsecured Credentials)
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
# Secret patterns: (name, regex, severity, description)
# ---------------------------------------------------------------------------

SECRET_PATTERNS: List[Dict[str, str]] = [
    # AWS
    {"name": "AWS Access Key", "pattern": r"AKIA[0-9A-Z]{16}",
     "severity": "Critical", "desc": "AWS IAM access key exposed. Full cloud compromise risk."},
    {"name": "AWS Secret Key", "pattern": r"(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})",
     "severity": "Critical", "desc": "AWS secret key exposed. Full cloud account takeover."},
    # Google Cloud
    {"name": "GCP API Key", "pattern": r"AIza[0-9A-Za-z\-_]{35}",
     "severity": "High", "desc": "Google Cloud API key exposed."},
    {"name": "GCP Service Account", "pattern": r'"type"\s*:\s*"service_account"',
     "severity": "Critical", "desc": "GCP service account JSON key exposed."},
    # Azure
    {"name": "Azure Storage Key", "pattern": r"(?i)AccountKey\s*=\s*[A-Za-z0-9+/=]{86}==",
     "severity": "Critical", "desc": "Azure storage account key exposed."},
    # Generic
    {"name": "Private Key", "pattern": r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
     "severity": "Critical", "desc": "Private key file exposed. Authentication bypass risk."},
    {"name": "JWT Token", "pattern": r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
     "severity": "High", "desc": "JWT token exposed. Session hijacking risk."},
    {"name": "GitHub Token", "pattern": r"gh[pous]_[A-Za-z0-9_]{36}",
     "severity": "Critical", "desc": "GitHub personal access token exposed."},
    {"name": "Slack Token", "pattern": r"xox[baprs]-[0-9A-Za-z\-]+",
     "severity": "High", "desc": "Slack API token exposed."},
    {"name": "Stripe Key", "pattern": r"sk_live_[0-9a-zA-Z]{24,}",
     "severity": "Critical", "desc": "Stripe live secret key exposed. Financial data at risk."},
    {"name": "Database URL", "pattern": r"(?i)(mysql|postgres|mongodb|redis)://[^\s'\"]+:[^\s'\"]+@",
     "severity": "Critical", "desc": "Database connection string with credentials exposed."},
    {"name": "Generic API Key", "pattern": r"(?i)(api[_\-]?key|apikey|api_secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})",
     "severity": "Medium", "desc": "Generic API key or secret exposed."},
    {"name": "Password in Config", "pattern": r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]?[^\s'\"]{6,}",
     "severity": "High", "desc": "Hardcoded password found in response/config."},
    {"name": "Bearer Token", "pattern": r"(?i)bearer\s+[A-Za-z0-9_\-.~+/]+=*",
     "severity": "High", "desc": "Bearer authentication token exposed."},
]

# Paths likely to contain secrets
SECRET_PATHS: List[str] = [
    "/.env", "/config.json", "/config.yml", "/config.yaml",
    "/wp-config.php", "/settings.py", "/application.properties",
    "/.git/config", "/api/config", "/debug/vars",
    "/swagger.json", "/api-docs", "/.well-known/openid-configuration",
]


class APIKeyScannerPlugin(RedTeamPlugin):
    """Scans responses for exposed API keys, tokens, and secrets."""

    def name(self) -> str:
        return "api_key_scanner"

    def category(self) -> str:
        return "auth"

    def mitre_ids(self) -> List[str]:
        return ["T1552"]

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
        """Fetch common config paths and scan for secret patterns."""
        t0 = time.time()
        target_url = context.base_url or f"http://{context.target_host}"
        findings: List[RedTeamFinding] = []
        evidence_files: List[str] = []
        raw_lines: List[str] = []

        paths = context.config.get("_scan_paths", SECRET_PATHS)
        mock_responses = context.config.get("_mock_responses", None)
        seen_secrets = set()  # Deduplicate findings

        for path in paths:
            if context.cancel_event and context.cancel_event.is_set():
                break

            full_url = f"{target_url.rstrip('/')}{path}"

            # Fetch page content
            if mock_responses is not None:
                response_body = mock_responses.get(path, "")
            elif context.tool_runner:
                command = f'curl -s --max-time 5 "{full_url}"'
                result = context.tool_runner.run_tool("curl", command, timeout=10)
                response_body = result.raw_output
            else:
                continue

            if not response_body:
                continue

            raw_lines.append(f"--- {full_url} ({len(response_body)} bytes) ---")

            # Scan for secret patterns
            for pattern_info in SECRET_PATTERNS:
                matches = re.finditer(pattern_info["pattern"], response_body)
                for match in matches:
                    secret_preview = match.group(0)[:30] + "..."
                    dedup_key = f"{pattern_info['name']}_{path}"

                    if dedup_key in seen_secrets:
                        continue
                    seen_secrets.add(dedup_key)

                    raw_lines.append(f"  FOUND: {pattern_info['name']} — {secret_preview}")

                    findings.append(RedTeamFinding(
                        title=f"{pattern_info['name']} exposed on {path}",
                        severity=pattern_info["severity"],
                        finding_type="Secret-Exposure",
                        url=full_url,
                        evidence_snippet=(
                            f"{pattern_info['desc']} "
                            f"Found at {path}: {secret_preview}"
                        ),
                        mitre_ids=["T1552"],
                        remediation=(
                            "Remove secrets from public-facing responses immediately. "
                            "Rotate all exposed credentials. Use environment variables "
                            "or a secrets manager (Vault, AWS Secrets Manager)."
                        ),
                        confidence="CONFIRMED",
                    ))

        # Write evidence
        if context.evidence_dir and raw_lines:
            evidence_path = os.path.join(
                context.evidence_dir, f"api_keys_{context.target_host}.txt"
            )
            try:
                os.makedirs(context.evidence_dir, exist_ok=True)
                with open(evidence_path, "w", encoding="utf-8") as f:
                    f.write(f"# API Key/Secret Scan: {target_url}\n")
                    f.write(f"# Timestamp: {datetime.now(timezone.utc).isoformat()}\n\n")
                    f.write("\n".join(raw_lines))
                evidence_files.append(evidence_path)
                for finding in findings:
                    finding.evidence_path = evidence_path
            except OSError as e:
                logger.warning(f"[APIKeyScanner] Could not write evidence: {e}")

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
            metadata={"paths_scanned": len(paths), "secrets_found": len(findings)},
        )
