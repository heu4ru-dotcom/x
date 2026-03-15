import re
import os
import logging
from typing import Dict, Any, List, Set, Optional
from core.tool_adapters.base import ToolAdapter
from core.observations import ObservationType, create_observation

logger = logging.getLogger(__name__)


class CurlAdapter(ToolAdapter):
    """
    Standard adapter for Curl.
    Emits HTTP_STATUS, HTTP_HEADER, ROBOTS_RULE, SITEMAP_URL observations.
    v3: Redirect-chain aware, line-normalized, fallback-safe.
    """

    @property
    def name(self) -> str:
        return "curl"

    def prepare(self, context: Dict[str, Any]) -> Dict[str, Any]:
        url = context.get("url", "")
        return {
            "command": f"curl -i -L -s --max-time 10 {url}",
            "metadata": {"tool": "curl", "url": url}
        }

    def execute(self, runtime, prepared: Dict[str, Any]) -> Dict[str, Any]:
        pass

    def parse(self, pack_dir: str, raw_path: str, stdout: str) -> List[Dict[str, Any]]:
        observations = []
        file_ref = raw_path
        basename = os.path.basename(raw_path).lower()

        # ── Step 1: Normalize line endings (Docker CRLF, mixed) ──
        normalized = stdout.replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n")
        lines = normalized.split("\n")

        # Try to recover target_host from scan_state.json for the allowlist
        target_host = ""
        try:
            state_path = os.path.join(pack_dir, "scan_state.json")
            if os.path.exists(state_path):
                import json
                with open(state_path, "r") as f:
                    state = json.load(f)
                    target_host = state.get("target_host", "")
        except: pass

        def is_allowed(url: str) -> bool:
            if not target_host or not url:
                return True
            from urllib.parse import urlparse
            parsed = urlparse(url)
            return not parsed.netloc or parsed.netloc == target_host

        # Counters for capping
        counts = {"HTTP_STATUS": 0, "HTTP_HEADER": 0, "ROBOTS": 0, "SITEMAP": 0, "HTML": 0}
        MAX_PER_TYPE = 20

        # Patterns
        status_pattern = re.compile(r"^HTTP\/[\d.]+\s+(\d{3})")
        header_pattern = re.compile(r"^([A-Za-z0-9\-]+):\s*(.+)$")
        robots_pattern = re.compile(r"^\s*(Allow|Disallow|Sitemap|User-agent)\s*:\s*(.*)$", re.I)
        sitemap_pattern = re.compile(r"<loc>(.*?)<\/loc>", re.I)

        # HTML Patterns
        html_link_pattern = re.compile(r'<a\s+(?:[^>]*?\s+)?href="([^"]*)"', re.IGNORECASE)
        html_form_pattern = re.compile(r'<form\s+(?:[^>]*?\s+)?action="([^"]*)"', re.IGNORECASE)
        html_input_pattern = re.compile(r'<input\s+(?:[^>]*?\s+)?name="([^"]*)"', re.IGNORECASE)

        sensitive_headers = {"cookie", "set-cookie", "authorization", "proxy-authorization", "proxy-authenticate", "www-authenticate"}

        # ── Step 2: Redirect-chain aware parsing ──
        # header_block re-enters True on each new HTTP/ status line
        header_block = True
        raw_header_lines = []  # Collect for fallback

        for i, line in enumerate(lines):
            stripped = line.strip()

            # Re-enter header mode on new HTTP status line (redirect chains)
            if status_pattern.match(stripped):
                header_block = True

            if not stripped:
                if header_block:
                    header_block = False
                continue

            if header_block:
                raw_header_lines.append(stripped)

                # 1. HTTP Status & Headers
                status_match = status_pattern.match(stripped)
                if status_match and counts["HTTP_STATUS"] < MAX_PER_TYPE:
                    obs = create_observation(ObservationType.HTTP_STATUS, "http_response", "status_code", status_match.group(1), file_ref, i+1, i+1)
                    if obs: observations.append(obs); counts["HTTP_STATUS"] += 1
                    continue

                header_match = header_pattern.match(stripped)
                if header_match and counts["HTTP_HEADER"] < MAX_PER_TYPE:
                    key, val = header_match.group(1), header_match.group(2).strip()
                    if key.lower() in sensitive_headers: val = "[REDACTED]"
                    obs = create_observation(ObservationType.HTTP_HEADER, "http_response", key, val, file_ref, i+1, i+1)
                    if obs: observations.append(obs); counts["HTTP_HEADER"] += 1
                    continue
            else:
                # 2. Robots.txt
                if "robots" in basename:
                    # Remove BOM if present
                    stripped = stripped.lstrip('\ufeff')

                    # Ignore comments
                    if "#" in stripped:
                        stripped = stripped.split("#")[0].strip()
                    if not stripped: continue

                    robot_match = robots_pattern.match(stripped)
                    if robot_match and counts["ROBOTS"] < MAX_PER_TYPE:
                        directive, val = robot_match.group(1).lower(), robot_match.group(2).strip()
                        if val and (directive in ["allow", "disallow"]):
                            otype = ObservationType.ROBOTS_ALLOW if directive == "allow" else ObservationType.ROBOTS_DISALLOW
                            obs = create_observation(otype, "robots.txt", directive, val, file_ref, i+1, i+1)
                            if obs: observations.append(obs); counts["ROBOTS"] += 1
                    continue

                # 3. Sitemap.xml
                if "sitemap" in basename:
                    # Try XML parsing first
                    try:
                        from xml.dom import minidom
                        dom = minidom.parseString(stripped)
                        locs = dom.getElementsByTagName('loc')
                        for loc in locs:
                            if loc.firstChild and counts["SITEMAP"] < MAX_PER_TYPE:
                                url = loc.firstChild.data.strip()
                                if is_allowed(url):
                                    obs = create_observation(ObservationType.SITEMAP_URL, "sitemap.xml", "loc", url, file_ref, i+1, i+1)
                                    if obs: observations.append(obs); counts["SITEMAP"] += 1
                        if locs: continue
                    except:
                        pass

                    sitemap_match = sitemap_pattern.search(stripped)
                    if sitemap_match and counts["SITEMAP"] < MAX_PER_TYPE:
                        url = sitemap_match.group(1).strip()
                        if is_allowed(url):
                            obs = create_observation(ObservationType.SITEMAP_URL, "sitemap.xml", "loc", url, file_ref, i+1, i+1)
                            if obs: observations.append(obs); counts["SITEMAP"] += 1
                    continue

                # 4. HTML Body Extraction
                if counts["HTML"] < MAX_PER_TYPE:
                    for m in html_link_pattern.finditer(line):
                        url = m.group(1).strip()
                        if url and is_allowed(url):
                             obs = create_observation(ObservationType.HTML_LINK, "html_body", "href", url, file_ref, i+1, i+1)
                             if obs: observations.append(obs); counts["HTML"] += 1

                    for m in html_form_pattern.finditer(line):
                        action = m.group(1).strip()
                        if action and is_allowed(action):
                             obs = create_observation(ObservationType.FORM_ACTION, "html_body", "action", action, file_ref, i+1, i+1)
                             if obs: observations.append(obs); counts["HTML"] += 1

                    for m in html_input_pattern.finditer(line):
                        name = m.group(1).strip()
                        if name:
                             obs = create_observation(ObservationType.INPUT_NAME, "html_body", "name", name, file_ref, i+1, i+1)
                             if obs: observations.append(obs); counts["HTML"] += 1

        # ── Step 3: Fallbacks — never silently discard valid content ──

        # Fallback A: If headers exist but structured parsing found 0
        if counts["HTTP_HEADER"] == 0 and raw_header_lines:
            raw_block = "\n".join(raw_header_lines[:30])  # Cap at 30 lines
            obs = create_observation(
                ObservationType.HTTP_HEADER, "http_response", "raw_headers",
                raw_block, file_ref, 1, min(len(raw_header_lines), 30)
            )
            if obs:
                obs["meta"] = obs.get("meta", {})
                obs["meta"]["adapter_fallback_used"] = True
                observations.append(obs)
                counts["HTTP_HEADER"] += 1

        # Fallback B: robots.txt body present but no rule extracted
        if "robots" in basename and counts["ROBOTS"] == 0:
            # Collect all non-header body content
            body_lines = []
            in_body = False
            for line in lines:
                if not line.strip() and not in_body:
                    in_body = True
                    continue
                if in_body:
                    body_lines.append(line)
            if body_lines:
                raw_body = "\n".join(body_lines[:50])  # Cap at 50 lines
                obs = create_observation(
                    ObservationType.ROBOTS_DISALLOW, "robots.txt", "raw_content",
                    raw_body, file_ref, 1, len(body_lines)
                )
                if obs:
                    obs["meta"] = obs.get("meta", {})
                    obs["meta"]["adapter_fallback_used"] = True
                    observations.append(obs)
                    counts["ROBOTS"] += 1

        # Fallback C: sitemap.xml body present but no URL extracted
        if "sitemap" in basename and counts["SITEMAP"] == 0:
            body_lines = []
            in_body = False
            for line in lines:
                if not line.strip() and not in_body:
                    in_body = True
                    continue
                if in_body:
                    body_lines.append(line)
            if body_lines:
                raw_body = "\n".join(body_lines)[:4096]  # First 4KB
                obs = create_observation(
                    ObservationType.SITEMAP_URL, "sitemap.xml", "raw_content",
                    raw_body, file_ref, 1, len(body_lines)
                )
                if obs:
                    obs["meta"] = obs.get("meta", {})
                    obs["meta"]["adapter_fallback_used"] = True
                    observations.append(obs)
                    counts["SITEMAP"] += 1

        import json
        logger.info(f"CURL_ADAPTER_STATS {json.dumps({'file': file_ref, 'counts': counts})}")
        return observations

    def supported_observation_types(self) -> Set[str]:
        return {"HTTP_STATUS", "HTTP_HEADER", "ROBOTS_ALLOW", "ROBOTS_DISALLOW", "SITEMAP_URL", "HTML_LINK", "FORM_ACTION", "INPUT_NAME"}
