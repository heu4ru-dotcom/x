"""
RequestAnalyzer — Deep traffic inspection and intelligence extraction.

Analyzes intercepted HTTP(S) flows to discover:
  - New endpoints and paths
  - Input parameters (Query, Form, JSON, Path)
  - Sensitive tokens (JWT, API keys)
  - Security headers and cookies
  - File uploads and API structure

This data is used to enrich the AttackSurfaceGraph and provide
high-quality targets for the RT scanners.
"""

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

logger = logging.getLogger(__name__)

@dataclass
class InterceptedTraffic:
    """Represents a single HTTP transaction for analysis."""
    url: str
    method: str
    request_headers: Dict[str, str]
    request_body: Optional[bytes] = None
    response_status: int = 0
    response_headers: Dict[str, str] = field(default_factory=dict)
    response_body: Optional[bytes] = None

@dataclass
class AnalysisResult:
    """Structured insights derived from intercepted traffic."""
    url: str
    method: str
    path: str
    parameters: List[Dict[str, str]] = field(default_factory=list)
    tokens: List[Dict[str, str]] = field(default_factory=list)
    content_type: str = ""
    is_api: bool = False
    auth_found: bool = False

class RequestAnalyzer:
    """
    Passive traffic analysis engine.
    
    Processes InterceptedTraffic objects to extract nodes and relationships
    for the AttackSurfaceGraph.
    """

    def __init__(self):
        # Heuristic for interesting parameter names
        self._param_patterns = {
            "token": re.compile(r"token|auth|session|jwt|sid", re.I),
            "id": re.compile(r"id|uid|uuid|userid", re.I),
            "file": re.compile(r"file|path|url|redirect", re.I),
        }

    def analyze(self, traffic: InterceptedTraffic) -> AnalysisResult:
        """Perform deep analysis of a single request/response pair."""
        parsed = urlparse(traffic.url)
        path = parsed.path or "/"
        
        result = AnalysisResult(
            url=traffic.url,
            method=traffic.method.upper(),
            path=path,
            content_type=traffic.request_headers.get("Content-Type", "")
        )

        # 1. Extract Query Parameters
        if parsed.query:
            qs = parse_qs(parsed.query)
            for key, vals in qs.items():
                result.parameters.append({
                    "name": key,
                    "type": "query",
                    "value": vals[0] if vals else ""
                })

        # 2. Extract Body Parameters (JSON/Form)
        if traffic.request_body:
            self._analyze_body(traffic, result)

        # 3. Detect Tokens and Auth
        self._analyze_auth(traffic, result)

        # 4. API Heuristic
        if "/api/" in path.lower() or "json" in result.content_type.lower():
            result.is_api = True

        return result

    def _analyze_body(self, traffic: InterceptedTraffic, result: AnalysisResult):
        """Parse request body for parameters."""
        ctype = traffic.request_headers.get("Content-Type", "").lower()
        
        try:
            if "application/json" in ctype:
                data = json.loads(traffic.request_body.decode('utf-8', errors='ignore'))
                self._extract_json_params(data, result.parameters)
            elif "application/x-www-form-urlencoded" in ctype:
                qs = parse_qs(traffic.request_body.decode('utf-8', errors='ignore'))
                for key, vals in qs.items():
                    result.parameters.append({
                        "name": key,
                        "type": "form",
                        "value": vals[0] if vals else ""
                    })
        except Exception as e:
            logger.debug(f"Body analysis failed for {traffic.url}: {e}")

    def _extract_json_params(self, data: Any, params: List[Dict[str, str]], prefix: str = ""):
        """Recursively extract keys from JSON as parameters."""
        if isinstance(data, dict):
            for k, v in data.items():
                name = f"{prefix}.{k}" if prefix else k
                if isinstance(v, (dict, list)):
                    self._extract_json_params(v, params, name)
                else:
                    params.append({
                        "name": name,
                        "type": "json",
                        "value": str(v)
                    })
        elif isinstance(data, list) and data:
            # Analyze representative element
            self._extract_json_params(data[0], params, f"{prefix}[]")

    def _analyze_auth(self, traffic: InterceptedTraffic, result: AnalysisResult):
        """Detect authentication signals in headers and bodies."""
        auth_headers = ["Authorization", "X-API-Key", "X-Auth-Token", "Cookie"]
        for h in auth_headers:
            if h in traffic.request_headers:
                result.auth_found = True
                result.tokens.append({
                    "name": h,
                    "type": "header",
                    "value": traffic.request_headers[h][:50]  # Truncate for privacy/logs
                })
        
        # Check params for sensitive names
        for p in result.parameters:
            if self._param_patterns["token"].search(p["name"]):
                result.auth_found = True
                result.tokens.append({
                    "name": p["name"],
                    "type": "parameter",
                    "value": p["value"][:50]
                })
