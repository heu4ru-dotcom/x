"""
ParameterExtractor — Intelligent parameter detection for CyberGuard-AI.

Extracts input parameters from multiple sources:
  - Query strings (?id=123&name=foo)
  - HTML forms (POST/GET with input fields)
  - JSON request/response bodies
  - REST API path segments (/api/users/{id})
  - HTTP headers (Cookie, Authorization)
  - JavaScript fetch/XHR payloads

Each extracted parameter is returned as a ParameterResult dataclass
ready for graph registration.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, unquote, urlparse
from html.parser import HTMLParser

logger = logging.getLogger(__name__)


# -------------------------------------------------------------------------
# Result types
# -------------------------------------------------------------------------

@dataclass
class ParameterCandidate:
    """
    Enriched parameter discovery record for CyberGuard-AI.
    Used for Batch 1+ discovery-to-parameter-extraction pipeline.
    """
    name: str
    source_url: str        # URL where the parameter was first discovered
    endpoint: str          # Target endpoint for the parameter
    method: str            # HTTP method (GET, POST, etc.)
    location: str          # query | form | body | path | xhr | header | cookie
    discovery_source: str  # e.g., playwright_xhr, async_html, static_js
    confidence: str        # low | medium | high
    high_priority: bool = False
    sample_value: str = ""
    sources: List[str] = field(default_factory=list) # List of discovery sources
    source_count: int = 1
    evidence_count: int = 1

    def to_legacy_dict(self) -> Dict[str, Any]:
        """Backward compatibility for legacy consumers (e.g. discovery.py scoring)."""
        return {
            "name": self.name,
            "param": self.name,            # Added for _score_candidates
            "param_type": self.location,
            "sample_value": self.sample_value,
            "value": self.sample_value,       # Added for _score_candidates
            "endpoint_path": self.endpoint,
            "base_url": self.endpoint,        # Added for _score_candidates
            "url": self.endpoint,             # Added for _score_candidates (line 1009)
            "method": self.method,
            "source": self.discovery_source,
            "discovered_on": self.source_url,  # Added for _score_candidates
            "evidence_refs": [self.source_url], # Added for _score_candidates
            "injectable": self.high_priority,
            "is_form": self.location == "form" # Added for _score_candidates
        }


@dataclass
class ParameterResult:
    """A single discovered parameter (LEGACY wrapper)."""
    name: str
    param_type: str         # query | form | json | path | header | cookie
    sample_value: str = ""
    endpoint_path: str = ""
    method: str = "GET"
    source: str = ""        # where it was found (e.g. "form_action=/login")
    injectable: bool = False  # heuristic: likely testable for injection


@dataclass
class FormResult:
    """A discovered HTML form structure."""
    action: str
    method: str = "POST"
    inputs: List[Dict[str, str]] = field(default_factory=list)
    # inputs: [{"name": "username", "type": "text", "value": ""}]


@dataclass
class EndpointResult:
    """A discovered API/web endpoint."""
    url: str
    path: str
    method: str = "GET"
    status_code: int = 0
    content_type: str = ""
    source: str = ""        # how it was discovered
    parameters: List[ParameterCandidate] = field(default_factory=list)
    legacy_parameters: List[ParameterResult] = field(default_factory=list)
    forms: List[FormResult] = field(default_factory=list)


# -------------------------------------------------------------------------
# HTML Form Parser
# -------------------------------------------------------------------------

class _FormParser(HTMLParser):
    """Extract <form> elements and their <input>/<select>/<textarea> children."""

    def __init__(self):
        super().__init__()
        self.forms: List[FormResult] = []
        self._current_form: Optional[FormResult] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, str]]):
        attr_dict = dict(attrs)

        if tag == "form":
            self._current_form = FormResult(
                action=attr_dict.get("action", ""),
                method=attr_dict.get("method", "GET").upper(),
            )

        elif tag in ("input", "select", "textarea") and self._current_form:
            name = attr_dict.get("name", "")
            if name:
                self._current_form.inputs.append({
                    "name": name,
                    "type": attr_dict.get("type", "text"),
                    "value": attr_dict.get("value", ""),
                    "placeholder": attr_dict.get("placeholder", ""),
                    "id": attr_dict.get("id", ""),
                })

    def handle_endtag(self, tag: str):
        if tag == "form" and self._current_form:
            self.forms.append(self._current_form)
            self._current_form = None


# -------------------------------------------------------------------------
# ParameterExtractor
# -------------------------------------------------------------------------

class ParameterExtractor:
    """
    Multi-source parameter extraction engine.
    Unified in Batch 1 to produce ParameterCandidate objects.
    """

    # Heuristic: names that suggest injectability
    _INJECTABLE_NAMES: Set[str] = {
        "id", "user", "uid", "userid", "user_id",
        "name", "username", "email", "login",
        "search", "query", "q", "s", "keyword",
        "page", "file", "path", "url", "redirect", "next", "return",
        "sort", "order", "orderby", "dir",
        "cat", "category", "type", "action", "cmd",
        "token", "session", "key",
        "password", "pass", "pwd",
        "comment", "msg", "message", "text", "body", "content",
        "item", "product", "article",
    }

    # REST path parameter patterns
    _REST_PATTERNS: List[re.Pattern] = [
        re.compile(r"/(\d+)(?:/|$)"),                     # /users/123
        re.compile(r"/([0-9a-f]{8,})(?:/|$)", re.I),      # /items/a1b2c3d4
        re.compile(r"\{(\w+)\}"),                          # /users/{id}
        re.compile(r":(\w+)"),                             # /users/:id
    ]

    # ---- URL query string extraction ---------------------------------

    def extract_from_url(self, url: str) -> List[ParameterCandidate]:
        """Extract parameters from URL query string."""
        parsed = urlparse(url)
        candidates = []

        qs = parse_qs(parsed.query, keep_blank_values=True)
        for name, values in qs.items():
            value = values[0] if values else ""
            candidates.append(ParameterCandidate(
                name=name,
                source_url=url,
                endpoint=parsed.path or "/",
                method="GET",
                location="query",
                discovery_source="url_query",
                confidence="high",
                sample_value=unquote(value),
                sources=["url_query"],
                high_priority=self._is_injectable(name, value)
            ))

        # Also check for REST path params
        candidates.extend(self.extract_rest_params(parsed.path, source_url=url))

        return candidates

    # ---- HTML form extraction ----------------------------------------

    def extract_forms(
        self,
        html: str,
        base_url: str = "",
    ) -> Tuple[List[FormResult], List[ParameterCandidate]]:
        """
        Extract forms and their parameters from HTML.
        Resilient: Handle missing action/method.
        """
        parser = _FormParser()
        try:
            parser.feed(html)
        except Exception as e:
            logger.debug(f"HTML parse error: {e}")

        all_candidates = []
        for form in parser.forms:
            # Resilience: If action is empty, use current page URL (base_url)
            action = form.action
            if not action and base_url:
                parsed_base = urlparse(base_url)
                action = parsed_base.path or "/"
            
            if not action:
                action = "/"
            
            if not action.startswith(("http://", "https://", "/")):
                action = "/" + action

            # Method fallback
            method = form.method or "POST"

            for inp in form.inputs:
                all_candidates.append(ParameterCandidate(
                    name=inp["name"],
                    source_url=base_url,
                    endpoint=action,
                    method=method,
                    location="form",
                    discovery_source="html_form",
                    confidence="medium",
                    sample_value=inp.get("value", ""),
                    sources=["html_form"],
                    high_priority=self._is_injectable(inp["name"], inp.get("value", ""))
                ))

        return parser.forms, all_candidates

    # ---- JSON body extraction ----------------------------------------

    def extract_from_json(
        self,
        body: str,
        endpoint: str = "/",
        method: str = "POST",
        source_url: str = "",
        discovery_source: str = "json_body"
    ) -> List[ParameterCandidate]:
        """Extract parameters from a JSON request/response body."""
        candidates = []
        try:
            data = json.loads(body) if isinstance(body, str) else body
        except (json.JSONDecodeError, TypeError):
            return candidates

        self._walk_json(data, candidates, endpoint, method, source_url, discovery_source, prefix="")
        return candidates

    def _walk_json(
        self,
        obj: Any,
        candidates: List[ParameterCandidate],
        endpoint: str,
        method: str,
        source_url: str,
        discovery_source: str,
        prefix: str,
    ):
        """Recursively walk JSON and extract leaf parameters."""
        if isinstance(obj, dict):
            for key, value in obj.items():
                path = f"{prefix}.{key}" if prefix else key
                if isinstance(value, (dict, list)):
                    self._walk_json(value, candidates, endpoint, method, source_url, discovery_source, path)
                else:
                    candidates.append(ParameterCandidate(
                        name=path,
                        source_url=source_url,
                        endpoint=endpoint,
                        method=method,
                        location="body",
                        discovery_source=discovery_source,
                        confidence="high",
                        sample_value=str(value)[:100] if value else "",
                        sources=[discovery_source],
                        high_priority=self._is_injectable(key, str(value))
                    ))
        elif isinstance(obj, list) and obj:
            # Sample first element
            self._walk_json(obj[0], candidates, endpoint, method, source_url, discovery_source, f"{prefix}[0]")

    # ---- REST path parameter extraction ------------------------------

    def extract_rest_params(self, path: str, source_url: str = "") -> List[ParameterCandidate]:
        """Detect REST-style path parameters."""
        candidates = []
        if not path:
            return candidates
            
        segments = [s for s in path.split("/") if s]

        for idx, segment in enumerate(segments):
            name = None
            sample = ""
            
            # Named template: {id} or :id
            if segment.startswith("{") and segment.endswith("}"):
                name = segment[1:-1]
            elif segment.startswith(":"):
                name = segment[1:]
            # Numeric ID heuristic
            elif re.match(r"^\d+$", segment) and idx > 0:
                resource = segments[idx - 1]
                name = f"{resource}_id"
                sample = segment
            # UUID-like heuristic
            elif re.match(r"^[0-9a-f]{8,}$", segment, re.I) and idx > 0:
                resource = segments[idx - 1]
                name = f"{resource}_id"
                sample = segment

            if name:
                candidates.append(ParameterCandidate(
                    name=name,
                    source_url=source_url or path,
                    endpoint=path,
                    method="GET",
                    location="path",
                    discovery_source="rest_pattern",
                    confidence="medium",
                    sample_value=sample,
                    sources=["rest_pattern"],
                    high_priority=True
                ))

        return candidates

    # ---- JavaScript extraction (static analysis) ---------------------

    def extract_from_javascript(self, js_content: str, source_url: str = "") -> List[ParameterCandidate]:
        """Extract API endpoints and potential parameters from JS."""
        candidates = []
        seen_urls = set()

        # fetch() / axios / ajax patterns
        patterns = [
            (re.compile(r"""fetch\s*\(\s*["']([^"']+)["']""", re.I), "js_fetch"),
            (re.compile(r"""axios\.\w+\s*\(\s*["']([^"']+)["']""", re.I), "js_axios"),
            (re.compile(r"""\.ajax\s*\(\s*\{[^}]*url\s*:\s*["']([^"']+)["']""", re.I | re.S), "js_ajax"),
            (re.compile(r"""XMLHttpRequest[^)]*\.open\s*\(\s*["']\w+["']\s*,\s*["']([^"']+)["']""", re.I), "js_xhr"),
        ]

        for pat, src in patterns:
            for match in pat.finditer(js_content):
                url = match.group(1)
                if url.startswith("/") and url not in seen_urls:
                    seen_urls.add(url)
                    # For JS endpoints, we mainly get path params via extract_rest_params
                    candidates.extend(self.extract_rest_params(url, source_url=source_url))

        # Also search for query params in JS strings
        query_pat = re.compile(r"""["']([^"']+\?[^"']+)["']""")
        for match in query_pat.finditer(js_content):
            url = match.group(1)
            if url.startswith("/") and "?" in url:
                candidates.extend(self.extract_from_url(url))

        for c in candidates:
            c.discovery_source = "static_js"
            c.sources = ["static_js"]
            
        return candidates

    # ---- Deduplication & Merging -------------------------------------

    def merge_and_deduplicate_candidates(self, candidates: List[ParameterCandidate]) -> List[ParameterCandidate]:
        """
        Merge parameters discovered from multiple sources.
        Repeated discovery increases confidence and evidence count.
        """
        merged: Dict[Tuple[str, str, str, str], ParameterCandidate] = {}

        for c in candidates:
            # Key: (name, endpoint, method, location)
            key = (c.name.lower(), c.endpoint.lower(), c.method.upper(), c.location.lower())
            
            if key not in merged:
                merged[key] = c
            else:
                existing = merged[key]
                # Increment evidence/source counts
                existing.evidence_count += 1
                if c.discovery_source not in existing.sources:
                    existing.sources.append(c.discovery_source)
                    existing.source_count += 1
                
                # Boost confidence if found in multiple unique sources
                if existing.source_count > 1:
                    existing.confidence = "high"
                
                # Preserve best sample value
                if not existing.sample_value and c.sample_value:
                    existing.sample_value = c.sample_value
                
                # High priority is sticky
                if c.high_priority:
                    existing.high_priority = True

        return list(merged.values())

    # ---- Normalization & Scoring ------------------------------------

    def normalize_candidate(self, c: ParameterCandidate) -> ParameterCandidate:
        """Ensure consistent structure and apply final heuristics."""
        c.name = c.name.strip()
        c.endpoint = c.endpoint.strip() or "/"
        c.method = c.method.upper() or "GET"
        
        # Final heuristic check
        if self._is_injectable(c.name, c.sample_value):
            c.high_priority = True
            
        return c

    # ---- Technology detection (unchanged) ----------------------------

    def detect_technologies(self, html: str) -> List[Dict[str, str]]:
        """Detect frontend technologies from HTML content."""
        techs = []
        seen: Set[str] = set()
        patterns = [
            (r"react(?:\.production)?\.min\.js|__NEXT_DATA__|_next/static", "React", "framework"),
            (r"ng-app|ng-controller|angular(?:\.min)?\.js|\[ng-", "Angular", "framework"),
            (r"vue(?:\.min)?\.js|v-bind|v-model|__vue__", "Vue.js", "framework"),
            (r"jquery(?:\.min)?\.js|\$\(document\)|jQuery", "jQuery", "library"),
            (r"bootstrap(?:\.min)?\.(?:css|js)", "Bootstrap", "css_framework"),
            (r"wp-content|wp-includes|wordpress", "WordPress", "cms"),
            (r"drupal\.js|Drupal\.settings", "Drupal", "cms"),
            (r"laravel_session|csrf-token.*content", "Laravel", "framework"),
            (r"csrfmiddlewaretoken|__admin", "Django", "framework"),
        ]
        for pat, name, cat in patterns:
            if name not in seen and re.search(pat, html, re.I):
                seen.add(name)
                techs.append({"name": name, "version": "", "category": cat})
        return techs

    # ---- Helpers -----------------------------------------------------

    def _is_injectable(self, name: str, value: str = "") -> bool:
        """Heuristic: is this parameter likely testable for injection?"""
        name_lower = name.lower().strip()
        if name_lower in self._INJECTABLE_NAMES:
            return True
        if value and re.match(r"^\d+$", value.strip()):
            return True
        return False

    def extract_all(
        self,
        url: str,
        html: str = "",
        json_body: str = "",
        js_content: str = "",
        headers: Dict[str, str] = None,
        cookie_header: str = "",
    ) -> EndpointResult:
        """
        Run all extraction methods and return a unified EndpointResult.
        """
        parsed = urlparse(url)
        path = parsed.path or "/"

        result = EndpointResult(
            url=url,
            path=path,
            source="parameter_extractor",
        )

        all_candidates: List[ParameterCandidate] = []

        # 1. Query params
        all_candidates.extend(self.extract_from_url(url))

        # 2. HTML forms
        if html:
            forms, form_candidates = self.extract_forms(html, url)
            result.forms.extend(forms)
            all_candidates.extend(form_candidates)

        # 3. JSON body
        if json_body:
            all_candidates.extend(
                self.extract_from_json(json_body, endpoint=path, source_url=url)
            )

        # 4. JS routes
        if js_content:
            all_candidates.extend(self.extract_from_javascript(js_content, source_url=url))

        # 5. Headers & Cookies (simplified for candidates)
        if headers:
            for name, val in headers.items():
                if name.lower() in {"authorization", "x-api-key", "x-auth-token"}:
                    all_candidates.append(ParameterCandidate(
                        name=name, source_url=url, endpoint=path, method="ANY",
                        location="header", discovery_source="http_header",
                        confidence="medium", sample_value=val[:30], sources=["http_header"]
                    ))

        # Merge and Deduplicate
        result.parameters = self.merge_and_deduplicate_candidates(all_candidates)
        
        # Final Normalization
        for c in result.parameters:
            self.normalize_candidate(c)
            # Legacy compatibility
            result.legacy_parameters.append(ParameterResult(**c.to_legacy_dict()))

        return result
