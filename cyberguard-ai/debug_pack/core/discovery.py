"""
Route Discovery Agent for CyberGuard-AI
RT0: Passive Route Discovery & Parameter Candidate Generation.

CHANGELOG v2:
- Fixed: except: pass in _check_robots() swallowed all errors silently.
         Now logs at DEBUG level with exception details.
- Fixed: _save_artifacts() called _score_candidates() internally, causing
         it to run twice (once in discover(), once inside _save_artifacts()).
         Now accepts pre-scored results as argument.
- Fixed: requests.get() was creating a new connection per URL.
         Now uses a persistent requests.Session() for connection reuse.
- Fixed: verify=False issued no warning. Now explicitly suppressed via
         urllib3 and logged once at startup.
- Added: _normalize_target() helper — URL normalization extracted from discover().
- Added: Session-level User-Agent header for consistent fingerprint.
- Changed: _crawl() accepts session parameter instead of using module-level requests.

CHANGELOG v3 (RT0 Deep Upgrade):
- Added: Inline JS endpoint extraction (fetch/axios/ajax/XHR/location.href).
- Added: URL source tracking — every discovered URL maps to its source page.
- Added: Query parameter seeding from GET forms (discovered_param_templates).
- Added: Safety controls: max_html_bytes (1MB), skip binary, skip long URLs (>2048).
- Added: DISCOVERY_SUMMARY log line at end of RT0.
- Changed: Forms tracked per-form as structured records with dedup by
           (action_url, method, frozenset(input_names)).
- Changed: <script src> extraction now also fetches same-host JS files and
           extracts endpoints from JS source text (bounded, same-host only).

CHANGELOG v4 (Discovery Maximizer):
- Added: /sitemap.xml parsing — extracts all <loc> entries (same-host only).
- Added: /.well-known/security.txt parsing for additional endpoints.
- Added: <link href> extraction (stylesheet, preload, modulepreload).
- Added: Hidden input type tracking in form records.
- Added: JS string hint extraction (strings containing /api/, .php?, ?id=, etc.).
- Added: sitemap_count and robots_rules_count in artifact output.
- Changed: DISCOVERY_SUMMARY now includes sitemap_count.

CHANGELOG v5 (Parallelization):
- Added: AsyncParallelCrawler integration for parallel URL fetching
- Added: Support for async discovery with multiple workers (5-8x faster)
- Added: enable_async parameter to switch between sync and async modes
- Added: Parallel script/resource fetching for improved speed
- Added: Progress callback support for real-time monitoring
"""

import json
import logging
import re
import asyncio
from collections import Counter
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Set, Tuple, Callable
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

import requests
import urllib3

from core.config import Config
from core.cache_manager import get_cache_manager

# Import async discovery module for parallelization
try:
    from core.async_discovery import AsyncParallelCrawler, AsyncURLFetcher
    ASYNC_DISCOVERY_AVAILABLE = True
except ImportError:
    ASYNC_DISCOVERY_AVAILABLE = False

from core.parameter_extractor import ParameterExtractor, ParameterCandidate

# Suppress SSL warnings globally once — we document the reason clearly
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger(__name__)

# User-Agent used for all discovery requests
_USER_AGENT = "CyberGuard-AI/2.0 (Security Assessment; Passive Discovery)"

# Safety limits
_MAX_HTML_BYTES = 1_048_576  # 1 MB
_MAX_URL_LENGTH = 2048
_MAX_JS_URLS_PER_PAGE = 30

# Binary content types to skip
_BINARY_TYPES = frozenset([
    "image/", "audio/", "video/", "application/pdf",
    "application/zip", "application/octet-stream",
    "application/x-gzip", "font/",
])

# Static file extensions to skip for crawling/JS fetch
_STATIC_EXTS = frozenset([
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".css", ".woff", ".woff2", ".ttf", ".eot",
    ".pdf", ".zip", ".gz", ".tar", ".mp4", ".mp3",
    ".webp", ".avif", ".map",
])

# Regex patterns for extracting endpoints from JavaScript source text
_JS_ENDPOINT_PATTERNS = [
    re.compile(r'''fetch\s*\(\s*["']([^"']+?)["']''', re.IGNORECASE),
    re.compile(r'''axios\s*\.\s*(?:get|post|put|delete|patch|request)\s*\(\s*["']([^"']+?)["']''', re.IGNORECASE),
    re.compile(r'''\$\s*\.\s*ajax\s*\(\s*\{[^}]*?url\s*:\s*["']([^"']+?)["']''', re.IGNORECASE | re.DOTALL),
    re.compile(r'''XMLHttpRequest[^;]*?\.open\s*\(\s*["'][A-Z]+["']\s*,\s*["']([^"']+?)["']''', re.IGNORECASE),
    re.compile(r'''location\s*\.\s*href\s*=\s*["']([^"']+?)["']''', re.IGNORECASE),
    re.compile(r'''window\s*\.\s*location\s*=\s*["']([^"']+?)["']''', re.IGNORECASE),
]

# Pattern for extracting <script src>
_SCRIPT_SRC_RE = re.compile(r'<script\s+[^>]*?\bsrc=["\']([^"\']+)["\']', re.IGNORECASE)

# Pattern for extracting <link href>
_LINK_HREF_RE = re.compile(
    r'<link\s+[^>]*?\bhref=["\']([^"\']+)["\']',
    re.IGNORECASE
)

# JS string hint patterns — match quoted strings containing high-value path segments
_JS_STRING_HINT_RE = re.compile(
    r'''["'](\/(?:api|admin|auth|dashboard|graphql|rest|v[0-9]+)\/[^"'\s]{1,200})["']''',
    re.IGNORECASE
)
_JS_PARAM_HINT_RE = re.compile(
    r'''["']([^"'\s]{1,300}\.php\?[^"'\s]{1,200})["']''',
    re.IGNORECASE
)
_JS_ID_HINT_RE = re.compile(
    r'''["']([^"'\s]{1,300}\?(?:id|user|page|search|q|query|file|path|cmd|view)=[^"'\s]{0,200})["']''',
    re.IGNORECASE
)


# -------------------------------------------------------------------------
# RouteDiscoveryAgent
# -------------------------------------------------------------------------

class RouteDiscoveryAgent:
    """
    RT0 Discovery Agent. Performs passive and active route discovery.
    Refactored in Batch 1 to use unified ParameterExtractor.
    """

    def __init__(
        self,
        config: Config,
        collector: Optional[Any] = None,
        budget: Optional[Any] = None,
        enable_async: bool = False,
        max_async_workers: int = 8,
        enable_cache: bool = True,
    ):
        self.config = config
        self.collector = collector
        self.budget = budget
        self.enable_async = enable_async and ASYNC_DISCOVERY_AVAILABLE
        self.max_async_workers = max_async_workers
        self.enable_cache = enable_cache

        # Unified Extraction Engine
        self.extractor = ParameterExtractor()

        # Internal state
        self.discovered_urls: Set[str] = set()
        self.visited: Set[str] = set()
        self.url_sources: Dict[str, str] = {}
        # v3: GET form param templates for RT3 targeting
        self.discovered_param_templates: List[Dict] = []
        
        # Batch 1: Parameter extraction results
        self.parameter_results: List[ParameterCandidate] = []
        self.candidate_params: List[Dict[str, Any]] = []  # Legacy dict form
        self.form_records: List[Dict[str, Any]] = []      # Structured form records
        self.discovered_forms: List[FormResult] = []      # Result objects

        # v3: JS-extracted URL count for artifact
        self._js_urls_count: int = 0

        # v3: Pages crawled counter
        self._pages_crawled: int = 0

        # v4: Sitemap and robots counters
        self._sitemap_count: int = 0
        self._robots_rules_count: int = 0

        # Parameters considered higher-risk for injection testing
        self.risky_params: Set[str] = {
            "id", "search", "q", "query", "user", "file",
            "path", "cmd", "exec", "view", "page",
        }

        # Persistent HTTP session — reuses TCP connections across all requests
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": _USER_AGENT})
        self._session.verify = False  # Intentional: target may use self-signed cert
        
        # Initialize cache manager (v5)
        try:
            self.cache_manager = get_cache_manager() if enable_cache else None
            if self.cache_manager:
                logger.info("[RT0_CACHE] SmartCache enabled for discovery results")
        except Exception as e:
            logger.warning(f"[RT0_CACHE] Failed to initialize cache: {e}")
            self.cache_manager = None
        
        if self.enable_async:
            logger.info(f"[RT0_ASYNC] Async mode ENABLED with {max_async_workers} workers")
        else:
            logger.info("[RT0] Sync mode (async disabled or unavailable)")

    # ------------------------------------------------------------------
    # Safe async execution (event-loop aware)
    # ------------------------------------------------------------------

    def _run_async_safe(self, coro) -> None:
        """
        Run an async coroutine safely regardless of event loop state.

        If called from within a running event loop (e.g. uvicorn/FastAPI),
        spawns a background thread with its own loop to avoid
        'asyncio.run() cannot be called from a running event loop'.

        If no loop is running, uses asyncio.run() directly.
        """
        import concurrent.futures
        import threading

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop and loop.is_running():
            # We are inside a running event loop — run in a separate thread
            logger.info("[RT0_ASYNC] Detected running event loop — using thread dispatch")
            result_holder = {"error": None}

            def _thread_target():
                try:
                    asyncio.run(coro)
                except Exception as e:
                    result_holder["error"] = e

            t = threading.Thread(target=_thread_target, daemon=True)
            t.start()
            t.join(timeout=120)  # Hard timeout: 2 minutes for discovery

            if result_holder["error"]:
                raise result_holder["error"]
            if t.is_alive():
                logger.warning("[RT0_ASYNC] Async crawl thread timed out (120s)")
        else:
            # No running loop — safe to use asyncio.run()
            asyncio.run(coro)

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def discover(
        self,
        target_url: str,
        progress_callback: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        """
        Main discovery entry point.

        Steps:
          1. Normalize target URL
          2. Crawl pages (async or sync) up to configured depth
          3. Parse robots.txt / sitemap hints
          3b. HTTP Fallback — if HTTPS yielded 0 URLs, retry with http://
          4. Score & deduplicate parameter candidates
          5. Save artifacts via collector

        Args:
            target_url: Target URL to discover
            progress_callback: Optional callback for progress updates

        Returns summary dict.
        """
        target_url = self._normalize_target(target_url)
        logger.info(f"Starting RT0 Discovery on {target_url}")

        parsed = urlparse(target_url)
        self.base_domain = parsed.netloc
        self.base_url = target_url  # Store for urljoin in JS extraction

        logger.info(f"Targeting base_domain={self.base_domain} base_url={self.base_url}")

        # Log effective runtime discovery configuration
        effective_config = {
            "mode": "async" if self.enable_async else "sync",
            "async_available": ASYNC_DISCOVERY_AVAILABLE,
            "max_async_workers": self.max_async_workers,
            "depth": getattr(self.config.discovery, 'depth', 3),
            "max_urls": getattr(self.config.discovery, 'max_urls', 100),
            "topk_params": getattr(self.config.discovery, 'topk_params', 50),
            "cache_enabled": self.enable_cache,
            "config_source": "config.yaml → AttrDict defaults → RouteDiscoveryAgent.__init__",
        }
        logger.info(f"RT0_EFFECTIVE_CONFIG {json.dumps(effective_config, default=str)}")

        # 1. Crawl — use async if enabled
        if self.enable_async:
            logger.info("[RT0_ASYNC] Using async parallel crawler")
            self._run_async_safe(self._crawl_async(target_url, progress_callback))
        else:
            logger.info("[RT0] Using synchronous crawler")
            self._crawl(target_url, depth=0)

        # 2. Robots / Sitemap / Security.txt hints
        self._check_robots(target_url)
        self._check_sitemap(target_url)
        self._check_security_txt(target_url)

        # 2b. HTTP Fallback — if HTTPS crawl found nothing, retry with http://
        if (
            len(self.discovered_urls) == 0
            and parsed.scheme == "https"
        ):
            http_url = target_url.replace("https://", "http://", 1)
            logger.info(
                f"RT0 HTTPS Discovery found 0 URLs — retrying with {http_url}"
            )
            # Reset state for re-crawl
            self.visited.clear()
            http_parsed = urlparse(http_url)
            self.base_domain = http_parsed.netloc
            self.base_url = http_url

            self._crawl(http_url, depth=0)
            self._check_robots(http_url)
            self._check_sitemap(http_url)
            self._check_security_txt(http_url)

            if self.discovered_urls:
                logger.info(
                    f"RT0 HTTP Fallback found {len(self.discovered_urls)} URLs"
                )

        # 3. Score & Prioritize (single call — result reused for artifacts)
        top_candidates = self._score_candidates()

        # 4. Save artifacts (pass pre-scored results — no double computation)
        self._save_artifacts(top_candidates)

        # 5. v3: Summary log
        budget_info = ""
        if self.budget:
            budget_info = f" budget_used={getattr(self.budget, 'requests_made', '?')}"
        unique_forms = self._dedup_form_records()
        logger.info(
            f"DISCOVERY_SUMMARY urls={len(self.discovered_urls)} "
            f"forms_unique={len(unique_forms)} js_urls={self._js_urls_count} "
            f"pages_crawled={self._pages_crawled} sitemap_count={self._sitemap_count} "
            f"robots_rules={self._robots_rules_count}{budget_info}"
        )

        return {
            "urls_count":    len(self.discovered_urls),
            "params_count":  len(self.candidate_params),
            "forms_count":   len(self.discovered_forms),
            "top_candidates": top_candidates,
        }

    # ------------------------------------------------------------------
    # Async Crawling (v5)
    # ------------------------------------------------------------------

    async def _crawl_async(
        self,
        target_url: str,
        progress_callback: Optional[Callable[[str], None]] = None,
    ) -> None:
        """
        Async parallel crawling using AsyncParallelCrawler.
        Much faster than sync crawling for large sites.
        """
        try:
            crawler = AsyncParallelCrawler(
                base_url=target_url,
                max_workers=self.max_async_workers,
                max_depth=self.config.discovery.depth,
                max_pages=self.config.discovery.max_urls,
                timeout=10,
                rate_limit=0.05,
            )
            
            result = await crawler.crawl(progress_callback=progress_callback)
            
            # Merge async discovered URLs with sync discovered URLs
            for url in result.get('discovered_urls', []):
                canon = self._canonicalize_url(url)
                self.discovered_urls.add(canon)
                self._pages_crawled += 1
            
            logger.info(
                f"[RT0_ASYNC] Crawl complete: {len(result['discovered_urls'])} URLs, "
                f"elapsed={result['elapsed_time']:.2f}s"
            )
            
            # Now run sync extraction methods on discovered URLs
            # (since async crawler just collects URLs, not full content)
            logger.info("[RT0_ASYNC] Extracting form and parameter data...")
            await self._extract_data_async(progress_callback)
        
        except Exception as e:
            logger.error(f"[RT0_ASYNC] Error: {e}, falling back to sync crawling")
            self._crawl(target_url, depth=0)
    
    async def _extract_data_async(
        self,
        progress_callback: Optional[Callable[[str], None]] = None,
    ) -> None:
        """
        Extract forms and parameters from discovered URLs in parallel.
        """
        if not self.discovered_urls:
            return
        
        urls_to_fetch = list(self.discovered_urls)[:self.config.discovery.max_urls]
        
        try:
            async with AsyncURLFetcher(
                max_workers=self.max_async_workers,
                timeout=10,
                max_retries=1,
                rate_limit=0.05,
            ) as fetcher:
                contents = await fetcher.fetch_urls_batch(
                    urls_to_fetch,
                    progress_callback=progress_callback,
                )
                
                # Extract forms and parameters from fetched content
                for url, content in contents.items():
                    if content is None:
                        continue
                    
                    try:
                        # Unified extraction (forms, query, JS hints, etc.)
                        endpoint_res = self.extractor.extract_all(
                            url=url,
                            html=content,
                            js_content=content if url.endswith(".js") else ""
                        )
                        
                        # Store candidates
                        for pc in endpoint_res.parameters:
                            self.parameter_results.append(pc)
                            # Legacy compatibility
                            self.candidate_params.append(pc.to_legacy_dict())
                        
                        # Keep existing record state for backward compatibility
                        if endpoint_res.forms:
                            for f in endpoint_res.forms:
                                self.form_records.append({
                                    "source_url": url,
                                    "action_url": f.action,
                                    "method": f.method,
                                    "input_names": [i["name"] for i in f.inputs],
                                    "input_details": f.inputs
                                })

                        # Extract scripts & hrefs for discovery traversal
                        self._extract_scripts(content, url)
                        self._extract_link_hrefs(content, url)
                        
                    except Exception as e:
                        logger.debug(f"Error extracting data from {url}: {e}")
            
            logger.info("[RT0_ASYNC] Data extraction complete")
        
        except Exception as e:
            logger.warning(f"[RT0_ASYNC] Data extraction error: {e}")

    # ------------------------------------------------------------------
    # URL helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_target(target_url: str) -> str:
        """
        Ensure target_url has a scheme.
        :443 port hint forces https.
        """
        if not target_url.startswith("http"):
            if ":443" in target_url:
                target_url = f"https://{target_url}"
            else:
                target_url = f"http://{target_url}"
        return target_url

    def _canonicalize_url(self, url: str) -> str:
        """
        Strict canonicalization:
          - Strip fragment
          - Sort query parameters
          - Remove trailing slash (except root)
          - Lowercase hostname
        """
        try:
            url = url.split("#")[0]
            parsed = urlparse(url)

            if parsed.query:
                qs = parse_qs(parsed.query, keep_blank_values=True)
                sorted_items = [
                    (k, v)
                    for k in sorted(qs.keys())
                    for v in sorted(qs[k])
                ]
                new_query = urlencode(sorted_items)
            else:
                new_query = ""

            path = parsed.path
            if len(path) > 1 and path.endswith("/"):
                path = path.rstrip("/")

            netloc = parsed.netloc.lower()

            if new_query:
                return f"{parsed.scheme}://{netloc}{path}?{new_query}"
            return f"{parsed.scheme}://{netloc}{path}"

        except Exception as exc:
            logger.debug(f"Canonicalize failed for {url}: {exc}")
            return url

    def _is_same_host(self, url: str) -> bool:
        """Strict same-host check after normalization."""
        try:
            return urlparse(url).netloc.lower() == self.base_domain.lower()
        except Exception:
            return False

    @staticmethod
    def _is_binary_content_type(content_type: str) -> bool:
        """Check if Content-Type indicates binary content."""
        ct_lower = content_type.lower()
        return any(bt in ct_lower for bt in _BINARY_TYPES)

    @staticmethod
    def _is_static_ext(url: str) -> bool:
        """Check if URL path ends with a known static file extension."""
        try:
            path = urlparse(url).path.lower()
            return any(path.endswith(ext) for ext in _STATIC_EXTS)
        except Exception:
            return False

    def _extract_link_params(self, html: str, canon_url: str) -> None:
        """Extract links and query parameters from HTML content."""
        # Use extractor for query params in the page's links
        # This regex finds links; we then extract params from those links
        for match in re.finditer(r'<a\s+(?:[^>]*?\s+)?href="([^"]*)"', html, re.IGNORECASE):
            href = match.group(1)
            full_url = urljoin(canon_url, href)
            if self._is_same_host(full_url):
                clean_link = self._canonicalize_url(full_url)
                self._add_discovered_url(clean_link, canon_url)
                
                # Extract candidates from this link
                link_candidates = self.extractor.extract_from_url(clean_link)
                for c in link_candidates:
                    c.source_url = canon_url
                    self.parameter_results.append(c)
                    self.candidate_params.append(c.to_legacy_dict())

    def _crawl_links(self, html: str, canon_url: str, depth: int) -> None:
        """Extract and recursively crawl links from HTML content."""
        for match in re.finditer(
            r'<a\s+(?:[^>]*?\s+)?href="([^"]*)"', html, re.IGNORECASE
        ):
            href = match.group(1)
            full_url = urljoin(canon_url, href)
            parsed_link = urlparse(full_url)

            if parsed_link.netloc != self.base_domain:
                continue
            
            # Recursive crawl only in sync mode
            self._crawl(full_url, depth + 1)

    def _add_discovered_url(self, url: str, source_url: str) -> None:
        """Add a URL to discovered set with source tracking. Enforces safety limits."""
        if len(url) > _MAX_URL_LENGTH:
            return
        canon = self._canonicalize_url(url)
        self.discovered_urls.add(canon)
        # Track source — first discovery wins
        if canon not in self.url_sources:
            self.url_sources[canon] = source_url

    # ------------------------------------------------------------------
    # Crawling
    # ------------------------------------------------------------------

    def _crawl(self, url: str, depth: int) -> None:
        """
        Recursive HTML crawler. Uses the persistent session for connection reuse.
        Stays within base_domain, respects depth and max_urls limits.
        """
        if (
            depth > self.config.discovery.depth
            or len(self.visited) >= self.config.discovery.max_urls
        ):
            return

        try:
            canon_url = self._canonicalize_url(url)
        except Exception as e:
            logger.debug(f"RT0: Skipping invalid URL {url}: {e}")
            return

        if canon_url in self.visited:
            return

        logger.info(f"RT0 Crawling: {canon_url} (depth={depth})")

        # Safety: skip URLs that are too long
        if len(canon_url) > _MAX_URL_LENGTH:
            return

        if self.budget:
            if not self.budget.allow_request():
                logger.warning("RT0 Crawler STOPPED: Traffic budget exhausted.")
                return
            self.budget.sleep_if_needed()

        self.visited.add(canon_url)

        try:
            resp = self._session.get(
                canon_url,
                timeout=5,
                allow_redirects=True,
                stream=True,  # v3: stream to check size before reading
            )
            logger.info(f"RT0 Fetched {canon_url}: status={resp.status_code}")

            if self.budget:
                self.budget.on_response(resp.status_code)

            content_type = resp.headers.get("Content-Type", "")

            # v3: Skip binary content
            if self._is_binary_content_type(content_type):
                logger.info(f"RT0 Skipping binary: {content_type}")
                resp.close()
                return

            if resp.status_code != 200 or "text/html" not in content_type:
                logger.info(f"RT0 Skipping non-HTML/non-200: status={resp.status_code} ct={content_type}")
                resp.close()
                return

            # v3: Read with size limit to prevent memory blowup
            content_bytes = resp.content[:_MAX_HTML_BYTES]
            resp.close()

            try:
                html = content_bytes.decode("utf-8", errors="replace")
            except Exception:
                html = content_bytes.decode("latin-1", errors="replace")

            self._pages_crawled += 1

            # -- Link & Parameter extraction --
            self._extract_link_params(html, canon_url)

            self._crawl_links(html, canon_url, depth)

            # -- Form extraction (v3: enhanced) --

            # -- Form extraction (v3: enhanced) --
            self._extract_forms(html, canon_url)

            # -- Script src extraction + JS endpoint mining --
            self._extract_scripts(html, canon_url)

            # -- Link href extraction (v4) --
            self._extract_link_hrefs(html, canon_url)

            # -- Inline JS endpoint extraction --
            self._extract_inline_js(html, canon_url)

            # -- JS string hint extraction (v4) --
            self._extract_js_string_hints(html, canon_url)

            logger.info(f"RT0 Crawled {canon_url}: links={len(self.discovered_urls)} params={len(self.parameter_results)} forms={len(self.form_records)}")

        except requests.exceptions.Timeout:
            logger.debug(f"Crawl timeout on {url}")
        except requests.exceptions.ConnectionError as exc:
            logger.debug(f"Crawl connection error on {url}: {exc}")
        except Exception as exc:
            logger.debug(f"Crawl error on {url}: {exc}")

    # ------------------------------------------------------------------
    # v3: Enhanced form extraction
    # ------------------------------------------------------------------

    def _extract_forms(self, html: str, page_url: str) -> None:
        """Extract all forms from HTML, storing structured records and candidate params."""
        for form_match in re.finditer(
            r'<form\s+([^>]*)>', html, re.IGNORECASE
        ):
            self._extract_form(form_match, html, page_url)

    def _extract_forms(self, html: str, page_url: str) -> None:
        """DEPRECATED: Use self.extractor.extract_forms instead."""
        forms, candidates = self.extractor.extract_forms(html, page_url)
        for c in candidates:
            self.parameter_results.append(c)
            self.candidate_params.append(c.to_legacy_dict())
        
        # Sync form_records for compat
        for f in forms:
            self.form_records.append({
                "source_url": page_url,
                "action_url": f.action,
                "method": f.method,
                "input_names": [i["name"] for i in f.inputs],
                "input_details": f.inputs
            })
            self._add_discovered_url(f.action, page_url)

    # ------------------------------------------------------------------
    # v3: Script src + JS endpoint extraction
    # ------------------------------------------------------------------

    def _extract_scripts(self, html: str, page_url: str) -> None:
        """Extract <script src> URLs and mine endpoints from same-host JS files."""
        for script_match in _SCRIPT_SRC_RE.finditer(html):
            src = script_match.group(1)
            full_src = urljoin(page_url, src)

            if not self._is_same_host(full_src):
                continue

            canon_src = self._canonicalize_url(full_src)
            self._add_discovered_url(canon_src, page_url)

            # Fetch JS file content and extract endpoints (if not already visited)
            if canon_src not in self.visited and not self._is_static_ext(canon_src):
                self._fetch_and_mine_js(canon_src, page_url)

    def _fetch_and_mine_js(self, js_url: str, source_page: str) -> None:
        """Fetch a same-host JS file and extract endpoint URLs from its text."""
        if self.budget:
            if not self.budget.allow_request():
                return
            self.budget.sleep_if_needed()

        try:
            resp = self._session.get(js_url, timeout=5, stream=True)

            if self.budget:
                self.budget.on_response(resp.status_code)

            if resp.status_code != 200:
                resp.close()
                return

            content_type = resp.headers.get("Content-Type", "")
            if self._is_binary_content_type(content_type):
                resp.close()
                return

            # Read with size limit
            js_bytes = resp.content[:_MAX_HTML_BYTES]
            resp.close()

            try:
                js_text = js_bytes.decode("utf-8", errors="replace")
            except Exception:
                js_text = js_bytes.decode("latin-1", errors="replace")

            self._extract_js_endpoints(js_text, source_page)
            self._extract_js_string_hints(js_text, source_page)

        except Exception as exc:
            logger.debug(f"JS fetch failed for {js_url}: {exc}")

    def _extract_inline_js(self, html: str, page_url: str) -> None:
        """Extract endpoints from inline <script> blocks in HTML."""
        # Find inline script blocks (no src attribute)
        for match in re.finditer(
            r'<script(?:\s+[^>]*)?>(.+?)</script>',
            html, re.IGNORECASE | re.DOTALL
        ):
            # Skip if this is a src= script (already handled by _extract_scripts)
            tag_start = html[match.start():match.start() + 200]
            if re.search(r'src=["\']', tag_start, re.IGNORECASE):
                continue
            script_body = match.group(1)
            if len(script_body) > 100_000:  # Skip unusually large inline blocks
                continue
            self._extract_js_endpoints(script_body, page_url)

    def _extract_js_endpoints(self, js_text: str, source_url: str) -> None:
        """Extract endpoints and candidates from JS text."""
        candidates = self.extractor.extract_from_javascript(js_text, source_url)
        for c in candidates:
            self.parameter_results.append(c)
            self.candidate_params.append(c.to_legacy_dict())
            if c.location == "path" or c.location == "query":
                 self._add_discovered_url(c.endpoint, source_url)

    def _extract_js_string_hints(self, js_text: str, source_url: str) -> None:
        """DEPRECATED: Functionality merged into _extract_js_endpoints/extractor."""
        pass

    # ------------------------------------------------------------------
    # v4: Link href extraction
    # ------------------------------------------------------------------

    def _extract_link_hrefs(self, html: str, page_url: str) -> None:
        """Extract <link href> URLs (stylesheets, preloads, modulepreloads) — same-host only."""
        for match in _LINK_HREF_RE.finditer(html):
            href = match.group(1)
            full_url = urljoin(page_url, href)
            if self._is_same_host(full_url):
                self._add_discovered_url(full_url, page_url)

    # ------------------------------------------------------------------
    # Robots.txt
    # ------------------------------------------------------------------

    def _check_robots(self, target_url: str) -> None:
        """
        Fetch robots.txt and add Allow/Disallow paths to discovered_urls.
        Errors are logged at DEBUG level instead of silently swallowed.
        """
        robots_url = urljoin(target_url, "/robots.txt")
        try:
            if self.budget:
                if not self.budget.allow_request():
                    return
                self.budget.sleep_if_needed()

            resp = self._session.get(robots_url, timeout=5)

            if self.budget:
                self.budget.on_response(resp.status_code)

            if resp.status_code != 200:
                logger.debug(
                    f"robots.txt not found at {robots_url} "
                    f"(status {resp.status_code})"
                )
                return

            for line in resp.text.splitlines():
                lower = line.lower()
                if lower.startswith("allow:") or lower.startswith("disallow:"):
                    path = line.split(":", 1)[1].strip()
                    if path and path != "/":
                        full = urljoin(target_url, path)
                        self._add_discovered_url(full, robots_url)
                        self._robots_rules_count += 1

                # v4: extract Sitemap directives from robots.txt
                if lower.startswith("sitemap:"):
                    sitemap_from_robots = line.split(":", 1)[1].strip()
                    if sitemap_from_robots and self._is_same_host(sitemap_from_robots):
                        self._parse_sitemap_url(sitemap_from_robots, target_url)

        except requests.exceptions.Timeout:
            logger.debug(f"robots.txt fetch timed out: {robots_url}")
        except Exception as exc:
            logger.debug(f"robots.txt fetch failed ({robots_url}): {exc}")

    # ------------------------------------------------------------------
    # v4: Sitemap.xml
    # ------------------------------------------------------------------

    def _check_sitemap(self, target_url: str) -> None:
        """Fetch /sitemap.xml and parse all <loc> entries (same-host only)."""
        sitemap_url = urljoin(target_url, "/sitemap.xml")
        self._parse_sitemap_url(sitemap_url, target_url)

    def _parse_sitemap_url(self, sitemap_url: str, target_url: str) -> None:
        """Fetch and parse a single sitemap URL. Handles sitemap index files."""
        try:
            if self.budget:
                if not self.budget.allow_request():
                    return
                self.budget.sleep_if_needed()

            resp = self._session.get(sitemap_url, timeout=5)

            if self.budget:
                self.budget.on_response(resp.status_code)

            if resp.status_code != 200:
                logger.debug(f"sitemap not found at {sitemap_url} (status {resp.status_code})")
                return

            content = resp.text

            # Extract <loc> entries
            for loc_match in re.finditer(r'<loc>\s*([^<]+?)\s*</loc>', content, re.IGNORECASE):
                loc_url = loc_match.group(1).strip()

                # Check for nested sitemaps (sitemap index)
                if loc_url.endswith('.xml') or 'sitemap' in loc_url.lower():
                    if self._is_same_host(loc_url):
                        # Don't recurse infinitely — only one level deep
                        if loc_url != sitemap_url:
                            self._parse_sitemap_url(loc_url, target_url)
                    continue

                if self._is_same_host(loc_url):
                    self._add_discovered_url(loc_url, sitemap_url)
                    self._sitemap_count += 1

        except requests.exceptions.Timeout:
            logger.debug(f"sitemap fetch timed out: {sitemap_url}")
        except Exception as exc:
            logger.debug(f"sitemap fetch failed ({sitemap_url}): {exc}")

    # ------------------------------------------------------------------
    # v4: /.well-known/security.txt
    # ------------------------------------------------------------------

    def _check_security_txt(self, target_url: str) -> None:
        """
        Fetch /.well-known/security.txt.
        Extract any same-host URLs mentioned (Contact, Acknowledgments, Policy, etc.).
        """
        sec_url = urljoin(target_url, "/.well-known/security.txt")
        try:
            if self.budget:
                if not self.budget.allow_request():
                    return
                self.budget.sleep_if_needed()

            resp = self._session.get(sec_url, timeout=5)

            if self.budget:
                self.budget.on_response(resp.status_code)

            if resp.status_code != 200:
                return

            # Extract URLs from security.txt lines
            for line in resp.text.splitlines():
                line = line.strip()
                if line.startswith('#') or not line:
                    continue
                # Look for URLs in value fields
                if ':' in line:
                    value = line.split(':', 1)[1].strip()
                    if value.startswith('http') and self._is_same_host(value):
                        self._add_discovered_url(value, sec_url)

        except Exception as exc:
            logger.debug(f"security.txt fetch failed: {exc}")

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------

    def _score_candidates(self) -> List[Dict]:
        """
        Deduplicate and score parameter candidates.
        Higher score = better SQLi / injection candidate.
        """
        # Deduplicate by method + base_url + param, merging evidence refs
        unique_map: Dict[str, Dict] = {}
        for cand in self.candidate_params:
            key = f"{cand['method']}::{cand['base_url']}::{cand['param']}"
            if key not in unique_map:
                unique_map[key] = cand
            else:
                existing = unique_map[key]
                if cand["discovered_on"] not in existing["evidence_refs"]:
                    existing["evidence_refs"].append(cand["discovered_on"])

        scored: List[Dict] = []
        for cand in unique_map.values():
            score = 0
            reasons: List[str] = []

            if cand["param"].lower() in self.risky_params:
                score += 10
                reasons.append("risky_name")

            if (
                cand["param"].lower().endswith("id")
                and str(cand.get("value", "")).isdigit()
            ):
                score += 5
                reasons.append("numeric_id")

            if cand.get("is_form"):
                score += 3
                reasons.append("form_input")

            cand["confidence_score"] = score
            cand["confidence"] = (
                "high" if score >= 10 else ("medium" if score >= 5 else "low")
            )
            cand["reasons"]  = reasons
            cand["full_url"] = cand["url"]
            scored.append(cand)

        scored.sort(key=lambda x: x["confidence_score"], reverse=True)
        return scored[: self.config.discovery.topk_params]

    # ------------------------------------------------------------------
    # v3: Form record deduplication
    # ------------------------------------------------------------------

    def _dedup_form_records(self) -> List[Dict]:
        """Deduplicate form_records by (action_url, method, frozenset(input_names))."""
        seen = set()
        unique = []
        for rec in self.form_records:
            key = (rec["action_url"], rec["method"], frozenset(rec["input_names"]))
            if key not in seen:
                seen.add(key)
                unique.append(rec)
        return unique

    # ------------------------------------------------------------------
    # Artifact saving
    # ------------------------------------------------------------------

    def _save_artifacts(self, top_candidates: List[Dict]) -> None:
        """
        Persist discovery results via the evidence collector.
        Produces structured RT0 artifacts for manifest registration and gating.
        """
        if not self.collector:
            return

        from datetime import datetime

        # Dedup forms by (action, method, sorted input names) — legacy compat
        seen_forms = set()
        unique_forms_legacy = []
        for form in self.discovered_forms:
            key = (form.get("action", ""), form.get("method", ""), form.get("param", ""))
            if key not in seen_forms:
                seen_forms.add(key)
                unique_forms_legacy.append(form)

        # v3: Structured form dedup
        unique_form_records = self._dedup_form_records()

        # v3: Build url_sources list
        url_sources_list = [
            {"url": url, "source": src}
            for url, src in sorted(self.url_sources.items())
        ]

        discovery_summary = {
            # Existing fields (MUST remain)
            "base_url": getattr(self, "base_url", "unknown"),
            "timestamp": datetime.now().isoformat(),
            "url_list": sorted(list(self.discovered_urls)),
            "count": len(self.discovered_urls),
            # v2 fields
            "forms_detected_total": len(self.discovered_forms),
            "forms_detected_unique": len(unique_forms_legacy),
            # v3/v4 OPTIONAL fields (backward compatible — consumers ignore unknown keys)
            "forms_detected": len(unique_form_records),
            "forms_unique": len(unique_form_records),
            "js_urls_detected": self._js_urls_count,
            "pages_crawled": self._pages_crawled,
            "url_sources": url_sources_list,
            "param_templates": self.discovered_param_templates,
            # v4 fields
            "sitemap_count": self._sitemap_count,
            "robots_rules_count": self._robots_rules_count,
        }

        self.collector.add_raw_evidence(
            "rt0_discovered_urls.json",
            json.dumps(discovery_summary, indent=2),
        )
        logger.info(f"DISCOVERY_ARTIFACT_REGISTERED {{'name': 'rt0_discovered_urls.json', 'urls': {len(self.discovered_urls)}, 'forms_unique': {len(unique_form_records)}, 'js_urls': {self._js_urls_count}}}")

        self.collector.add_raw_evidence(
            "rt0_candidate_params.json",
            json.dumps(self.candidate_params, indent=2),
        )
        # Batch 1: Added parameter_candidates.json
        self.collector.add_raw_evidence(
            "parameter_candidates.json",
            json.dumps([asdict(c) for c in self.parameter_results], indent=2),
        )
        self.collector.add_raw_evidence(
            "rt0_top_candidates.json",
            json.dumps(top_candidates, indent=2),
        )
