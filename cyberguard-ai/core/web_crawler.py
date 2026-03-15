"""
WebCrawler — Playwright-based dynamic web crawler for CyberGuard-AI.

Capabilities:
  - Full DOM rendering (SPAs: React, Angular, Vue)
  - JavaScript route discovery  
  - XHR/Fetch request interception
  - Form detection with dynamic fields
  - Link extraction (HTML + JS-rendered)
  - Authentication flow detection
  - Request throttling and depth limits
  - Domain scope enforcement
  - Graceful Playwright fallback to requests

Performance controls:
  - max_depth: maximum crawl depth from seed
  - max_pages: maximum pages to visit
  - delay: seconds between requests
  - scope: restrict to same domain
  - timeout: per-page load timeout
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

from core.parameter_extractor import (
    ParameterExtractor, EndpointResult, FormResult, ParameterResult,
)

logger = logging.getLogger(__name__)


# -------------------------------------------------------------------------
# Crawl configuration
# -------------------------------------------------------------------------

@dataclass
class CrawlConfig:
    """Tuning knobs for the web crawler."""
    max_depth: int = 3
    max_pages: int = 100
    delay: float = 0.5          # seconds between requests
    timeout: int = 15000        # ms per page load
    scope: str = "same_domain"  # same_domain | same_origin | any
    headless: bool = True
    screenshot: bool = False
    intercept_xhr: bool = True
    extract_js_routes: bool = True
    follow_redirects: bool = True

    # File extensions to skip
    skip_extensions: Set[str] = field(default_factory=lambda: {
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
        ".css", ".woff", ".woff2", ".ttf", ".eot",
        ".pdf", ".zip", ".tar", ".gz", ".mp4", ".mp3",
        ".map", ".min.js", ".chunk.js",
    })


# -------------------------------------------------------------------------
# Crawl result
# -------------------------------------------------------------------------

@dataclass
class CrawlResult:
    """Aggregate output of a crawl session."""
    seed_url: str = ""
    pages_visited: int = 0
    urls_discovered: List[str] = field(default_factory=list)
    endpoints: List[EndpointResult] = field(default_factory=list)
    forms: List[FormResult] = field(default_factory=list)
    parameters: List[ParameterResult] = field(default_factory=list)
    xhr_requests: List[Dict[str, Any]] = field(default_factory=list)
    js_routes: List[Dict[str, Any]] = field(default_factory=list)
    technologies: List[Dict[str, str]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    auth_flows: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seed_url": self.seed_url,
            "pages_visited": self.pages_visited,
            "urls_count": len(self.urls_discovered),
            "endpoints_count": len(self.endpoints),
            "forms_count": len(self.forms),
            "parameters_count": len(self.parameters),
            "xhr_count": len(self.xhr_requests),
            "js_routes_count": len(self.js_routes),
            "technologies": self.technologies,
            "errors_count": len(self.errors),
        }


# -------------------------------------------------------------------------
# WebCrawler
# -------------------------------------------------------------------------

class WebCrawler:
    """
    Playwright-based dynamic web crawler.

    Usage:
        crawler = WebCrawler(config=CrawlConfig(max_depth=3, max_pages=50))
        result = await crawler.crawl("https://example.com")
    """

    def __init__(self, config: Optional[CrawlConfig] = None):
        self._config = config or CrawlConfig()
        self._extractor = ParameterExtractor()
        self._visited: Set[str] = set()
        self._queued: Set[str] = set()
        self._xhr_log: List[Dict[str, Any]] = []
        self._seen_params: Set[str] = set()

    # -----------------------------------------------------------------
    # Main crawl entry point
    # -----------------------------------------------------------------

    async def crawl(self, seed_url: str) -> CrawlResult:
        """
        Crawl starting from seed_url.

        Attempts Playwright first; falls back to requests-based crawl.
        """
        result = CrawlResult(seed_url=seed_url)
        self._visited.clear()
        self._queued.clear()
        self._xhr_log.clear()
        self._seen_params.clear()

        parsed = urlparse(seed_url)
        self._base_domain = parsed.netloc
        self._base_scheme = parsed.scheme or "https"

        try:
            await self._crawl_with_playwright(seed_url, result)
        except Exception as e:
            logger.warning(
                f"Playwright crawl failed ({e}), falling back to requests"
            )
            result.errors.append(f"Playwright fallback: {e}")
            await self._crawl_with_requests(seed_url, result)

        # Deduplicate results
        result.urls_discovered = sorted(set(result.urls_discovered))
        self._deduplicate_params(result)

        logger.info(
            f"Crawl complete: {result.pages_visited} pages, "
            f"{len(result.urls_discovered)} URLs, "
            f"{len(result.parameters)} params, "
            f"{len(result.forms)} forms"
        )

        return result

    # -----------------------------------------------------------------
    # Playwright-based crawl
    # -----------------------------------------------------------------

    async def _crawl_with_playwright(
        self, seed_url: str, result: CrawlResult
    ):
        """Full Playwright crawl with JS rendering and XHR interception."""
        from playwright.async_api import async_playwright

        cfg = self._config

        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=cfg.headless)
            context = await browser.new_context(
                ignore_https_errors=True,
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/120.0.0.0 Safari/537.36"
                ),
            )

            # BFS queue: (url, depth)
            queue: asyncio.Queue = asyncio.Queue()
            await queue.put((seed_url, 0))
            self._queued.add(seed_url)

            while (
                not queue.empty()
                and result.pages_visited < cfg.max_pages
            ):
                url, depth = await queue.get()

                if url in self._visited:
                    continue
                if depth > cfg.max_depth:
                    continue
                if not self._is_in_scope(url):
                    continue

                self._visited.add(url)

                try:
                    page = await context.new_page()
                    page_result = await self._visit_page(
                        page, url, depth, result
                    )
                    result.pages_visited += 1

                    # Queue discovered links
                    for link in page_result.get("links", []):
                        norm = self._normalize_url(link, url)
                        if (
                            norm
                            and norm not in self._queued
                            and norm not in self._visited
                            and self._is_in_scope(norm)
                            and not self._should_skip(norm)
                        ):
                            self._queued.add(norm)
                            await queue.put((norm, depth + 1))
                            result.urls_discovered.append(norm)

                    await page.close()

                except Exception as e:
                    logger.debug(f"Page visit failed {url}: {e}")
                    result.errors.append(f"{url}: {str(e)[:100]}")
                    try:
                        await page.close()
                    except Exception:
                        pass

                # Throttle
                if cfg.delay > 0:
                    await asyncio.sleep(cfg.delay)

            await browser.close()

    async def _visit_page(
        self,
        page,
        url: str,
        depth: int,
        result: CrawlResult,
    ) -> Dict[str, Any]:
        """Visit a single page and extract everything."""
        cfg = self._config
        page_data: Dict[str, Any] = {"links": []}

        # Set up XHR/Fetch interception
        xhr_captured: List[Dict[str, Any]] = []

        if cfg.intercept_xhr:
            async def on_request(request):
                if request.resource_type in ("xhr", "fetch"):
                    xhr_captured.append({
                        "url": request.url,
                        "method": request.method,
                        "post_data": request.post_data,
                        "resource_type": request.resource_type,
                        "headers": dict(request.headers) if request.headers else {},
                    })

            page.on("request", on_request)

        # Navigate
        try:
            response = await page.goto(
                url, wait_until="networkidle", timeout=cfg.timeout
            )
        except Exception:
            # Fall back to domcontentloaded for slow pages
            try:
                response = await page.goto(
                    url, wait_until="domcontentloaded", timeout=cfg.timeout
                )
            except Exception as e:
                logger.debug(f"Navigation failed for {url}: {e}")
                return page_data

        status_code = response.status if response else 0
        content_type = ""
        response_headers = {}
        if response:
            response_headers = response.headers
            content_type = response_headers.get("content-type", "")

        # Wait for SPA rendering
        await asyncio.sleep(0.5)

        # Get full rendered HTML
        html = await page.content()

        # Extract links from rendered DOM
        links = await self._extract_links_from_page(page, url)
        page_data["links"] = links

        # Extract forms from rendered DOM
        forms_data = await self._extract_forms_from_page(page)

        # Run parameter extractor
        parsed = urlparse(url)
        endpoint_result = self._extractor.extract_all(
            url=url,
            html=html,
            headers=response_headers,
            cookie_header=response_headers.get("set-cookie", ""),
        )

        endpoint_result.status_code = status_code
        endpoint_result.content_type = content_type
        endpoint_result.source = f"crawler_depth_{depth}"
        result.endpoints.append(endpoint_result)
        result.parameters.extend(endpoint_result.parameters)
        result.forms.extend(endpoint_result.forms)

        # Add DOM-extracted forms
        for form in forms_data:
            result.forms.append(form)
            for inp in form.inputs:
                result.parameters.append(ParameterResult(
                    name=inp["name"],
                    param_type="form",
                    sample_value=inp.get("value", ""),
                    endpoint_path=form.action,
                    method=form.method,
                    source=f"dom_form:{url}",
                    injectable=self._extractor._is_injectable(
                        inp["name"], inp.get("value", "")
                    ),
                ))

        # XHR/Fetch results
        for xhr in xhr_captured:
            result.xhr_requests.append(xhr)
            result.urls_discovered.append(xhr["url"])
            # Extract params from XHR
            xhr_params = self._extractor.extract_from_url(xhr["url"])
            result.parameters.extend(xhr_params)
            if xhr.get("post_data"):
                json_params = self._extractor.extract_from_json(
                    xhr["post_data"],
                    endpoint=urlparse(xhr["url"]).path,
                    method=xhr.get("method", "POST"),
                )
                result.parameters.extend(json_params)

        # JavaScript route extraction
        if cfg.extract_js_routes:
            js_routes = await self._extract_js_routes(page, url)
            result.js_routes.extend(js_routes)
            for route in js_routes:
                route_url = urljoin(url, route["url"])
                result.urls_discovered.append(route_url)

        # Technology detection
        techs = self._extractor.detect_technologies(html)
        for tech in techs:
            if tech not in result.technologies:
                result.technologies.append(tech)

        # Auth flow detection
        auth_flow = self._detect_auth_flow(html, url, forms_data)
        if auth_flow:
            result.auth_flows.append(auth_flow)

        # Header parameter extraction
        header_params = self._extractor.extract_from_headers(
            response_headers, endpoint=parsed.path
        )
        result.parameters.extend(header_params)

        return page_data

    async def _extract_links_from_page(
        self, page, current_url: str
    ) -> List[str]:
        """Extract all links from the rendered DOM."""
        links = []
        try:
            elements = await page.query_selector_all(
                "a[href], area[href], link[href]"
            )
            for el in elements:
                href = await el.get_attribute("href")
                if href:
                    norm = self._normalize_url(href, current_url)
                    if norm:
                        links.append(norm)
        except Exception as e:
            logger.debug(f"Link extraction error: {e}")

        # Also extract from onclick handlers
        try:
            onclick_urls = await page.evaluate("""
                () => {
                    const urls = [];
                    const els = document.querySelectorAll('[onclick]');
                    els.forEach(el => {
                        const m = el.getAttribute('onclick')
                            .match(/(?:location|href|navigate|push).*?['"]([^'"]+)['"]/);
                        if (m) urls.push(m[1]);
                    });
                    return urls;
                }
            """)
            for u in onclick_urls:
                norm = self._normalize_url(u, current_url)
                if norm:
                    links.append(norm)
        except Exception:
            pass

        return links

    async def _extract_forms_from_page(self, page) -> List[FormResult]:
        """Extract forms from the rendered DOM (catches dynamic forms)."""
        forms = []
        try:
            form_data = await page.evaluate("""
                () => {
                    const results = [];
                    document.querySelectorAll('form').forEach(f => {
                        const inputs = [];
                        f.querySelectorAll(
                            'input[name], select[name], textarea[name]'
                        ).forEach(inp => {
                            inputs.push({
                                name: inp.name,
                                type: inp.type || 'text',
                                value: inp.value || '',
                                id: inp.id || ''
                            });
                        });
                        results.push({
                            action: f.action || '',
                            method: (f.method || 'GET').toUpperCase(),
                            inputs: inputs
                        });
                    });
                    return results;
                }
            """)
            for fd in form_data:
                forms.append(FormResult(
                    action=fd.get("action", ""),
                    method=fd.get("method", "GET"),
                    inputs=fd.get("inputs", []),
                ))
        except Exception as e:
            logger.debug(f"DOM form extraction error: {e}")

        return forms

    async def _extract_js_routes(
        self, page, current_url: str
    ) -> List[Dict[str, Any]]:
        """Extract API endpoints from inline and external JS."""
        routes = []
        try:
            # Get all inline script content
            scripts = await page.evaluate("""
                () => {
                    const texts = [];
                    document.querySelectorAll('script').forEach(s => {
                        if (s.textContent && s.textContent.length > 10) {
                            texts.push(s.textContent.substring(0, 50000));
                        }
                    });
                    return texts;
                }
            """)
            for script_text in scripts:
                js_endpoints = self._extractor.extract_from_javascript(
                    script_text
                )
                routes.extend(js_endpoints)

        except Exception as e:
            logger.debug(f"JS route extraction error: {e}")

        return routes

    # -----------------------------------------------------------------
    # Requests-based fallback crawl
    # -----------------------------------------------------------------

    async def _crawl_with_requests(
        self, seed_url: str, result: CrawlResult
    ):
        """Lightweight fallback using requests + BeautifulSoup."""
        import requests as req

        cfg = self._config
        queue = [(seed_url, 0)]

        session = req.Session()
        session.headers.update({
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36"
            ),
        })
        session.verify = False

        while queue and result.pages_visited < cfg.max_pages:
            url, depth = queue.pop(0)

            if url in self._visited or depth > cfg.max_depth:
                continue
            if not self._is_in_scope(url):
                continue

            self._visited.add(url)

            try:
                response = session.get(url, timeout=10, allow_redirects=True)
                html = response.text
                result.pages_visited += 1

                # Extract with parameter extractor
                endpoint = self._extractor.extract_all(
                    url=url,
                    html=html,
                    headers=dict(response.headers),
                    cookie_header=response.headers.get("set-cookie", ""),
                )
                endpoint.status_code = response.status_code
                endpoint.content_type = response.headers.get(
                    "content-type", ""
                )
                endpoint.source = f"requests_depth_{depth}"

                result.endpoints.append(endpoint)
                result.parameters.extend(endpoint.parameters)
                result.forms.extend(endpoint.forms)

                # Technology detection
                techs = self._extractor.detect_technologies(html)
                for tech in techs:
                    if tech not in result.technologies:
                        result.technologies.append(tech)

                # Extract links via regex (no BS4 dependency)
                for match in re.finditer(
                    r'href=["\']([^"\']+)["\']', html, re.I
                ):
                    link = match.group(1)
                    norm = self._normalize_url(link, url)
                    if (
                        norm
                        and norm not in self._visited
                        and self._is_in_scope(norm)
                        and not self._should_skip(norm)
                    ):
                        queue.append((norm, depth + 1))
                        result.urls_discovered.append(norm)

                # JS route extraction from inline scripts
                for match in re.finditer(
                    r"<script[^>]*>(.*?)</script>", html, re.S | re.I
                ):
                    js_text = match.group(1)
                    if len(js_text) > 20:
                        js_eps = self._extractor.extract_from_javascript(
                            js_text
                        )
                        result.js_routes.extend(js_eps)
                        for ep in js_eps:
                            full = urljoin(url, ep["url"])
                            result.urls_discovered.append(full)

            except Exception as e:
                result.errors.append(f"{url}: {str(e)[:100]}")

            if cfg.delay > 0:
                await asyncio.sleep(cfg.delay)

    # -----------------------------------------------------------------
    # Auth flow detection
    # -----------------------------------------------------------------

    def _detect_auth_flow(
        self,
        html: str,
        url: str,
        forms: List[FormResult],
    ) -> Optional[Dict[str, Any]]:
        """Detect authentication forms and flows."""
        auth_keywords = {"login", "sign", "auth", "password", "credential"}

        for form in forms:
            has_password = any(
                inp.get("type") == "password" for inp in form.inputs
            )
            has_auth_keyword = any(
                kw in (form.action + str(form.inputs)).lower()
                for kw in auth_keywords
            )
            if has_password or has_auth_keyword:
                return {
                    "type": "login_form",
                    "url": url,
                    "action": form.action,
                    "method": form.method,
                    "fields": [
                        inp.get("name", "") for inp in form.inputs
                    ],
                }

        # Check URL for auth keywords
        url_lower = url.lower()
        if any(kw in url_lower for kw in auth_keywords):
            return {
                "type": "auth_page",
                "url": url,
                "action": "",
                "method": "GET",
                "fields": [],
            }

        return None

    # -----------------------------------------------------------------
    # URL helpers
    # -----------------------------------------------------------------

    def _normalize_url(self, href: str, base_url: str) -> Optional[str]:
        """Normalize a relative or absolute URL."""
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            return None

        # Resolve relative
        full = urljoin(base_url, href)

        # Strip fragment
        parsed = urlparse(full)
        normalized = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        if parsed.query:
            normalized += f"?{parsed.query}"

        return normalized

    def _is_in_scope(self, url: str) -> bool:
        """Check if URL is within crawl scope."""
        parsed = urlparse(url)
        scope = self._config.scope

        if scope == "any":
            return True
        if scope == "same_domain":
            return parsed.netloc == self._base_domain
        if scope == "same_origin":
            return (
                parsed.netloc == self._base_domain
                and parsed.scheme == self._base_scheme
            )
        return True

    def _should_skip(self, url: str) -> bool:
        """Check if URL should be skipped (static assets, etc.)."""
        parsed = urlparse(url)
        path_lower = parsed.path.lower()
        for ext in self._config.skip_extensions:
            if path_lower.endswith(ext):
                return True
        return False

    def _deduplicate_params(self, result: CrawlResult):
        """Deduplicate parameters across all sources."""
        seen: Set[str] = set()
        unique = []
        for p in result.parameters:
            key = f"{p.name}|{p.param_type}|{p.endpoint_path}"
            if key not in seen:
                seen.add(key)
                unique.append(p)
        result.parameters = unique
