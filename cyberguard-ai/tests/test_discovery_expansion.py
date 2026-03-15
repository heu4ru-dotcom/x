"""
Tests for RT0 Discovery Deep Upgrade (v3/v4 — Discovery Maximizer).
Covers: script src + JS mining, inline JS extraction, forms capture,
        same-host filtering, URL source tracking, sitemap parsing,
        link href extraction, hidden inputs, JS string hints.
"""
import unittest
import json
import re
from unittest.mock import patch, MagicMock

from core.config import Config, AttrDict
from core.discovery import RouteDiscoveryAgent


# ---------------------------------------------------------------------------
# HTML fixture builders
# ---------------------------------------------------------------------------

def _make_html(links=None, scripts=None, inline_js=None, forms=None,
               link_hrefs=None, extra_body=""):
    """Build a minimal HTML document with configurable elements."""
    parts = ["<html><head><title>Test</title>"]
    for href, rel in (link_hrefs or []):
        parts.append(f'<link rel="{rel}" href="{href}">')
    parts.append("</head><body>")
    for href in (links or []):
        parts.append(f'<a href="{href}">Link</a>')
    for src in (scripts or []):
        parts.append(f'<script src="{src}"></script>')
    for js_code in (inline_js or []):
        parts.append(f'<script>{js_code}</script>')
    for action, method, inputs in (forms or []):
        parts.append(f'<form action="{action}" method="{method}">')
        for inp in inputs:
            if isinstance(inp, tuple):
                name, inp_type = inp
                parts.append(f'<input name="{name}" type="{inp_type}">')
            else:
                parts.append(f'<input name="{inp}">')
        parts.append("</form>")
    if extra_body:
        parts.append(extra_body)
    parts.append("</body></html>")
    return "\n".join(parts)


class _FakeResponse:
    """Minimal mock for requests.Response with content property."""
    def __init__(self, text, status_code=200, content_type="text/html"):
        self.text = text
        self.status_code = status_code
        self.headers = {"Content-Type": content_type}
        self.content = text.encode("utf-8")

    def close(self):
        pass


def _make_config(**overrides):
    """Create a Config with discovery dict wrapped in AttrDict."""
    cfg = Config()
    defaults = {"depth": 1, "max_urls": 50, "topk_params": 20}
    defaults.update(overrides)
    cfg._yaml_config["discovery"] = AttrDict(defaults)
    return cfg


# ---------------------------------------------------------------------------
# Test: script src + JS endpoint mining
# ---------------------------------------------------------------------------

class TestScriptSrcExtraction(unittest.TestCase):
    """
    HTML contains <script src="/app.js">.
    Mock fetch of /app.js returns JS with fetch("/api/x").
    Expect both /app.js and /api/x in discovered_urls.
    """

    @patch("core.discovery.requests.Session")
    def test_script_src_and_js_endpoint(self, MockSession):
        html_page = _make_html(scripts=["/app.js"])
        js_content = 'var x = fetch("/api/x"); console.log("loaded");'

        mock_sess = MagicMock()

        def side_effect_get(url, **kwargs):
            if url.endswith("/app.js"):
                return _FakeResponse(js_content, content_type="application/javascript")
            return _FakeResponse(html_page)

        mock_sess.get.side_effect = side_effect_get
        mock_sess.headers = {}
        mock_sess.verify = False
        MockSession.return_value = mock_sess

        agent = RouteDiscoveryAgent(_make_config(depth=0))
        agent._session = mock_sess
        agent.base_domain = "example.com"
        agent.base_url = "http://example.com/"
        agent._crawl("http://example.com/", depth=0)

        urls = agent.discovered_urls
        self.assertTrue(
            any("/app.js" in u for u in urls),
            f"Expected /app.js in {urls}"
        )
        self.assertTrue(
            any("/api/x" in u for u in urls),
            f"Expected /api/x in {urls}"
        )


# ---------------------------------------------------------------------------
# Test: inline JS extraction
# ---------------------------------------------------------------------------

class TestInlineJsExtraction(unittest.TestCase):
    """
    HTML includes inline JS with fetch('/api/a') and axios.get("/api/b").
    Expect both /api/a and /api/b discovered.
    """

    @patch("core.discovery.requests.Session")
    def test_inline_fetch_and_axios(self, MockSession):
        inline_js_blocks = [
            'fetch(\'/api/a\').then(r => r.json());',
            'axios.get("/api/b").then(res => console.log(res));',
        ]
        html_page = _make_html(inline_js=inline_js_blocks)

        mock_sess = MagicMock()
        mock_sess.get.return_value = _FakeResponse(html_page)
        mock_sess.headers = {}
        mock_sess.verify = False
        MockSession.return_value = mock_sess

        agent = RouteDiscoveryAgent(_make_config(depth=0))
        agent._session = mock_sess
        agent.base_domain = "example.com"
        agent.base_url = "http://example.com/"
        agent._crawl("http://example.com/", depth=0)

        urls = agent.discovered_urls
        self.assertTrue(
            any("/api/a" in u for u in urls),
            f"Expected /api/a in {urls}"
        )
        self.assertTrue(
            any("/api/b" in u for u in urls),
            f"Expected /api/b in {urls}"
        )


# ---------------------------------------------------------------------------
# Test: forms capture
# ---------------------------------------------------------------------------

class TestFormsCapture(unittest.TestCase):
    """Forms with inputs produce correct counts and param templates."""

    @patch("core.discovery.requests.Session")
    def test_forms_detected_counts(self, MockSession):
        forms = [
            ("/login", "POST", ["username", "password"]),
            ("/search", "GET", ["q"]),
        ]
        html_page = _make_html(forms=forms)

        mock_sess = MagicMock()
        mock_sess.get.return_value = _FakeResponse(html_page)
        mock_sess.headers = {}
        mock_sess.verify = False
        MockSession.return_value = mock_sess

        collector = MagicMock()
        saved = {}
        def capture(name, content):
            saved[name] = content
        collector.add_raw_evidence.side_effect = capture

        agent = RouteDiscoveryAgent(_make_config(depth=0), collector=collector)
        agent._session = mock_sess
        agent.base_domain = "example.com"
        agent.base_url = "http://example.com/"
        agent._crawl("http://example.com/", depth=0)
        agent._save_artifacts([])

        self.assertIn("rt0_discovered_urls.json", saved)
        data = json.loads(saved["rt0_discovered_urls.json"])

        self.assertEqual(data["forms_unique"], 2)
        self.assertEqual(data["forms_detected"], 2)
        self.assertEqual(data["forms_detected_total"], 3)

    @patch("core.discovery.requests.Session")
    def test_get_form_param_template(self, MockSession):
        """GET form should produce a param template URL."""
        forms = [("/search", "GET", ["q", "page"])]
        html_page = _make_html(forms=forms)

        mock_sess = MagicMock()
        mock_sess.get.return_value = _FakeResponse(html_page)
        mock_sess.headers = {}
        mock_sess.verify = False
        MockSession.return_value = mock_sess

        agent = RouteDiscoveryAgent(_make_config(depth=0))
        agent._session = mock_sess
        agent.base_domain = "example.com"
        agent.base_url = "http://example.com/"
        agent._crawl("http://example.com/", depth=0)

        self.assertGreaterEqual(len(agent.discovered_param_templates), 1)
        tpl = agent.discovered_param_templates[0]
        self.assertIn("FUZZ", tpl["template_url"])
        self.assertEqual(sorted(tpl["input_names"]), ["page", "q"])


# ---------------------------------------------------------------------------
# Test: hidden inputs tracked (v4)
# ---------------------------------------------------------------------------

class TestHiddenInputs(unittest.TestCase):
    """Forms with hidden inputs should track type=hidden."""

    @patch("core.discovery.requests.Session")
    def test_hidden_input_flagged(self, MockSession):
        forms = [("/action", "POST", [("csrf_token", "hidden"), ("username", "text")])]
        html_page = _make_html(forms=forms)

        mock_sess = MagicMock()
        mock_sess.get.return_value = _FakeResponse(html_page)
        mock_sess.headers = {}
        mock_sess.verify = False
        MockSession.return_value = mock_sess

        agent = RouteDiscoveryAgent(_make_config(depth=0))
        agent._session = mock_sess
        agent.base_domain = "example.com"
        agent.base_url = "http://example.com/"
        agent._crawl("http://example.com/", depth=0)

        # Check candidate_params for is_hidden flag
        hidden_params = [p for p in agent.candidate_params if p.get("is_hidden")]
        self.assertEqual(len(hidden_params), 1)
        self.assertEqual(hidden_params[0]["param"], "csrf_token")

        # Check form_records for input_details
        self.assertGreaterEqual(len(agent.form_records), 1)
        record = agent.form_records[0]
        self.assertIn("input_details", record)
        hidden_details = [d for d in record["input_details"] if d["type"] == "hidden"]
        self.assertEqual(len(hidden_details), 1)


# ---------------------------------------------------------------------------
# Test: same-host filtering
# ---------------------------------------------------------------------------

class TestSameHostFiltering(unittest.TestCase):
    """Script src pointing to external CDN MUST NOT be included."""

    @patch("core.discovery.requests.Session")
    def test_external_cdn_blocked(self, MockSession):
        html_page = _make_html(
            scripts=[
                "https://cdn.external.com/lib.js",
                "https://other.site.io/vendor.js",
            ],
            links=[
                "https://evil.com/phish",
            ],
        )

        mock_sess = MagicMock()
        mock_sess.get.return_value = _FakeResponse(html_page)
        mock_sess.headers = {}
        mock_sess.verify = False
        MockSession.return_value = mock_sess

        agent = RouteDiscoveryAgent(_make_config(depth=0))
        agent._session = mock_sess
        agent.base_domain = "example.com"
        agent.base_url = "http://example.com/"
        agent._crawl("http://example.com/", depth=0)

        from urllib.parse import urlparse as _urlparse
        for url in agent.discovered_urls:
            parsed = _urlparse(url)
            self.assertEqual(
                parsed.netloc, "example.com",
                f"External URL leaked into discovered: {url}"
            )


# ---------------------------------------------------------------------------
# Test: URL sources present
# ---------------------------------------------------------------------------

class TestUrlSourcesPresent(unittest.TestCase):
    """Every discovered URL must have a source tracking entry."""

    @patch("core.discovery.requests.Session")
    def test_all_urls_have_source(self, MockSession):
        html_page = _make_html(
            links=["/page1", "/page2", "/page3"],
            scripts=["/js/app.js"],
            inline_js=['fetch("/api/data")'],
            forms=[("/submit", "POST", ["name"])],
        )

        mock_sess = MagicMock()

        def side_effect_get(url, **kwargs):
            if url.endswith(".js"):
                return _FakeResponse("var a = 1;", content_type="application/javascript")
            return _FakeResponse(html_page)

        mock_sess.get.side_effect = side_effect_get
        mock_sess.headers = {}
        mock_sess.verify = False
        MockSession.return_value = mock_sess

        agent = RouteDiscoveryAgent(_make_config(depth=0))
        agent._session = mock_sess
        agent.base_domain = "example.com"
        agent.base_url = "http://example.com/"
        agent._crawl("http://example.com/", depth=0)

        for url in agent.discovered_urls:
            self.assertIn(
                url, agent.url_sources,
                f"URL {url} has no source tracking"
            )
            self.assertTrue(
                len(agent.url_sources[url]) > 0,
                f"URL {url} has empty source"
            )


# ---------------------------------------------------------------------------
# Test: safety controls
# ---------------------------------------------------------------------------

class TestSafetyControls(unittest.TestCase):
    """Long URLs must be skipped."""

    def test_long_url_skipped(self):
        agent = RouteDiscoveryAgent(_make_config(depth=0))
        agent.base_domain = "example.com"
        long_url = "http://example.com/" + "a" * 2100
        agent._add_discovered_url(long_url, "http://example.com/")
        self.assertEqual(len(agent.discovered_urls), 0)


# ---------------------------------------------------------------------------
# Test: sitemap parsing (v4)
# ---------------------------------------------------------------------------

class TestSitemapParsing(unittest.TestCase):
    """Sitemap.xml <loc> entries should be discovered (same-host only)."""

    @patch("core.discovery.requests.Session")
    def test_sitemap_locs_discovered(self, MockSession):
        sitemap_xml = """<?xml version="1.0"?>
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <url><loc>http://example.com/page1</loc></url>
          <url><loc>http://example.com/page2</loc></url>
          <url><loc>http://example.com/products/item?id=5</loc></url>
          <url><loc>http://external.com/nope</loc></url>
        </urlset>"""

        mock_sess = MagicMock()
        mock_sess.get.return_value = _FakeResponse(sitemap_xml, content_type="application/xml")
        mock_sess.headers = {}
        mock_sess.verify = False
        MockSession.return_value = mock_sess

        agent = RouteDiscoveryAgent(_make_config(depth=0))
        agent._session = mock_sess
        agent.base_domain = "example.com"
        agent.base_url = "http://example.com/"
        agent._check_sitemap("http://example.com/")

        self.assertEqual(agent._sitemap_count, 3)

        # Verify external URL not included
        for url in agent.discovered_urls:
            self.assertNotIn("external.com", url)

    @patch("core.discovery.requests.Session")
    def test_sitemap_count_in_artifact(self, MockSession):
        """Artifact should include sitemap_count field."""
        sitemap_xml = """<?xml version="1.0"?>
        <urlset><url><loc>http://example.com/from-map</loc></url></urlset>"""

        mock_sess = MagicMock()
        mock_sess.get.return_value = _FakeResponse(sitemap_xml, content_type="application/xml")
        mock_sess.headers = {}
        mock_sess.verify = False
        MockSession.return_value = mock_sess

        collector = MagicMock()
        saved = {}
        def capture(name, content):
            saved[name] = content
        collector.add_raw_evidence.side_effect = capture

        agent = RouteDiscoveryAgent(_make_config(depth=0), collector=collector)
        agent._session = mock_sess
        agent.base_domain = "example.com"
        agent.base_url = "http://example.com/"
        agent._check_sitemap("http://example.com/")
        agent._save_artifacts([])

        data = json.loads(saved["rt0_discovered_urls.json"])
        self.assertIn("sitemap_count", data)
        self.assertEqual(data["sitemap_count"], 1)


# ---------------------------------------------------------------------------
# Test: link href extraction (v4)
# ---------------------------------------------------------------------------

class TestLinkHrefExtraction(unittest.TestCase):
    """<link href> should be extracted (same-host only)."""

    @patch("core.discovery.requests.Session")
    def test_link_hrefs_discovered(self, MockSession):
        html_page = _make_html(
            link_hrefs=[
                ("/css/main.css", "stylesheet"),
                ("/js/preload.js", "preload"),
                ("https://cdn.external.com/lib.css", "stylesheet"),
            ]
        )

        mock_sess = MagicMock()
        mock_sess.get.return_value = _FakeResponse(html_page)
        mock_sess.headers = {}
        mock_sess.verify = False
        MockSession.return_value = mock_sess

        agent = RouteDiscoveryAgent(_make_config(depth=0))
        agent._session = mock_sess
        agent.base_domain = "example.com"
        agent.base_url = "http://example.com/"
        agent._crawl("http://example.com/", depth=0)

        urls = agent.discovered_urls
        # Same-host links should be present
        self.assertTrue(any("/css/main.css" in u for u in urls), f"Expected /css/main.css in {urls}")
        self.assertTrue(any("/js/preload.js" in u for u in urls), f"Expected /js/preload.js in {urls}")
        # External link should NOT be present
        for url in urls:
            self.assertNotIn("cdn.external.com", url)


# ---------------------------------------------------------------------------
# Test: JS string hints (v4)
# ---------------------------------------------------------------------------

class TestJsStringHints(unittest.TestCase):
    """JS strings containing /api/ and .php? patterns should be discovered."""

    @patch("core.discovery.requests.Session")
    def test_api_and_php_hints(self, MockSession):
        inline_js = [
            'var endpoint = "/api/v1/users"; var old = "/legacy.php?id=42";'
        ]
        html_page = _make_html(inline_js=inline_js)

        mock_sess = MagicMock()
        mock_sess.get.return_value = _FakeResponse(html_page)
        mock_sess.headers = {}
        mock_sess.verify = False
        MockSession.return_value = mock_sess

        agent = RouteDiscoveryAgent(_make_config(depth=0))
        agent._session = mock_sess
        agent.base_domain = "example.com"
        agent.base_url = "http://example.com/"
        agent._crawl("http://example.com/", depth=0)

        urls = agent.discovered_urls
        self.assertTrue(
            any("/api/v1/users" in u for u in urls),
            f"Expected /api/v1/users in {urls}"
        )


# ---------------------------------------------------------------------------
# Test: artifact backward compatibility
# ---------------------------------------------------------------------------

class TestArtifactBackwardCompat(unittest.TestCase):
    """Artifact MUST contain all existing mandatory fields plus v4 fields."""

    @patch("core.discovery.requests.Session")
    def test_mandatory_fields_present(self, MockSession):
        html_page = _make_html(links=["/page1"])

        mock_sess = MagicMock()
        mock_sess.get.return_value = _FakeResponse(html_page)
        mock_sess.headers = {}
        mock_sess.verify = False
        MockSession.return_value = mock_sess

        collector = MagicMock()
        saved = {}
        def capture(name, content):
            saved[name] = content
        collector.add_raw_evidence.side_effect = capture

        agent = RouteDiscoveryAgent(_make_config(depth=0), collector=collector)
        agent._session = mock_sess
        agent.base_domain = "example.com"
        agent.base_url = "http://example.com/"
        agent._crawl("http://example.com/", depth=0)
        agent._save_artifacts([])

        data = json.loads(saved["rt0_discovered_urls.json"])

        # Mandatory fields from v1/v2 MUST be present
        for key in ["base_url", "timestamp", "url_list", "count",
                     "forms_detected_total", "forms_detected_unique"]:
            self.assertIn(key, data, f"Missing mandatory field: {key}")

        # v3 optional fields
        for key in ["js_urls_detected", "url_sources", "pages_crawled"]:
            self.assertIn(key, data, f"Missing v3 field: {key}")

        # v4 optional fields
        for key in ["sitemap_count", "robots_rules_count"]:
            self.assertIn(key, data, f"Missing v4 field: {key}")


if __name__ == "__main__":
    unittest.main()
