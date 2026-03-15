import unittest
import os
import json
from core.tool_adapters.curl_adapter import CurlAdapter

class TestCurlAdapter(unittest.TestCase):
    def setUp(self):
        self.adapter = CurlAdapter()

    def test_parse_robots(self):
        stdout = "HTTP/1.1 200 OK\nContent-Type: text/plain\n\nUser-agent: *\nDisallow: /admin\nAllow: /public\nSitemap: /sitemap.xml"
        observations = self.adapter.parse(".", "robots.txt", stdout)
        obs_types = [o["observation_type"] for o in observations]
        self.assertIn("ROBOTS_DISALLOW", obs_types)
        self.assertIn("ROBOTS_ALLOW", obs_types)
        
        # Verify values
        disallows = [o["value"] for o in observations if o["observation_type"] == "ROBOTS_DISALLOW"]
        self.assertIn("/admin", disallows)

    def test_parse_sitemap(self):
        stdout = "HTTP/1.1 200 OK\nContent-Type: application/xml\n\n<urlset><url><loc>http://test.com/page1</loc></url></urlset>"
        # Using temp state to mock target_host
        with open("scan_state.json", "w") as f:
            json.dump({"target_host": "test.com"}, f)
            
        try:
            observations = self.adapter.parse(".", "sitemap.xml", stdout)
            # Expect 3: 1 Status + 1 Header + 1 Sitemap
            self.assertEqual(len(observations), 3)
            sitemap_obs = [o for o in observations if o["observation_type"] == "SITEMAP_URL"]
            self.assertEqual(len(sitemap_obs), 1)
            self.assertEqual(sitemap_obs[0]["value"], "http://test.com/page1")
        finally:
            if os.path.exists("scan_state.json"): os.remove("scan_state.json")

    def test_parse_html_body(self):
        stdout = """HTTP/1.1 200 OK
Content-Type: text/html

        <html>
            <body>
                <a href="/login">Login</a>
                <a href="http://external.com">External</a>
                <form action="/submit" method="POST">
                    <input name="username">
                </form>
            </body>
        </html>
        """

        # Mock target_host = test.com
        with open("scan_state.json", "w") as f:
            json.dump({"target_host": "test.com"}, f)

        try:
            observations = self.adapter.parse(".", "index.html", stdout)
            types = [o["observation_type"] for o in observations]
            self.assertIn("HTML_LINK", types)
            self.assertIn("FORM_ACTION", types)
            self.assertIn("INPUT_NAME", types)
            
            # Verify host allowlist (external.com should be skipped)
            urls = [o["value"] for o in observations if o["observation_type"] == "HTML_LINK"]
            self.assertIn("/login", urls)
            self.assertNotIn("http://external.com", urls)
        finally:
            if os.path.exists("scan_state.json"): os.remove("scan_state.json")

    def test_capping(self):
        stdout = "HTTP/1.1 200 OK\n\n" + "\n".join([f'<a href="/page{i}">Link</a>' for i in range(50)])
        observations = self.adapter.parse(".", "many_links.html", stdout)
        # Cap is 20
        html_obs = [o for o in observations if o["observation_type"] == "HTML_LINK"]
        self.assertEqual(len(html_obs), 20)


if __name__ == "__main__":
    unittest.main()
