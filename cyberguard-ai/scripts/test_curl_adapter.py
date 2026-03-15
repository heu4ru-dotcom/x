"""
Test Suite: curl_adapter hardening (P0-1)
Tests redirect-chain parsing, line normalization, and fallback observations.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.tool_adapters.curl_adapter import CurlAdapter

PASS = 0
FAIL = 0

def check(name, condition):
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")

adapter = CurlAdapter()

# ── Test 1: CRLF normalization ──
print("\n=== Test 1: CRLF Normalization ===")
crlf_output = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: nginx\r\n\r\n<html></html>"
obs = adapter.parse(".", "raw_outputs/curl_response.txt", crlf_output)
status_obs = [o for o in obs if "status_code" in str(o.get("raw_ref", {}).get("locator", {}).get("key", ""))]
header_obs = [o for o in obs if o.get("observation_type") == "HTTP_HEADER"]
check("Status parsed from CRLF", any(o.get("value") == "200" for o in obs))
check("Headers parsed from CRLF", len(header_obs) >= 2)

# ── Test 2: Redirect Chain ──
print("\n=== Test 2: Redirect Chain ===")
redirect_output = (
    "HTTP/1.1 301 Moved Permanently\n"
    "Location: http://example.com/new\n"
    "\n"
    "HTTP/1.1 200 OK\n"
    "Content-Type: text/html\n"
    "X-Frame-Options: DENY\n"
    "\n"
    "<html><body>Hello</body></html>"
)
obs = adapter.parse(".", "raw_outputs/curl_redir.txt", redirect_output)
status_vals = [o.get("value") for o in obs if o.get("value") in ("301", "200")]
header_obs = [o for o in obs if o.get("observation_type") == "HTTP_HEADER"]
check("Both 301 and 200 status parsed", "301" in status_vals and "200" in status_vals)
check("Headers from BOTH blocks parsed (>= 3)", len(header_obs) >= 3)

# ── Test 3: Fallback for empty headers ──
print("\n=== Test 3: Fallback Mechanism ===")
# Badly formatted output that won't match header regex
mangled = "HTTP/1.1 200 OK\n\n<html>no headers here</html>"
obs = adapter.parse(".", "raw_outputs/curl_mangled.txt", mangled)
check("Status still parsed", any(o.get("value") == "200" for o in obs))

# ── Test 4: robots.txt parsing ──
print("\n=== Test 4: robots.txt ===")
robots_output = (
    "HTTP/1.1 200 OK\nContent-Type: text/plain\n\n"
    "User-agent: *\n"
    "Disallow: /admin/\n"
    "Allow: /public/\n"
    "Sitemap: http://example.com/sitemap.xml\n"
)
obs = adapter.parse(".", "raw_outputs/robots.txt", robots_output)
disallow_obs = [o for o in obs if o.get("observation_type") == "ROBOTS_DISALLOW"]
allow_obs = [o for o in obs if o.get("observation_type") == "ROBOTS_ALLOW"]
check("Disallow /admin/ found", any("/admin/" in str(o.get("value", "")) for o in disallow_obs))
check("Allow /public/ found", any("/public/" in str(o.get("value", "")) for o in allow_obs))

# ── Test 5: sitemap fallback ──
print("\n=== Test 5: sitemap.xml ===")
sitemap_output = "HTTP/1.1 200 OK\n\n<urlset><url><loc>http://example.com/page1</loc></url></urlset>"
obs = adapter.parse(".", "raw_outputs/sitemap.xml", sitemap_output)
sitemap_obs = [o for o in obs if o.get("observation_type") == "SITEMAP_URL"]
check("Sitemap URL extracted", len(sitemap_obs) >= 1)

# ── Summary ──
print(f"\n{'='*50}")
print(f"RESULTS: {PASS} passed, {FAIL} failed out of {PASS+FAIL}")
if FAIL > 0:
    sys.exit(1)
print("ALL TESTS PASSED")
