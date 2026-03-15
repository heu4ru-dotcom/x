import json
import argparse
import sys
try:
    from datetime import timezone, datetime
except:
    from datetime import timezone, datetime
from playwright.sync_api import sync_playwright
import logging

logger = logging.getLogger(__name__)

def run_worker(target_url, seeds, timeout_ms=15000):
    """v7.0: Accuracy-first Playwright discovery - COMPREHENSIVE"""
    xhr_captured = []
    request_methods = {}  # Track all methods
    
    try:
        with sync_playwright() as p:
            # v7.0: Full discovery without artificial limits
            browser = p.chromium.launch(headless=True, args=['--disable-logging', '--disable-web-resources'])
            context = browser.new_context(
                user_agent="CyberGuard-AI/7.0 HeadlessHarvest-ComprehensiveWorker",
                ignore_https_errors=True,
            )
            
            def _on_request(request):
                """Capture ALL requests with method tracking"""
                try:
                    req_data = {
                        "url": request.url,
                        "method": request.method,
                        "resource_type": request.resource_type,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                    xhr_captured.append(req_data)
                    
                    # Track methods per URL
                    url_key = request.url
                    if url_key not in request_methods:
                        request_methods[url_key] = set()
                    request_methods[url_key].add(request.method)
                except Exception:
                    pass  # Silent skip
            
            page = context.new_page()
            page.on("request", _on_request)
            
            # Combine target and seeds
            urls_to_visit = [target_url]
            for s in seeds:
                if s and s not in urls_to_visit:
                    urls_to_visit.append(s)
            
            # v7.0: NO LIMIT - test ALL discovered URLs for accuracy
            logger.info(f"[PLAYWRIGHT] Testing {len(urls_to_visit)} URLs (comprehensive mode)")
            
            visited_count = 0
            for url_idx, visit_url in enumerate(urls_to_visit, 1):
                try:
                    # v7.0: Increased timeout - accuracy over speed
                    logger.debug(f"[PLAYWRIGHT] [{url_idx}/{len(urls_to_visit)}] {visit_url}")
                    page.goto(visit_url, wait_until="networkidle", timeout=20000)
                    visited_count += 1
                    
                    # v7.0: Wait for all network activity
                    page.wait_for_load_state("networkidle")
                    page.wait_for_timeout(2000)  # Additional wait for async requests
                    
                    # v7.0: Multiple scrolls to trigger lazy loading
                    for scroll_iter in range(5):
                        page.evaluate("window.scrollBy(0, window.innerHeight)")
                        page.wait_for_timeout(500)
                    
                    # v7.0: Click ALL buttons (no limit) with robust error handling
                    buttons = page.query_selector_all("button, a[href='#'], [onclick], input[type='button'], input[type='submit']")
                    clicked_count = 0
                    for btn_idx, btn in enumerate(buttons):
                        try:
                            btn.click(timeout=3000)
                            page.wait_for_timeout(1000)
                            clicked_count += 1
                        except:
                            pass
                    
                    logger.debug(f"[PLAYWRIGHT] URL {url_idx}: {clicked_count} buttons clicked, network collected")
                    
                except Exception as url_err:
                    # Silent skip individual URLs
                    logger.debug(f"[PLAYWRIGHT] URL skip: {visit_url}: {type(url_err).__name__}")
                    pass
            
            browser.close()
            logger.info(f"[PLAYWRIGHT] Visited {visited_count}/{len(urls_to_visit)} URLs, captured {len(xhr_captured)} requests")
            
    except Exception as e:
        # v7.0: Critical errors to stderr only
        logger.error(f"[PLAYWRIGHT_CRITICAL] {type(e).__name__}: {str(e)[:200]}", exc_info=True)
        return []  # Always return valid JSON
    
    return xhr_captured

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--seeds", help="Comma separated list of seed URLs")
    parser.add_argument("--timeout", type=int, default=15000)
    args = parser.parse_args()
    
    seeds = args.seeds.split(",") if args.seeds else []
    results = run_worker(args.target, seeds, args.timeout)
    
    # Output JSON to stdout
    print(json.dumps(results, indent=2))
