"""
Async Discovery Module for CyberGuard-AI
Parallel URL fetching and crawling with asyncio support.

CHANGELOG v1:
- Implemented: Async HTTP requests using aiohttp
- Implemented: Parallel URL fetching with configurable workers
- Implemented: Batch processing for improved throughput
- Implemented: Connection pooling and resource management
- Implemented: Graceful error handling and retry logic
- Added: Progress callbacks for real-time monitoring
"""

import asyncio
import logging
import time
from typing import Dict, Any, List, Optional, Callable, Set, Tuple
from urllib.parse import urlparse, urljoin, parse_qs, urlencode
import aiohttp
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class AsyncDiscoveryStats:
    """Statistics for async discovery operations."""
    total_urls: int = 0
    successful_fetches: int = 0
    failed_fetches: int = 0
    timeout_errors: int = 0
    connection_errors: int = 0
    start_time: float = field(default_factory=time.time)
    
    @property
    def elapsed_time(self) -> float:
        """Elapsed time in seconds."""
        return time.time() - self.start_time
    
    @property
    def success_rate(self) -> float:
        """Fetch success rate as percentage."""
        if self.total_urls == 0:
            return 0.0
        return (self.successful_fetches / self.total_urls) * 100
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            'total_urls': self.total_urls,
            'successful_fetches': self.successful_fetches,
            'failed_fetches': self.failed_fetches,
            'timeout_errors': self.timeout_errors,
            'connection_errors': self.connection_errors,
            'elapsed_time': self.elapsed_time,
            'success_rate': self.success_rate,
        }


class AsyncURLFetcher:
    """
    Async URL fetcher with connection pooling and rate limiting.
    Fetches multiple URLs in parallel with configurable concurrency.
    """
    
    def __init__(
        self,
        max_workers: int = 10,
        timeout: int = 10,
        max_retries: int = 2,
        rate_limit: float = 0.0,
    ):
        """
        Initialize async fetcher.
        
        Args:
            max_workers: Maximum concurrent requests
            timeout: Request timeout in seconds
            max_retries: Number of retries for failed requests
            rate_limit: Delay between requests in seconds (0 = no limit)
        """
        self.max_workers = max_workers
        self.timeout = timeout
        self.max_retries = max_retries
        self.rate_limit = rate_limit
        self.stats = AsyncDiscoveryStats()
        self.session: Optional[aiohttp.ClientSession] = None
        self.semaphore: Optional[asyncio.Semaphore] = None
        
        logger.info(
            f"AsyncURLFetcher initialized: workers={max_workers}, "
            f"timeout={timeout}s, rate_limit={rate_limit}s"
        )
    
    async def __aenter__(self):
        """Context manager entry."""
        timeout = aiohttp.ClientTimeout(total=self.timeout)
        connector = aiohttp.TCPConnector(
            limit=self.max_workers,
            limit_per_host=5,
            ttl_dns_cache=300,
        )
        self.session = aiohttp.ClientSession(
            timeout=timeout,
            connector=connector,
        )
        self.semaphore = asyncio.Semaphore(self.max_workers)
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        if self.session:
            await self.session.close()
    
    async def fetch_url(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        progress_callback: Optional[Callable[[str], None]] = None,
    ) -> Optional[str]:
        """
        Fetch a single URL asynchronously.
        
        Args:
            url: URL to fetch
            headers: Custom HTTP headers
            progress_callback: Optional callback for progress updates
            
        Returns:
            Response text or None if fetch failed
        """
        if self.semaphore is None or self.session is None:
            logger.error("Fetcher not initialized. Use 'async with' context.")
            return None
        
        async with self.semaphore:
            for attempt in range(self.max_retries + 1):
                try:
                    # Rate limiting
                    if self.rate_limit > 0:
                        await asyncio.sleep(self.rate_limit)
                    
                    async with self.session.get(
                        url,
                        headers=headers or {},
                        ssl=False,
                        allow_redirects=True,
                    ) as response:
                        if response.status == 200:
                            content = await response.text(errors='replace')
                            self.stats.successful_fetches += 1
                            
                            if progress_callback:
                                progress_callback(f"✓ {url}")
                            
                            logger.debug(f"[ASYNC] Fetched {url}: {len(content)} bytes")
                            return content
                        else:
                            logger.debug(f"[ASYNC] {url}: HTTP {response.status}")
                            if progress_callback:
                                progress_callback(f"✗ {url} ({response.status})")
                
                except asyncio.TimeoutError:
                    self.stats.timeout_errors += 1
                    logger.debug(f"[ASYNC] Timeout on {url} (attempt {attempt + 1})")
                    if progress_callback:
                        progress_callback(f"⏱ {url} (timeout)")
                
                except aiohttp.ClientConnectorError:
                    self.stats.connection_errors += 1
                    logger.debug(f"[ASYNC] Connection error on {url}")
                    if progress_callback:
                        progress_callback(f"✗ {url} (connection error)")
                
                except Exception as e:
                    logger.debug(f"[ASYNC] Error fetching {url}: {e}")
                    if progress_callback:
                        progress_callback(f"✗ {url} ({type(e).__name__})")
                
                # Retry delay
                if attempt < self.max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
        
        self.stats.failed_fetches += 1
        return None
    
    async def fetch_urls_batch(
        self,
        urls: List[str],
        headers: Optional[Dict[str, str]] = None,
        progress_callback: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Optional[str]]:
        """
        Fetch multiple URLs in parallel.
        
        Args:
            urls: List of URLs to fetch
            headers: Custom HTTP headers for all requests
            progress_callback: Optional callback for progress updates
            
        Returns:
            Dictionary mapping URL -> response content
        """
        if not urls:
            return {}
        
        self.stats.total_urls = len(urls)
        logger.info(f"[ASYNC_BATCH] Starting parallel fetch of {len(urls)} URLs")
        
        tasks = [
            self.fetch_url(url, headers, progress_callback)
            for url in urls
        ]
        
        results = await asyncio.gather(*tasks, return_exceptions=False)
        
        url_content_map = dict(zip(urls, results))
        
        logger.info(
            f"[ASYNC_BATCH] Complete: {self.stats.successful_fetches}/{len(urls)} "
            f"successful ({self.stats.success_rate:.1f}%), "
            f"elapsed={self.stats.elapsed_time:.2f}s"
        )
        
        return url_content_map
    
    def get_stats(self) -> Dict[str, Any]:
        """Get fetch statistics."""
        return self.stats.to_dict()


class AsyncParallelCrawler:
    """
    Asynchronous web crawler with parallel URL fetching.
    Crawls a website while respecting same-host constraints.
    """
    
    def __init__(
        self,
        base_url: str,
        max_workers: int = 10,
        max_depth: int = 3,
        max_pages: int = 100,
        timeout: int = 10,
        rate_limit: float = 0.1,
    ):
        """
        Initialize async crawler.
        
        Args:
            base_url: Starting URL
            max_workers: Concurrent fetch workers
            max_depth: Maximum crawl depth
            max_pages: Maximum pages to crawl
            timeout: Request timeout in seconds
            rate_limit: Delay between requests in seconds
        """
        self.base_url = base_url
        self.base_domain = urlparse(base_url).netloc.lower()
        self.max_workers = max_workers
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.timeout = timeout
        self.rate_limit = rate_limit
        
        self.discovered_urls: Set[str] = set()
        self.visited_urls: Set[str] = set()
        self.urls_by_depth: Dict[int, Set[str]] = {}
        self.crawl_stats = AsyncDiscoveryStats()
        
        logger.info(
            f"AsyncParallelCrawler initialized: "
            f"base={base_url}, workers={max_workers}, "
            f"depth={max_depth}, max_pages={max_pages}"
        )
    
    def _is_same_host(self, url: str) -> bool:
        """Check if URL is on same host."""
        try:
            return urlparse(url).netloc.lower() == self.base_domain
        except Exception:
            return False
    
    def _normalize_url(self, url: str) -> str:
        """Normalize URL for deduplication."""
        url = url.split("#")[0]  # Remove fragment
        if url.endswith("/") and len(url) > 1:
            url = url.rstrip("/")
        return url
    
    async def crawl(
        self,
        progress_callback: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        """
        Perform parallel crawl of website.
        
        Args:
            progress_callback: Optional progress callback
            
        Returns:
            Crawl results dictionary
        """
        logger.info(f"Starting parallel crawl of {self.base_url}")
        
        async with AsyncURLFetcher(
            max_workers=self.max_workers,
            timeout=self.timeout,
            max_retries=1,
            rate_limit=self.rate_limit,
        ) as fetcher:
            # Initialize with base URL
            urls_at_depth = {0: {self._normalize_url(self.base_url)}}
            
            # Crawl by depth
            for depth in range(self.max_depth):
                if depth not in urls_at_depth or not urls_at_depth[depth]:
                    logger.info(f"[CRAWL] No more URLs at depth {depth}")
                    break
                
                current_urls = urls_at_depth[depth]
                
                # Skip already visited
                current_urls = {
                    u for u in current_urls
                    if u not in self.visited_urls
                    and len(self.visited_urls) < self.max_pages
                }
                
                if not current_urls:
                    logger.info(f"[CRAWL] All URLs at depth {depth} already visited")
                    break
                
                logger.info(
                    f"[CRAWL] Depth {depth}: Fetching {len(current_urls)} URLs "
                    f"({len(self.visited_urls)}/{self.max_pages} visited)"
                )
                
                if progress_callback:
                    progress_callback(f"Crawling depth {depth}: {len(current_urls)} URLs")
                
                # Fetch all URLs at this depth in parallel
                contents = await fetcher.fetch_urls_batch(
                    list(current_urls),
                    progress_callback=progress_callback,
                )
                
                # Extract links from fetched content
                next_depth_urls = set()
                for url, content in contents.items():
                    if content is None:
                        continue
                    
                    self.visited_urls.add(url)
                    
                    # Extract links
                    extracted = self._extract_links(content, url)
                    for link in extracted:
                        norm_link = self._normalize_url(link)
                        if (
                            norm_link not in self.visited_urls
                            and norm_link not in self.discovered_urls
                            and self._is_same_host(norm_link)
                        ):
                            next_depth_urls.add(norm_link)
                            self.discovered_urls.add(norm_link)
                
                if next_depth_urls:
                    urls_at_depth[depth + 1] = next_depth_urls
        
        logger.info(
            f"[CRAWL] Complete: discovered={len(self.discovered_urls)}, "
            f"visited={len(self.visited_urls)}, elapsed={self.crawl_stats.elapsed_time:.2f}s"
        )
        
        return {
            'discovered_urls': list(self.discovered_urls),
            'visited_urls': list(self.visited_urls),
            'count': len(self.discovered_urls),
            'elapsed_time': self.crawl_stats.elapsed_time,
        }
    
    @staticmethod
    def _extract_links(html: str, source_url: str) -> List[str]:
        """Extract all links from HTML content."""
        import re
        
        links = []
        
        # Extract <a href> links
        for match in re.finditer(r'<a\s+[^>]*?href=["\'](.*?)["\']', html, re.IGNORECASE):
            href = match.group(1)
            full_url = urljoin(source_url, href)
            links.append(full_url)
        
        # Extract <script src>
        for match in re.finditer(r'<script\s+[^>]*?src=["\'](.*?)["\']', html, re.IGNORECASE):
            src = match.group(1)
            full_url = urljoin(source_url, src)
            links.append(full_url)
        
        return links


async def crawl_website_parallel(
    base_url: str,
    max_workers: int = 10,
    max_depth: int = 3,
    max_pages: int = 100,
    progress_callback: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """
    Convenience function for parallel website crawling.
    
    Args:
        base_url: Starting URL
        max_workers: Concurrent fetch workers
        max_depth: Maximum crawl depth
        max_pages: Maximum pages to crawl
        progress_callback: Optional progress callback
        
    Returns:
        Crawl results
    """
    crawler = AsyncParallelCrawler(
        base_url=base_url,
        max_workers=max_workers,
        max_depth=max_depth,
        max_pages=max_pages,
    )
    
    return await crawler.crawl(progress_callback=progress_callback)


# Example usage / testing
if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    async def main():
        """Example: crawl a website."""
        def progress(msg: str):
            print(f"[PROGRESS] {msg}")
        
        result = await crawl_website_parallel(
            base_url="http://example.com",
            max_workers=10,
            max_depth=2,
            max_pages=50,
            progress_callback=progress,
        )
        
        print(f"\nCrawl Results:")
        print(f"  Discovered URLs: {result['count']}")
        print(f"  Elapsed Time: {result['elapsed_time']:.2f}s")
        print(f"  URLs per second: {result['count'] / result['elapsed_time']:.2f}")
    
    # Run
    asyncio.run(main())
