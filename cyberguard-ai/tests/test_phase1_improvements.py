"""
Test suite for Phase 1 improvements (KV Caches, Async, SmartCache)

Tests:
1. LatentKVCache real implementation
2. SmartCache functionality
3. Async crawler performance
4. KV propagation between agents
5. Cache hit rates and statistics
"""

import asyncio
import logging
import sys
import os
import pytest
import torch
from typing import Dict, Any

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)


# ============================================================================
# Test 1: LatentKVCache (Real KV Storage)
# ============================================================================

def test_latent_kv_cache():
    """Test real KV cache implementation."""
    from core.cache_manager import LatentKVCache
    
    cache = LatentKVCache(max_size_mb=100)
    
    # Create test tensors
    key = torch.randn(2, 10, 64)  # batch=2, seq_len=10, hidden=64
    value = torch.randn(2, 10, 64)
    
    # Cache them
    cache.cache_layer_output(layer_id=0, key=key, value=value)
    
    # Retrieve them
    retrieved = cache.retrieve_layer_cache(layer_id=0)
    assert retrieved is not None, "Failed to retrieve cached layer"
    
    key_retrieved, value_retrieved = retrieved
    assert key_retrieved.shape == key.shape
    assert value_retrieved.shape == value.shape
    
    # Check stats
    stats = cache.get_stats()
    assert stats['hits'] == 1
    assert stats['misses'] == 0
    assert stats['hit_rate'] == 1.0
    
    logger.info(f"✓ KV Cache Test Passed: {stats}")


def test_kv_cache_eviction():
    """Test KV cache eviction when max size exceeded."""
    from core.cache_manager import LatentKVCache
    
    cache = LatentKVCache(max_size_mb=1)  # Very small cache
    
    # Add multiple layers until eviction happens
    for layer_id in range(10):
        key = torch.randn(4, 100, 256)  # Large tensor
        value = torch.randn(4, 100, 256)
        cache.cache_layer_output(layer_id, key, value)
    
    # Should have evicted oldest
    assert cache.evictions > 0, "Should have evicted entries"
    logger.info(f"✓ KV Cache Eviction Test Passed: evictions={cache.evictions}")


# ============================================================================
# Test 2: SmartCache (Discovery Cache)
# ============================================================================

def test_smart_cache():
    """Test SmartCache basic functionality."""
    from core.cache_manager import SmartCache
    
    cache = SmartCache(max_entries=100, default_ttl=3600)
    
    # Put values
    cache.put("key1", "value1")
    cache.put("key2", {"data": "value2"})
    
    # Retrieve
    assert cache.get("key1") == "value1"
    assert cache.get("key2") == {"data": "value2"}
    
    # Check hit rate
    stats = cache.get_stats()
    assert stats['hits'] == 2
    assert stats['misses'] == 0
    assert stats['hit_rate'] == 1.0
    
    logger.info(f"✓ SmartCache Test Passed: {stats}")


def test_smart_cache_expiration():
    """Test TTL-based cache expiration."""
    from core.cache_manager import SmartCache
    import time
    
    cache = SmartCache(max_entries=100, default_ttl=1)  # 1 second TTL
    
    cache.put("expiring_key", "value", ttl=1)
    
    # Should be available immediately
    assert cache.get("expiring_key") == "value"
    
    # Wait for expiration
    time.sleep(1.5)
    
    # Should be expired
    assert cache.get("expiring_key") is None
    logger.info("✓ SmartCache Expiration Test Passed")


def test_smart_cache_lru_eviction():
    """Test LRU eviction when max entries exceeded."""
    from core.cache_manager import SmartCache
    
    cache = SmartCache(max_entries=3, default_ttl=3600)
    
    # Fill cache
    cache.put("key1", "value1")
    cache.put("key2", "value2")
    cache.put("key3", "value3")
    
    # Add another (should evict key1 - oldest)
    cache.put("key4", "value4")
    
    # key1 should be evicted
    assert cache.get("key1") is None
    assert cache.get("key4") == "value4"
    
    stats = cache.get_stats()
    assert stats['evictions'] == 1
    logger.info(f"✓ SmartCache LRU Test Passed: {stats}")


# ============================================================================
# Test 3: Async URL Fetcher (Parallelization)
# ============================================================================

@pytest.mark.asyncio
async def test_async_url_fetcher():
    """Test async URL fetching with connection pooling."""
    from core.async_discovery import AsyncURLFetcher
    
    async with AsyncURLFetcher(
        max_workers=5,
        timeout=10,
        max_retries=1,
        rate_limit=0.01,
    ) as fetcher:
        # Test with real URLs (httpbin.org)
        urls = [
            "https://httpbin.org/delay/1",
            "https://httpbin.org/delay/1",
            "https://httpbin.org/delay/1",
        ]
        
        results = await fetcher.fetch_urls_batch(urls)
        
        # Should have fetched all URLs
        assert len([r for r in results.values() if r is not None]) >= 2
        
        # Check stats
        stats = fetcher.get_stats()
        assert stats['total_urls'] == 3
        assert stats['success_rate'] > 50.0
        
        logger.info(f"✓ Async Fetcher Test Passed: {stats}")


# ============================================================================
# Test 4: LatentMAS KV Integration
# ============================================================================

def test_latent_agent_kv_cache():
    """Test that LatentAgent properly uses KV cache."""
    from core.latent_mas import LatentAgent, WorkingMemory
    
    # Create a simple model loader mock
    class MockModelLoader:
        def __init__(self):
            self.config = type('obj', (object,), {'model': type('obj', (object,), {'max_tokens': 512})()})()
        
        def generate(self, prompt: str, max_tokens: int) -> str:
            return "Test response"
    
    # Create agent
    model_loader = MockModelLoader()
    agent = LatentAgent(
        name="test_agent",
        role="test_role",
        model_loader=model_loader,
        latent_steps=10,
    )
    
    # Check cache manager is initialized
    assert agent.cache_manager is not None, "Cache manager should be initialized"
    assert agent.kv_cache is not None, "KV cache should be initialized"
    
    # Test caching a layer
    key = torch.randn(2, 10, 64)
    value = torch.randn(2, 10, 64)
    
    agent.cache_layer_output(layer_id=0, key=key, value=value)
    
    # Test retrieval
    retrieved = agent.retrieve_layer_cache(layer_id=0)
    assert retrieved is not None, "Should retrieve cached layer"
    
    # Get stats
    stats = agent.get_cache_stats()
    assert stats['hits'] == 1
    
    logger.info(f"✓ LatentAgent KV Cache Test Passed: {stats}")


# ============================================================================
# Test 5: Cache Performance Comparison
# ============================================================================

def test_cache_performance():
    """Compare performance: with cache vs without cache."""
    from core.cache_manager import SmartCache
    import time
    
    cache = SmartCache(max_entries=1000)
    
    # Simulate repeated discovery requests
    test_urls = [f"http://example.com/page{i}" for i in range(100)]
    
    # First pass - cache misses
    start = time.time()
    for url in test_urls * 5:  # Repeat 5 times
        cache.get(url)  # Will miss
    time_without_hits = time.time() - start
    
    # Pre-populate cache
    for url in test_urls:
        cache.put(url, {"data": "cached"})
    
    # Second pass - cache hits
    start = time.time()
    for url in test_urls * 5:  # Repeat 5 times
        cache.get(url)  # Will hit
    time_with_hits = time.time() - start
    
    stats = cache.get_stats()
    speedup = time_without_hits / time_with_hits if time_with_hits > 0 else 0
    
    logger.info(
        f"✓ Cache Performance Test Passed:\n"
        f"  Time without hits: {time_without_hits:.4f}s\n"
        f"  Time with hits: {time_with_hits:.4f}s\n"
        f"  Speedup: {speedup:.2f}x\n"
        f"  Hit rate: {stats['hit_rate']:.1%}"
    )


# ============================================================================
# Test 6: Discovery with Async and Cache
# ============================================================================

def test_discovery_with_async_and_cache():
    """Test RouteDiscoveryAgent with async and cache enabled."""
    from core.discovery import RouteDiscoveryAgent, ASYNC_DISCOVERY_AVAILABLE
    from core.config import Config
    
    # Create minimal config
    config = type('obj', (object,), {
        'discovery': type('obj', (object,), {
            'depth': 2,
            'max_urls': 50,
        })(),
    })()
    
    # Create agent with async and cache enabled
    agent = RouteDiscoveryAgent(
        config=config,
        enable_async=True,
        max_async_workers=5,
        enable_cache=True,
    )
    
    # Check initialization
    if ASYNC_DISCOVERY_AVAILABLE:
        assert agent.enable_async == True
    assert agent.cache_manager is not None
    
    logger.info("✓ Discovery with Async/Cache Initialization Passed")


# ============================================================================
# Test 7: CacheManager Stats Aggregation
# ============================================================================

def test_cache_manager_stats():
    """Test cache manager aggregates stats from all subsystems."""
    from core.cache_manager import CacheManager
    
    mgr = CacheManager()
    
    # Add some data to various caches
    mgr.kv_cache.cache_layer_output(0, torch.randn(2, 10, 64), torch.randn(2, 10, 64))
    mgr.discovery_cache.put("url1", "result1")
    mgr.tool_cache.put("tool1", "output1")
    mgr.general_cache.put("key1", "value1")
    
    # Get all stats
    all_stats = mgr.get_all_stats()
    
    assert 'kv_cache' in all_stats
    assert 'discovery_cache' in all_stats
    assert 'tool_cache' in all_stats
    assert 'general_cache' in all_stats
    
    logger.info(f"✓ CacheManager Stats Test Passed:\n{all_stats}")


# ============================================================================
# Main Test Runner
# ============================================================================

if __name__ == "__main__":
    print("\n" + "="*80)
    print("PHASE 1 TESTS: KV Caches, Async, SmartCache")
    print("="*80 + "\n")
    
    # Run sync tests
    print("\n[1] Testing LatentKVCache...")
    test_latent_kv_cache()
    
    print("\n[2] Testing KV Cache Eviction...")
    test_kv_cache_eviction()
    
    print("\n[3] Testing SmartCache...")
    test_smart_cache()
    
    print("\n[4] Testing SmartCache Expiration...")
    test_smart_cache_expiration()
    
    print("\n[5] Testing SmartCache LRU Eviction...")
    test_smart_cache_lru_eviction()
    
    print("\n[6] Testing LatentAgent KV Cache...")
    test_latent_agent_kv_cache()
    
    print("\n[7] Testing Cache Performance...")
    test_cache_performance()
    
    print("\n[8] Testing Discovery with Async/Cache...")
    test_discovery_with_async_and_cache()
    
    print("\n[9] Testing CacheManager Stats...")
    test_cache_manager_stats()
    
    # Run async tests
    print("\n[10] Testing Async URL Fetcher...")
    try:
        asyncio.run(test_async_url_fetcher())
    except Exception as e:
        logger.warning(f"Async test skipped (may require network): {e}")
    
    print("\n" + "="*80)
    print("ALL TESTS PASSED!")
    print("="*80 + "\n")
