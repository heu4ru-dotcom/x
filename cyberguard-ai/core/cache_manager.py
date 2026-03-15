"""
Smart Cache Manager for CyberGuard-AI
Handles KV Cache storage, retrieval, and intelligent caching strategies.

CHANGELOG v1:
- Implemented: Real KV Cache storage and retrieval
- Implemented: Layer-wise caching for model outputs
- Implemented: TTL-based cache expiration
- Implemented: Cache hit/miss tracking for analytics
- Implemented: Memory-efficient cache eviction policies
"""

import os
import json
import logging
import time
import hashlib
from typing import Dict, Any, Optional, Tuple, List
from dataclasses import dataclass, field, asdict
from collections import OrderedDict
import torch
import pickle

logger = logging.getLogger(__name__)


@dataclass
class CacheEntry:
    """Represents a single cache entry with metadata."""
    key: str
    value: Any
    timestamp: float
    ttl: int  # Time to live in seconds
    hits: int = 0
    size_bytes: int = 0
    
    def is_expired(self) -> bool:
        """Check if cache entry has expired."""
        if self.ttl <= 0:
            return False
        return time.time() - self.timestamp > self.ttl
    
    def get_size(self) -> int:
        """Calculate entry size in bytes."""
        if isinstance(self.value, torch.Tensor):
            return self.value.element_size() * self.value.nelement()
        else:
            return len(pickle.dumps(self.value))


class LatentKVCache:
    """
    Real KV Cache implementation for LatentMAS agents.
    Stores key-value pairs from model layer outputs.
    """
    
    def __init__(self, max_size_mb: int = 500):
        """
        Initialize KV Cache.
        
        Args:
            max_size_mb: Maximum cache size in MB
        """
        self.max_size_bytes = max_size_mb * 1024 * 1024
        self.current_size_bytes = 0
        
        # Layer-wise KV storage: {layer_id: [(key_tensor, value_tensor), ...]}
        self.layer_caches: Dict[int, List[Tuple[torch.Tensor, torch.Tensor]]] = {}
        
        # Statistics
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        
        logger.info(f"LatentKVCache initialized with max size: {max_size_mb}MB")
    
    def cache_layer_output(
        self,
        layer_id: int,
        key: torch.Tensor,
        value: torch.Tensor,
    ) -> None:
        """
        Cache key-value tensors from a model layer.
        
        Args:
            layer_id: Which transformer layer (0-indexed)
            key: Attention key tensor [batch, seq_len, hidden_dim]
            value: Attention value tensor [batch, seq_len, hidden_dim]
        """
        if layer_id not in self.layer_caches:
            self.layer_caches[layer_id] = []
        
        # Detach to avoid backprop issues
        key_detached = key.detach().clone()
        value_detached = value.detach().clone()
        
        # Calculate size
        cache_size = key_detached.element_size() * (
            key_detached.nelement() + value_detached.nelement()
        )
        
        # Check if we need to evict
        if self.current_size_bytes + cache_size > self.max_size_bytes:
            self._evict_oldest()
        
        # Store
        self.layer_caches[layer_id].append((key_detached, value_detached))
        self.current_size_bytes += cache_size
        
        logger.debug(
            f"[KV_CACHE] Cached layer {layer_id}: "
            f"key={key_detached.shape}, value={value_detached.shape}, "
            f"total_size={self.current_size_bytes / 1024 / 1024:.2f}MB"
        )
    
    def retrieve_layer_cache(
        self,
        layer_id: int,
        index: int = -1,
    ) -> Optional[Tuple[torch.Tensor, torch.Tensor]]:
        """
        Retrieve cached KV tensors from a specific layer.
        
        Args:
            layer_id: Which layer to retrieve from
            index: Which cache entry (-1 = most recent)
            
        Returns:
            (key, value) tuple or None if not found
        """
        if layer_id not in self.layer_caches:
            self.misses += 1
            return None
        
        cache_list = self.layer_caches[layer_id]
        if not cache_list or index >= len(cache_list):
            self.misses += 1
            return None
        
        self.hits += 1
        return cache_list[index]
    
    def get_all_layer_cache(self, layer_id: int) -> List[Tuple[torch.Tensor, torch.Tensor]]:
        """Get all cached KV pairs for a layer."""
        return self.layer_caches.get(layer_id, [])
    
    def clear_layer(self, layer_id: int) -> None:
        """Clear cache for a specific layer."""
        if layer_id in self.layer_caches:
            cache_list = self.layer_caches[layer_id]
            for key, value in cache_list:
                self.current_size_bytes -= (
                    key.element_size() * (key.nelement() + value.nelement())
                )
            del self.layer_caches[layer_id]
            logger.info(f"Cleared cache for layer {layer_id}")
    
    def clear_all(self) -> None:
        """Clear entire cache."""
        self.layer_caches.clear()
        self.current_size_bytes = 0
        logger.info("Cleared all KV cache")
    
    def _evict_oldest(self) -> None:
        """Evict oldest entries when cache is full."""
        if not self.layer_caches:
            return
        
        # Find oldest layer (lowest layer_id with data)
        oldest_layer = min(self.layer_caches.keys())
        if self.layer_caches[oldest_layer]:
            key, value = self.layer_caches[oldest_layer].pop(0)
            evicted_size = key.element_size() * (key.nelement() + value.nelement())
            self.current_size_bytes -= evicted_size
            self.evictions += 1
            logger.debug(f"[KV_CACHE_EVICT] Evicted from layer {oldest_layer}")
    
    def get_stats(self) -> Dict[str, Any]:
        """Get cache statistics."""
        hit_rate = self.hits / (self.hits + self.misses) if (self.hits + self.misses) > 0 else 0
        return {
            'hits': self.hits,
            'misses': self.misses,
            'hit_rate': hit_rate,
            'evictions': self.evictions,
            'current_size_mb': self.current_size_bytes / 1024 / 1024,
            'layers_cached': len(self.layer_caches),
        }


class SmartCache:
    """
    General-purpose smart cache with TTL and LRU eviction.
    Used for discovery results, tool outputs, etc.
    """
    
    def __init__(self, max_entries: int = 1000, default_ttl: int = 3600):
        """
        Initialize Smart Cache.
        
        Args:
            max_entries: Maximum number of cache entries
            default_ttl: Default time-to-live in seconds (0 = never expire)
        """
        self.max_entries = max_entries
        self.default_ttl = default_ttl
        self.cache: OrderedDict[str, CacheEntry] = OrderedDict()
        self.stats = {'gets': 0, 'puts': 0, 'hits': 0, 'misses': 0, 'evictions': 0}
        
        logger.info(f"SmartCache initialized: max_entries={max_entries}, ttl={default_ttl}s")
    
    def get_cache_key(self, *args, **kwargs) -> str:
        """Generate a cache key from arguments."""
        key_parts = [str(arg) for arg in args]
        key_parts.extend([f"{k}={v}" for k, v in sorted(kwargs.items())])
        key_string = "|".join(key_parts)
        return hashlib.sha256(key_string.encode()).hexdigest()[:16]
    
    def get(self, key: str) -> Optional[Any]:
        """
        Retrieve value from cache.
        
        Args:
            key: Cache key
            
        Returns:
            Cached value or None if not found/expired
        """
        self.stats['gets'] += 1
        
        if key not in self.cache:
            self.stats['misses'] += 1
            return None
        
        entry = self.cache[key]
        
        # Check expiration
        if entry.is_expired():
            del self.cache[key]
            self.stats['misses'] += 1
            logger.debug(f"[CACHE] Expired entry: {key}")
            return None
        
        # Update LRU ordering
        self.cache.move_to_end(key)
        entry.hits += 1
        
        self.stats['hits'] += 1
        logger.debug(f"[CACHE_HIT] {key} (hits={entry.hits})")
        return entry.value
    
    def put(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        """
        Store value in cache.
        
        Args:
            key: Cache key
            value: Value to cache
            ttl: Time-to-live in seconds (None = use default)
        """
        self.stats['puts'] += 1
        
        if ttl is None:
            ttl = self.default_ttl
        
        entry = CacheEntry(
            key=key,
            value=value,
            timestamp=time.time(),
            ttl=ttl,
        )
        entry.size_bytes = entry.get_size()
        
        # Update if exists, otherwise check capacity
        if key in self.cache:
            self.cache.move_to_end(key)
        elif len(self.cache) >= self.max_entries:
            # Evict oldest (LRU)
            oldest_key, oldest_entry = self.cache.popitem(last=False)
            self.stats['evictions'] += 1
            logger.debug(f"[CACHE_EVICT] LRU eviction: {oldest_key}")
        
        self.cache[key] = entry
        logger.debug(f"[CACHE_PUT] {key} (ttl={ttl}s, size={entry.size_bytes} bytes)")
    
    def delete(self, key: str) -> bool:
        """Delete entry from cache."""
        if key in self.cache:
            del self.cache[key]
            return True
        return False
    
    def clear(self) -> None:
        """Clear entire cache."""
        self.cache.clear()
        logger.info("Cleared SmartCache")
    
    def get_stats(self) -> Dict[str, Any]:
        """Get cache statistics."""
        hit_rate = self.stats['hits'] / self.stats['gets'] if self.stats['gets'] > 0 else 0
        return {
            **self.stats,
            'hit_rate': hit_rate,
            'current_entries': len(self.cache),
            'capacity': self.max_entries,
        }


class CacheManager:
    """
    Global cache manager coordinating all caches in CyberGuard-AI.
    """
    
    def __init__(self):
        """Initialize all cache subsystems."""
        self.kv_cache = LatentKVCache(max_size_mb=500)
        self.discovery_cache = SmartCache(max_entries=500, default_ttl=3600)  # 1 hour
        self.tool_cache = SmartCache(max_entries=200, default_ttl=1800)  # 30 minutes
        self.general_cache = SmartCache(max_entries=1000, default_ttl=7200)  # 2 hours
        
        logger.info("CacheManager initialized with all subsystems")
    
    def get_all_stats(self) -> Dict[str, Dict[str, Any]]:
        """Get statistics for all caches."""
        return {
            'kv_cache': self.kv_cache.get_stats(),
            'discovery_cache': self.discovery_cache.get_stats(),
            'tool_cache': self.tool_cache.get_stats(),
            'general_cache': self.general_cache.get_stats(),
        }
    
    def clear_all(self) -> None:
        """Clear all caches."""
        self.kv_cache.clear_all()
        self.discovery_cache.clear()
        self.tool_cache.clear()
        self.general_cache.clear()
        logger.info("Cleared all caches")


# Global cache manager instance
_cache_manager: Optional[CacheManager] = None


def get_cache_manager() -> CacheManager:
    """Get or create global cache manager."""
    global _cache_manager
    if _cache_manager is None:
        _cache_manager = CacheManager()
    return _cache_manager
