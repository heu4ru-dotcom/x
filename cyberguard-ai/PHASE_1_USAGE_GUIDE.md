# استخدام التحسينات الجديدة - Phase 1

## 🚀 البدء السريع

### 1. استخدام KV Cache في الوكلاء

```python
from core.latent_mas import LatentAgent
import torch

# إنشاء وكيل مع KV Cache
agent = LatentAgent(
    name="scanner",
    role="Security Scanner",
    model_loader=model_loader,
    latent_steps=40
)

# تخزين مخرجات الطبقات
key = torch.randn(2, 10, 64)
value = torch.randn(2, 10, 64)
agent.cache_layer_output(layer_id=0, key=key, value=value)

# استرجاع البيانات المخزنة
retrieved = agent.retrieve_layer_cache(layer_id=0)

# الحصول على إحصائيات الأداء
stats = agent.get_cache_stats()
print(f"Cache hits: {stats['hits']}, Hit rate: {stats['hit_rate']:.1%}")
```

---

### 2. استخدام SmartCache

```python
from core.cache_manager import get_cache_manager

# الحصول على Cache Manager العام
mgr = get_cache_manager()

# استخدام Discovery Cache
cache = mgr.discovery_cache
cache.put("target_1", {"urls": ["url1", "url2"]}, ttl=3600)
result = cache.get("target_1")

# استخدام Tool Cache
tool_cache = mgr.tool_cache
tool_cache.put("nmap_192.168.1.1", {"ports": [22, 80, 443]}, ttl=1800)

# الحصول على إحصائيات جميع الـ Caches
all_stats = mgr.get_all_stats()
```

---

### 3. الفحص المتوازي (Async Crawling)

#### الطريقة الأولى: استخدام AsyncParallelCrawler مباشرة

```python
import asyncio
from core.async_discovery import crawl_website_parallel

async def main():
    result = await crawl_website_parallel(
        base_url="https://example.com",
        max_workers=10,
        max_depth=3,
        max_pages=100,
        progress_callback=lambda msg: print(f"[CRAWL] {msg}")
    )
    
    print(f"Discovered: {result['count']} URLs")
    print(f"Elapsed: {result['elapsed_time']:.2f}s")

# تشغيل
asyncio.run(main())
```

#### الطريقة الثانية: استخدام RouteDiscoveryAgent مع Async

```python
from core.discovery import RouteDiscoveryAgent
from core.config import Config

# إنشاء agent مع تفعيل الـ async
agent = RouteDiscoveryAgent(
    config=config,
    enable_async=True,          # تفعيل الـ async
    max_async_workers=10,       # عدد العمال المتزامنين
    enable_cache=True,          # تفعيل التخزين المؤقت
)

# تشغيل الاكتشاف (سيستخدم async تلقائياً)
def progress_callback(msg):
    print(f"[PROGRESS] {msg}")

result = agent.discover(
    target_url="https://example.com",
    progress_callback=progress_callback
)

print(f"URLs: {result['urls_count']}")
print(f"Forms: {result['forms_count']}")
print(f"Parameters: {result['params_count']}")
```

---

### 4. جلب عدة URLs بالتوازي

```python
import asyncio
from core.async_discovery import AsyncURLFetcher

async def main():
    urls = [
        "https://example.com/page1",
        "https://example.com/page2",
        "https://example.com/page3",
        "https://example.com/page4",
        "https://example.com/page5",
    ]
    
    async with AsyncURLFetcher(
        max_workers=5,
        timeout=10,
        max_retries=2,
        rate_limit=0.1,  # تأخير 100ms بين الطلبات
    ) as fetcher:
        contents = await fetcher.fetch_urls_batch(
            urls,
            progress_callback=lambda msg: print(f"[FETCH] {msg}")
        )
        
        for url, content in contents.items():
            if content:
                print(f"✓ {url}: {len(content)} bytes")
            else:
                print(f"✗ {url}: Failed")
        
        # إحصائيات
        stats = fetcher.get_stats()
        print(f"\nStatistics:")
        print(f"  Success rate: {stats['success_rate']:.1f}%")
        print(f"  Elapsed: {stats['elapsed_time']:.2f}s")
        print(f"  Throughput: {stats['total_urls']/stats['elapsed_time']:.1f} URLs/sec")

asyncio.run(main())
```

---

## ⚙️ التخصيص والإعدادات

### KV Cache

```python
from core.cache_manager import LatentKVCache

# إنشاء KV Cache مخصص
cache = LatentKVCache(max_size_mb=1000)  # 1GB الحد الأقصى

# تخزين
cache.cache_layer_output(0, key, value)

# الحصول على الإحصائيات
stats = cache.get_stats()
# {
#     'hits': 42,
#     'misses': 8,
#     'hit_rate': 0.84,
#     'evictions': 5,
#     'current_size_mb': 234.5,
#     'layers_cached': 12
# }
```

### SmartCache

```python
from core.cache_manager import SmartCache

# إنشاء cache مخصص
cache = SmartCache(
    max_entries=1000,    # الحد الأقصى للعناصر
    default_ttl=3600,    # الـ TTL الافتراضي (ثانية)
)

# إضافة مع TTL مخصص
cache.put("key", value, ttl=7200)  # 2 ساعة

# الحصول على الإحصائيات
stats = cache.get_stats()
# {
#     'gets': 150,
#     'puts': 50,
#     'hits': 142,
#     'misses': 8,
#     'evictions': 2,
#     'hit_rate': 0.946,
#     'current_entries': 48,
#     'capacity': 1000
# }
```

### AsyncURLFetcher

```python
async with AsyncURLFetcher(
    max_workers=20,      # عدد الطلبات المتزامنة
    timeout=15,          # timeout للطلب (ثانية)
    max_retries=3,       # عدد المحاولات
    rate_limit=0.05,     # تأخير بين الطلبات (ثانية)
) as fetcher:
    results = await fetcher.fetch_urls_batch(urls)
```

---

## 📊 المراقبة والإحصائيات

### الحصول على إحصائيات شاملة

```python
from core.cache_manager import get_cache_manager

mgr = get_cache_manager()
all_stats = mgr.get_all_stats()

print("=== Cache Statistics ===")
for cache_name, stats in all_stats.items():
    print(f"\n{cache_name}:")
    for key, value in stats.items():
        print(f"  {key}: {value}")
```

### تتبع الأداء

```python
import time
from core.cache_manager import SmartCache

cache = SmartCache(max_entries=100)

# قياس الأداء
start = time.time()
for i in range(1000):
    url = f"http://example.com/page{i % 50}"
    
    # محاولة الحصول من الـ cache
    result = cache.get(url)
    if result is None:
        # في حالة عدم وجود النتيجة، حفظها
        result = f"data_{i}"
        cache.put(url, result)

elapsed = time.time() - start
stats = cache.get_stats()

print(f"Ops/sec: {1000/elapsed:.0f}")
print(f"Hit rate: {stats['hit_rate']:.1%}")
print(f"Memory entries: {stats['current_entries']}")
```

---

## 🧪 الاختبار

### تشغيل اختبارات المرحلة 1

```bash
cd cyberguard-ai
python tests/test_phase1_improvements.py
```

### اختبار مخصص

```python
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_phase1_improvements import (
    test_latent_kv_cache,
    test_smart_cache,
    test_discovery_with_async_and_cache
)

# تشغيل اختبارات محددة
test_latent_kv_cache()
test_smart_cache()
test_discovery_with_async_and_cache()
```

---

## ⚠️ ملاحظات مهمة

### 1. Thread Safety
SmartCache و LatentKVCache آمنة للاستخدام من threads متعددة، لكن القراءة والكتابة الفورية قد تتطلب locking خارجي للعمليات المعقدة.

### 2. Memory Management
- KV Cache حد أقصى 500MB افتراضي (قابل للتغيير)
- SmartCache حد أقصى 1000 عنصر افتراضي
- عند الامتلاء، يتم إزالة أقدم العناصر (LRU)

### 3. Async Errors
إذا فشل الـ async discovery، يحدث fallback تلقائي للـ sync crawling.

### 4. Network Considerations
- معدل النقل المحكم (rate limit) يجب تعديله حسب الخادم المستهدف
- الـ timeout الافتراضي 10 ثواني، قد يحتاج تزيادة للمواقع البطيئة

---

## 📚 المراجع

- [تقرير إكمال المرحلة 1](./PHASE_1_COMPLETION_REPORT.md)
- [اختبارات المرحلة 1](./tests/test_phase1_improvements.py)
- [كود Cache Manager](./core/cache_manager.py)
- [كود Async Discovery](./core/async_discovery.py)

---

**آخر تحديث**: 26 فبراير 2026
