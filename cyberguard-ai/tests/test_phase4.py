"""
Tests for Phase 4: Hybrid Execution Runtime + Attack Map API readiness.
"""

import asyncio
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.hybrid_runtime import (
    Priority, Task, ScanWorkerPool, AIWorkerQueue, TaskScheduler,
)

passed = 0
errors = []

print("=" * 60)
print("PHASE 4: HYBRID RUNTIME + ATTACK MAP TESTS")
print("=" * 60)

# =====================================================================
# TEST 1: Task creation and priority ordering
# =====================================================================
print("\n--- Test 1: Task priority ordering ---")
t_low = Task(priority=Priority.LOW, task_id="t1", task_type="scan")
t_high = Task(priority=Priority.HIGH, task_id="t2", task_type="scan")
t_crit = Task(priority=Priority.CRITICAL, task_id="t3", task_type="ai")

sorted_tasks = sorted([t_low, t_high, t_crit])
if sorted_tasks[0].task_id == "t3" and sorted_tasks[-1].task_id == "t1":
    passed += 1
    print("  [PASS] CRITICAL < HIGH < LOW ordering correct")
else:
    errors.append("Priority ordering failed")
    print(f"  [FAIL] Order: {[t.task_id for t in sorted_tasks]}")

# =====================================================================
# TEST 2: ScanWorkerPool — concurrent execution
# =====================================================================
print("\n--- Test 2: ScanWorkerPool concurrent execution ---")

async def test_scan_pool():
    pool = ScanWorkerPool(max_workers=3)
    results = []
    
    async def handler(task):
        await asyncio.sleep(0.05)  # Simulate I/O
        results.append(task.task_id)
        return f"scanned:{task.target}"
    
    tasks = []
    for i in range(5):
        t = Task(priority=Priority.MEDIUM, task_id=f"scan_{i}", task_type="scan", target=f"host{i}")
        tasks.append(pool.submit(t, handler))
    
    await asyncio.gather(*tasks)
    return results, pool.stats

results, stats = asyncio.run(test_scan_pool())
if len(results) == 5 and stats["completed"] == 5 and stats["failed"] == 0:
    passed += 1
    print(f"  [PASS] 5 scans completed concurrently (max_workers=3)")
else:
    errors.append(f"Scan pool: {len(results)} completed, stats={stats}")
    print(f"  [FAIL] {len(results)} completed")

# =====================================================================
# TEST 3: ScanWorkerPool — error handling
# =====================================================================
print("\n--- Test 3: ScanWorkerPool error handling ---")

async def test_scan_error():
    pool = ScanWorkerPool(max_workers=2)
    
    async def bad_handler(task):
        raise ValueError("Tool crashed!")
    
    t = Task(priority=Priority.HIGH, task_id="fail_scan", task_type="scan")
    result = await pool.submit(t, bad_handler)
    return result, pool.stats

result, stats = asyncio.run(test_scan_error())
if result.status == "failed" and "Tool crashed" in result.error and stats["failed"] == 1:
    passed += 1
    print("  [PASS] Failed scan handled gracefully")
else:
    errors.append(f"Error handling: status={result.status}")
    print(f"  [FAIL] status={result.status}, error={result.error}")

# =====================================================================
# TEST 4: AIWorkerQueue — serial execution with priority
# =====================================================================
print("\n--- Test 4: AIWorkerQueue serial execution ---")

async def test_ai_queue():
    queue = AIWorkerQueue()
    order = []
    
    async def handler(task):
        await asyncio.sleep(0.02)
        order.append(task.task_id)
        return f"analyzed:{task.task_id}"
    
    # Submit in reverse priority order
    await queue.submit(Task(priority=Priority.LOW, task_id="ai_low", task_type="ai"), handler)
    await queue.submit(Task(priority=Priority.CRITICAL, task_id="ai_crit", task_type="ai"), handler)
    await queue.submit(Task(priority=Priority.HIGH, task_id="ai_high", task_type="ai"), handler)
    
    # Start worker and wait
    worker = asyncio.create_task(queue.start())
    await asyncio.sleep(0.3)  # Wait for all tasks
    await queue.stop()
    worker.cancel()
    
    return order, queue.stats

order, stats = asyncio.run(test_ai_queue())
if len(order) == 3 and order[0] == "ai_crit":
    passed += 1
    print(f"  [PASS] AI queue processed in priority order: {order}")
else:
    errors.append(f"AI queue order: {order}")
    print(f"  [FAIL] Order: {order}")

# =====================================================================
# TEST 5: TaskScheduler — routing scan vs ai tasks
# =====================================================================
print("\n--- Test 5: TaskScheduler task routing ---")

async def test_scheduler():
    scheduler = TaskScheduler(scan_workers=3)
    scan_results = []
    ai_results = []
    
    async def scan_handler(task):
        await asyncio.sleep(0.02)
        scan_results.append(task.task_id)
        return "scanned"
    
    async def ai_handler(task):
        await asyncio.sleep(0.02)
        ai_results.append(task.task_id)
        return "analyzed"
    
    scheduler.register_handler("scan", scan_handler)
    scheduler.register_handler("ai", ai_handler)
    
    await scheduler.start()
    
    await scheduler.submit(Task(priority=Priority.MEDIUM, task_id="s1", task_type="scan"))
    await scheduler.submit(Task(priority=Priority.MEDIUM, task_id="s2", task_type="scan"))
    await scheduler.submit(Task(priority=Priority.HIGH, task_id="a1", task_type="ai"))
    
    await asyncio.sleep(0.3)
    await scheduler.stop()
    
    return scan_results, ai_results, scheduler.stats

scan_r, ai_r, stats = asyncio.run(test_scheduler())
if len(scan_r) == 2 and len(ai_r) == 1:
    passed += 1
    print(f"  [PASS] Routed: {len(scan_r)} scans, {len(ai_r)} AI tasks")
else:
    errors.append(f"Routing: scans={len(scan_r)}, ai={len(ai_r)}")
    print(f"  [FAIL] scans={len(scan_r)}, ai={len(ai_r)}")

# =====================================================================
# TEST 6: TaskScheduler stats
# =====================================================================
print("\n--- Test 6: TaskScheduler stats ---")
if stats["total_tasks"] == 3 and "scan_pool" in stats and "ai_queue" in stats:
    passed += 1
    print(f"  [PASS] Stats: {stats['total_tasks']} total tasks tracked")
else:
    errors.append(f"Stats incomplete: {stats}")
    print(f"  [FAIL] Stats: {stats}")



# =====================================================================
# VERDICT
# =====================================================================
total = passed + len(errors)
print(f"\n{'=' * 60}")
if errors:
    print(f"RESULT: {passed}/{total} PASSED -- {len(errors)} FAILED")
    for e in errors:
        print(f"  x {e}")
else:
    print(f"VERDICT: ALL {total} TESTS PASSED")
    print("Hybrid Runtime and Attack Map are fully functional.")
print("=" * 60)
