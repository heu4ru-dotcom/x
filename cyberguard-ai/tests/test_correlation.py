"""
Tests for Cross-Tool Correlation Engine + Semantic Adapter.
Verifies attack graph construction and LLM fallback parsing.
"""

import json
import os
import sys
import tempfile

# Ensure project root is on sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.observations import ObservationType, create_observation
from core.correlation import CorrelationEngine, AttackGraph

passed = 0
errors = []

# =====================================================================
# Helper: Build test observations
# =====================================================================

def _make_obs(obs_type, subject, key, value, file_path="raw_outputs/test.txt",
              line=1, target=None, port=None, meta=None):
    """Shorthand for creating test observations with optional target and port."""
    m = meta or {}
    if port:
        m["port"] = port
    return create_observation(
        obs_type=obs_type, subject=subject, key=key, value=value,
        file_path=file_path, line_start=line, line_end=line,
        target_host=target, meta=m
    )


print("=" * 60)
print("CORRELATION ENGINE & SEMANTIC ADAPTER TESTS")
print("=" * 60)

# =====================================================================
# TEST 1: R1 — PORT_OPEN leads_to HTTP_STATUS (same target+port)
# =====================================================================
print("\n--- Test 1: R1 — PORT_OPEN leads_to HTTP_STATUS ---")

obs_port = _make_obs(ObservationType.PORT_OPEN, "port:80", "port_status", "open",
                     file_path="raw_outputs/nmap_0.txt", target="testphp.vulnweb.com", port=80)
obs_http = _make_obs(ObservationType.HTTP_STATUS, "http_response", "status_code", "200",
                     file_path="raw_outputs/curl_0.txt", target="testphp.vulnweb.com", port=80)

engine = CorrelationEngine()
graph = engine.correlate([obs_port, obs_http], target="testphp.vulnweb.com")

r1_edges = [e for e in graph.edges if e.rule == "R1"]
if len(r1_edges) == 1 and r1_edges[0].relation == "leads_to":
    passed += 1
    print("  [PASS] PORT_OPEN(80) --leads_to--> HTTP_STATUS(200)")
else:
    errors.append(f"R1 failed: {len(r1_edges)} edges")
    print(f"  [FAIL] R1: expected 1 edge, got {len(r1_edges)}")

# =====================================================================
# TEST 2: R2 — HTTP_STATUS exploits VULNERABLE_PARAMETER (same target)
# =====================================================================
print("\n--- Test 2: R2 — HTTP_STATUS exploits VULNERABLE_PARAMETER ---")

obs_vuln = _make_obs(ObservationType.VULNERABLE_PARAMETER, "sqlmap_scan", "parameter", "id",
                     file_path="raw_outputs/sqlmap_0.txt", target="testphp.vulnweb.com")

graph2 = engine.correlate([obs_http, obs_vuln], target="testphp.vulnweb.com")
r2_edges = [e for e in graph2.edges if e.rule == "R2"]
if len(r2_edges) == 1 and r2_edges[0].relation == "exploits":
    passed += 1
    print("  [PASS] HTTP_STATUS(200) --exploits--> VULNERABLE_PARAMETER(id)")
else:
    errors.append(f"R2 failed: {len(r2_edges)} edges")
    print(f"  [FAIL] R2: expected 1 edge, got {len(r2_edges)}")

# =====================================================================
# TEST 3: R3 — VULNERABLE_PARAMETER confirms DBMS_FINGERPRINT (same file)
# =====================================================================
print("\n--- Test 3: R3 — VULNERABLE_PARAMETER confirms DBMS_FINGERPRINT ---")

obs_dbms = _make_obs(ObservationType.DBMS_FINGERPRINT, "sqlmap_scan", "dbms", "MySQL",
                     file_path="raw_outputs/sqlmap_0.txt", target="testphp.vulnweb.com")

graph3 = engine.correlate([obs_vuln, obs_dbms], target="testphp.vulnweb.com")
r3_edges = [e for e in graph3.edges if e.rule == "R3"]
if len(r3_edges) == 1 and r3_edges[0].relation == "confirms":
    passed += 1
    print("  [PASS] VULNERABLE_PARAMETER(id) --confirms--> DBMS_FINGERPRINT(MySQL)")
else:
    errors.append(f"R3 failed: {len(r3_edges)} edges")
    print(f"  [FAIL] R3: expected 1 edge, got {len(r3_edges)}")

# =====================================================================
# TEST 4: Isolation — Different targets should NOT correlate
# =====================================================================
print("\n--- Test 4: Isolation — Different targets should NOT correlate ---")

obs_other = _make_obs(ObservationType.HTTP_STATUS, "http_response", "status_code", "200",
                      file_path="raw_outputs/curl_1.txt", target="other.com", port=80)

graph4 = engine.correlate([obs_port, obs_other], target="")
r1_cross = [e for e in graph4.edges if e.rule == "R1"]
if len(r1_cross) == 0:
    passed += 1
    print("  [PASS] Different targets correctly isolated (no edges)")
else:
    errors.append(f"Isolation failed: {len(r1_cross)} cross-edges")
    print(f"  [FAIL] Got {len(r1_cross)} cross-target edges")

# =====================================================================
# TEST 5: Full Attack Path (PORT_OPEN -> HTTP -> VULN -> DBMS)
# =====================================================================
print("\n--- Test 5: Full Attack Path ---")

all_obs = [obs_port, obs_http, obs_vuln, obs_dbms]
graph5 = engine.correlate(all_obs, target="testphp.vulnweb.com")

paths = graph5.get_paths()
if len(paths) > 0 and any(len(p) >= 3 for p in paths):
    passed += 1
    longest = max(paths, key=len)
    print(f"  [PASS] Found attack path with {len(longest)} steps")
else:
    errors.append(f"Full path failed: {len(paths)} paths, max_len={max(len(p) for p in paths) if paths else 0}")
    print(f"  [FAIL] No multi-step path found")

# =====================================================================
# TEST 6: Export to JSON
# =====================================================================
print("\n--- Test 6: Export to JSON ---")

with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as tf:
    export_path = tf.name

try:
    graph5.export(export_path)
    with open(export_path, "r") as f:
        data = json.load(f)
    
    has_nodes = "nodes" in data and len(data["nodes"]) == 4
    has_edges = "edges" in data and len(data["edges"]) >= 3
    has_stats = "stats" in data
    
    if has_nodes and has_edges and has_stats:
        passed += 1
        print(f"  [PASS] Exported {data['stats']['total_nodes']} nodes, {data['stats']['total_edges']} edges")
    else:
        errors.append(f"Export validation failed")
        print(f"  [FAIL] Export missing data")
finally:
    os.unlink(export_path)

# =====================================================================
# TEST 7: target_host in observations
# =====================================================================
print("\n--- Test 7: target_host propagation ---")

obs_with_target = create_observation(
    ObservationType.PORT_OPEN, "port:443", "port_status", "open",
    file_path="raw_outputs/nmap_0.txt", line_start=5, line_end=5,
    target_host="secure.example.com"
)

if obs_with_target and obs_with_target.get("meta", {}).get("target") == "secure.example.com":
    passed += 1
    print("  [PASS] target_host stored in meta.target")
else:
    errors.append("target_host not propagated")
    print("  [FAIL] target_host not in meta")

# =====================================================================
# TEST 8: SemanticAdapter — _parse_llm_response
# =====================================================================
print("\n--- Test 8: SemanticAdapter — JSON parsing ---")

from core.tool_adapters.semantic_adapter import SemanticAdapter
adapter = SemanticAdapter()

mock_llm_response = json.dumps([
    {"type": "PORT_OPEN", "subject": "port:22", "key": "port_status", "value": "open", "line_number": 3},
    {"type": "SERVICE_BANNER", "subject": "port:22", "key": "banner", "value": "OpenSSH 8.2", "line_number": 3},
    {"type": "FAKE_TYPE", "subject": "x", "key": "x", "value": "x", "line_number": 1}
])

results = adapter._parse_llm_response(mock_llm_response, "raw_outputs/test.txt", "10.0.0.1")

if len(results) == 2:  # FAKE_TYPE should be filtered
    types = {r["observation_type"] for r in results}
    if "PORT_OPEN" in types and "SERVICE_BANNER" in types:
        passed += 1
        print("  [PASS] Parsed 2 valid observations, filtered 1 invalid type")
    else:
        errors.append(f"Wrong types: {types}")
        print(f"  [FAIL] Got types: {types}")
else:
    errors.append(f"Expected 2 obs, got {len(results)}")
    print(f"  [FAIL] Expected 2 observations, got {len(results)}")

# =====================================================================
# TEST 9: SemanticAdapter — Markdown fence handling
# =====================================================================
print("\n--- Test 9: SemanticAdapter — Markdown fence handling ---")

fenced_response = '```json\n[{"type": "HTTP_STATUS", "subject": "http", "key": "status", "value": "200", "line_number": 1}]\n```'
results2 = adapter._parse_llm_response(fenced_response, "raw_outputs/test.txt", "")

if len(results2) == 1 and results2[0]["observation_type"] == "HTTP_STATUS":
    passed += 1
    print("  [PASS] Correctly parsed JSON from markdown fences")
else:
    errors.append(f"Fence parsing failed: {len(results2)}")
    print(f"  [FAIL] Got {len(results2)} from fenced response")

# =====================================================================
# TEST 10: get_adapter fallback
# =====================================================================
print("\n--- Test 10: get_adapter fallback to SemanticAdapter ---")

from core.tools import get_adapter
nmap_adapter = get_adapter("nmap")
unknown_adapter = get_adapter("gobuster")

if type(nmap_adapter).__name__ != "SemanticAdapter" and type(unknown_adapter).__name__ == "SemanticAdapter":
    passed += 1
    print("  [PASS] nmap -> NmapAdapter, gobuster -> SemanticAdapter (fallback)")
else:
    errors.append(f"Fallback wrong: nmap={type(nmap_adapter).__name__}, gobuster={type(unknown_adapter).__name__}")
    print(f"  [FAIL] nmap={type(nmap_adapter).__name__}, gobuster={type(unknown_adapter).__name__}")


# =====================================================================
# VERDICT
# =====================================================================
total = passed + len(errors)
print(f"\n{'=' * 60}")
if errors:
    print(f"RESULT: {passed}/{total} PASSED — {len(errors)} FAILED")
    for e in errors:
        print(f"  ✗ {e}")
else:
    print(f"VERDICT: ALL {total} TESTS PASSED")
    print("Correlation Engine and Semantic Adapter are fully functional.")
print("=" * 60)
