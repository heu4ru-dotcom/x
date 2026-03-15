"""
Deep structural integrity check for all modified files.
"""
import sys, os, json, re, ast

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

errors = []

# --- Check 1: curl_adapter.py class structure ---
print("=== Check 1: curl_adapter class integrity ===")
from core.tool_adapters.curl_adapter import CurlAdapter
adapter = CurlAdapter()
assert adapter.name == "curl", "name property broken"
assert hasattr(adapter, "parse"), "parse method missing"
assert hasattr(adapter, "prepare"), "prepare method missing"
assert hasattr(adapter, "supported_observation_types"), "supported_observation_types missing"
types = adapter.supported_observation_types()
assert "HTTP_STATUS" in types and "HTTP_HEADER" in types and "ROBOTS_ALLOW" in types, f"Missing obs types: {types}"
print("  curl_adapter: OK")

# --- Check 2: scanner.py exports ---
print("=== Check 2: scanner exports ===")
from agents.scanner import ScannerAgent, _sanitize_title, _strip_ansi
assert callable(_sanitize_title), "_sanitize_title not callable"
assert callable(_strip_ansi), "_strip_ansi not callable"
assert _sanitize_title("test") == "test"
print("  scanner: OK")

# --- Check 3: gates.py warnings ---
print("=== Check 3: gates.py warnings field ===")
from core.gates import gate_decision
import inspect
sig = inspect.signature(gate_decision)
print(f"  gate_decision params: {list(sig.parameters.keys())}")
# Test with mock data
result = gate_decision(1, {
    "http_status": 1, "http_headers": 0, "discovery_markers": 5,
    "confirmed": 0, "likely": 0, "total": 0,
    "ports": 1, "tls_cert": 0
}, {"ok": 0, "reject": 0})
assert "warnings" in result, "warnings key missing from gate_decision result"
assert "DEGRADED_HTTP_METADATA" in result["warnings"], f"Expected DEGRADED_HTTP_METADATA, got {result['warnings']}"
print(f"  gate_decision warnings: {result['warnings']}")
print("  gates: OK")

# --- Check 4: run_evidence_scan.py _write_scan_result signature ---
print("=== Check 4: run_evidence_scan _write_scan_result ===")
with open(os.path.join(os.path.dirname(__file__), "..", "scripts", "run_evidence_scan.py"), "r", encoding="utf-8") as f:
    tree = ast.parse(f.read())
found = False
for node in ast.walk(tree):
    if isinstance(node, ast.FunctionDef) and node.name == "_write_scan_result":
        args = [a.arg for a in node.args.args]
        assert "validated_count" in args, f"validated_count not in args: {args}"
        assert "gate_warnings" in args, f"gate_warnings not in args: {args}"
        print(f"  _write_scan_result params include: validated_count, gate_warnings")
        found = True
        break
assert found, "_write_scan_result function not found"
print("  run_evidence_scan: OK")

# --- Check 5: Secure Boot module loads ---
print("=== Check 5: Secure Boot module ===")
from core.trace import trace_ok
assert callable(trace_ok), "trace_ok not callable"
print("  trace module: OK (signature check only — re-sign after all changes)")

# --- Check 6: All adapter registration ---
print("=== Check 6: Tool adapter registry ===")
from core.tool_adapters.nmap_adapter import NmapAdapter
from core.tool_adapters.sqlmap_adapter import SqlmapAdapter
assert NmapAdapter().name == "nmap"
assert SqlmapAdapter().name == "sqlmap"
assert CurlAdapter().name == "curl"
print("  All 3 adapters: OK")

# --- Check 7: Validator functions ---
print("=== Check 7: Validator integrity ===")
from core.validator import load_raw_content, extract_quote_by_raw_ref, is_verbatim_substring, classify_confidence, verify_observation
assert callable(load_raw_content)
assert callable(verify_observation)
print("  validator: OK")

# --- Check 8: Refiner/Planner/Critic/Solver agents ---
print("=== Check 8: Agent factory functions ===")
from agents import create_planner, create_scanner, create_critic, create_refiner, create_solver
print("  All 5 agent factories importable: OK")

# --- Check 9: LatentMAS ---
print("=== Check 9: LatentMAS orchestrator ===")
from core.latent_mas import LatentMAS, LatentAgent, WorkingMemory
assert hasattr(LatentMAS, "sequential_collaboration")
wm = WorkingMemory(kv_caches=[], input_context="test", narrative="test", structured_findings=[], latent_steps=1)
assert bool(wm) == True, "WorkingMemory __bool__ broken"
print("  LatentMAS: OK")

print()
print("=" * 50)
print("ALL 9 STRUCTURAL CHECKS PASSED")
