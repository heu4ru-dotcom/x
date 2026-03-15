"""Comprehensive test suite for pipeline purity fixes."""
import json
import subprocess
import sys
import os

# Ensure we can import project modules
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PACK = "evidence_packs/evidence_pack_20260224_200825"
passed = 0
failed = 0

def test(name, condition, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}: {detail}")

# --- TEST 1: Binary read fix ---
print("\n=== TEST 1: Nmap line alignment (binary read fix) ===")
from core.validator import load_raw_content, extract_quote_by_raw_ref, is_verbatim_substring, verify_observation
raw = load_raw_content(PACK, "rt1_nmap_safe.txt")
lines = raw.split("\n")
test("Line 6 = port line", lines[5] == "80/tcp  open     http", f"got {repr(lines[5])}")

# --- TEST 2: PORT_OPEN observation verification ---
print("\n=== TEST 2: PORT_OPEN observation verification ===")
with open(f"{PACK}/observations.jsonl", "r") as f:
    for line in f:
        obs = json.loads(line)
        if obs.get("observation_type") == "PORT_OPEN":
            ok, q, err = verify_observation(PACK, obs)
            test("verify_observation ok", ok, f"err={err}")
            test("quote matches", q == "80/tcp  open     http", f"got {repr(q)}")
            break

# --- TEST 3: Nmap adapter normalization ---
print("\n=== TEST 3: Nmap adapter line normalization ===")
from core.tool_adapters.nmap_adapter import NmapAdapter
adapter = NmapAdapter()
with open(f"{PACK}/raw_outputs/rt1_nmap_safe.txt", "rb") as f:
    raw_stdout = f.read().decode("utf-8", errors="replace")
obs_list = adapter.parse(PACK, "rt1_nmap_safe.txt", raw_stdout)
port_obs = [o for o in obs_list if o.get("observation_type") == "PORT_OPEN"]
test("PORT_OPEN found", len(port_obs) > 0)
if port_obs:
    vtext = port_obs[0].get("meta", {}).get("verbatim_text", "")
    ls = port_obs[0].get("raw_ref", {}).get("locator", {}).get("line_start")
    test("no \\r in verbatim", "\r" not in vtext, f"got {repr(vtext)}")
    test("line_start = 6", ls == 6, f"got {ls}")

# --- TEST 4: Sqlmap ANSI stripping ---
print("\n=== TEST 4: Sqlmap ANSI stripping ===")
from core.tool_adapters.sqlmap_adapter import SqlmapAdapter
sql_adapter = SqlmapAdapter()
with open(f"{PACK}/raw_outputs/rt3_sqlmap_0.txt", "rb") as f:
    raw_sql = f.read().decode("utf-8", errors="replace")
sql_obs = sql_adapter.parse(PACK, "rt3_sqlmap_0.txt", raw_sql)
dbms_obs = [o for o in sql_obs if o.get("observation_type") == "DBMS_FINGERPRINT"]
test("DBMS_FINGERPRINT found", len(dbms_obs) > 0)
if dbms_obs:
    val = dbms_obs[0].get("value", "")
    test("no ANSI in DBMS value", "\x1b" not in val, f"got {repr(val)}")
    test("DBMS = MySQL", "MySQL" in val, f"got {repr(val)}")

# --- TEST 5: Secure Boot ---
print("\n=== TEST 5: Secure Boot ===")
from core.execution_signature import verify_integrity
result = verify_integrity()
test("Secure Boot verified", result[0], f"got {result}")

# --- TEST 6: Standalone validator ---
print("\n=== TEST 6: Standalone validator ===")
r = subprocess.run(
    [sys.executable, "scripts/validator.py", "--evidence", PACK,
     "--out", f"{PACK}/validator_output_v3.json"],
    capture_output=True, text=True
)
test("validator exit 0", r.returncode == 0, f"exit={r.returncode}, stderr={r.stderr[:200]}")
test("validator says PASS", "PASS" in r.stdout, f"stdout={r.stdout}")

# --- TEST 7: Critic multi-strategy matching ---
print("\n=== TEST 7: Critic multi-strategy matching ===")
from agents.critic import CriticAgent
from core.model_loader import ModelLoader
test_claims = [
    {"title": "Open Port: 80", "evidence_snippet": "80/tcp  open     http",
     "tool": "nmap", "file_path": "rt1_nmap_safe.txt"},
    {"title": "SQL Injection: searchFor (POST)",
     "evidence_snippet": "Parameter: searchFor (POST)",
     "tool": "sqlmap", "file_path": "rt3_sqlmap_0.txt"},
    {"title": "SQLi Type Detected: boolean-based blind",
     "evidence_snippet": "Type: boolean-based blind",
     "tool": "sqlmap", "file_path": "rt3_sqlmap_0.txt"},
]
ml = ModelLoader()
critic = CriticAgent(ml)
vr = critic._validate_claims(test_claims, PACK, "")
s = vr["summary"]
test(f"validated >= 2 (got {s['validated_ok']})", s["validated_ok"] >= 2)
test(f"integrity = 0 (got {s['rejected_integrity']})", s["rejected_integrity"] == 0)

# --- Summary ---
print(f"\n{'='*60}")
total = passed + failed
print(f"Results: {passed}/{total} passed, {failed} failed")
if failed == 0:
    print("ALL TESTS PASSED")
else:
    print("SOME TESTS FAILED")
    sys.exit(1)
