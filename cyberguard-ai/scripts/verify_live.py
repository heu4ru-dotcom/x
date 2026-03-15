import requests
import sys

BASE_URL = "http://127.0.0.1:8000"

def check_endpoint(method, endpoint, expected_code=200):
    url = f"{BASE_URL}{endpoint}"
    try:
        if method == "GET":
            resp = requests.get(url)
        print(f"[{resp.status_code}] {method} {endpoint}")
        if resp.status_code != expected_code:
            print(f"❌ Failed: Expected {expected_code}, got {resp.status_code}")
            print(resp.text)
            return False
        return resp
    except Exception as e:
        print(f"❌ Connection Error to {url}: {e}")
        return False

print("--- Checking System Health ---")
# 1. Health Check
resp = check_endpoint("GET", "/api/health")
if resp:
    data = resp.json()
    print(f"✅ Version: {data.get('version')}")
    print(f"✅ Docker: {data['components']['docker']}")
    
# 2. Main Page
resp = check_endpoint("GET", "/")
if resp:
    if "CYBERGUARD-AI" in resp.text:
        print("✅ Dashboard HTML loaded")
    else:
        print("❌ Dashboard HTML missing title")

# 3. Stats
resp = check_endpoint("GET", "/api/stats")
if resp:
    print(f"✅ Stats: {resp.json()}")

print("\n--- Verification Complete ---")
