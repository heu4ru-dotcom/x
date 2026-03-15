
import requests
import json

# Try to get the session token if possible, or we'll have to skip auth check
# For local testing, we might need a valid session cookie.
# But we can at least check if the endpoint exists and returns 400/403.

BASE_URL = "http://localhost:8000"

def test_scan():
    payload = {
        "target": "example.com",
        "model": "qwen2.5:7b",
        "mode": "standard",
        "engagement_id": None
    }
    
    # We expect a 403 because we don't have a token, but let's see if we get a 400
    try:
        resp = requests.post(f"{BASE_URL}/api/scan", json=payload)
        print(f"Status: {resp.status_code}")
        print(f"Body: {resp.text}")
    except Exception as e:
        print(f"Connection failed: {e}")

if __name__ == "__main__":
    test_scan()
