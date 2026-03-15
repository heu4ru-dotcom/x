import requests
url = "http://127.0.0.1:8000/api/token/"
try:
    resp = requests.post(url, json={"username": "admin", "password": "admin123"})
    print(f"Status: {resp.status_code}")
    print(f"Headers: {dict(resp.headers)}")
    print(f"Body: {resp.text}")
except Exception as e:
    print(f"Error: {e}")
