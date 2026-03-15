import requests
try:
    response = requests.get("http://127.0.0.1:8000/")
    print(f"Status Code: {response.status_code}")
    print(f"Content Length: {len(response.text)}")
    if "<title>" in response.text:
        start = response.text.find("<title>") + 7
        end = response.text.find("</title>")
        print(f"Page Title: {response.text[start:end]}")
    else:
        print("Page Title: Not found")
except Exception as e:
    print(f"Error: {e}")
