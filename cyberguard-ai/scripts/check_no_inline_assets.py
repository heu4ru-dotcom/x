import os
import re
import sys

TEMPLATE_DIR = os.path.join("ui", "web", "templates")

# Patterns to forbid
FORBIDDEN_PATTERNS = [
    (r"<script(?!.*src=)(?!.*type=[\"']application/json[\"']).*?>", "Inline <script> without src"),
    (r"<style.*?>", "Inline <style> block"),
    (r" style=[\"'].*?[\"']", "Inline style attribute"),
    (r" on\w+=[\"'].*?[\"']", "Inline event handler (onclick, onload, etc.)")
]

def check_templates():
    if not os.path.exists(TEMPLATE_DIR):
        print(f"Template directory not found: {TEMPLATE_DIR}")
        sys.exit(1)

    fail = False
    for root, _, files in os.walk(TEMPLATE_DIR):
        for file in files:
            if not file.endswith(".html"):
                continue
            
            path = os.path.join(root, file)
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
            
            for pattern, desc in FORBIDDEN_PATTERNS:
                matches = re.findall(pattern, content, re.IGNORECASE | re.DOTALL)
                if matches:
                    print(f"❌ VIOLATION in {path}: {desc}")
                    for m in matches[:3]: # Show first 3
                        print(f"   Found: {m[:50]}...")
                    fail = True

    if fail:
        print("\n[FAIL] CSP VIOLATION: Templates contain inline assets or handlers.")
        print("   Please move code to static JS/CSS files.")
        sys.exit(1)
    else:
        print("[PASS] CSP CHECK PASSED: No inline assets found in templates.")
        sys.exit(0)

if __name__ == "__main__":
    check_templates()
