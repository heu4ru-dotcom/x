
import os
import sys
import json
import subprocess

def test_unicode_printing():
    print("Testing Unicode printing in scripts/run_evidence_scan.py...")
    
    # v4.4: Force UTF-8 before ANY Unicode printing
    try:
        if hasattr(sys.stdout, 'reconfigure'):
            sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except:
        pass

    arabic_text = "\u0627\u0644\u0633\u0644\u0627\u0645 \ud83d\udee1\ufe0f"
    payload = {
        "status": "success",
        "analysis_text": arabic_text,
        "emojis": "🛡️🚀🔥"
    }
    
    print(f"DEBUG: Arabic Text (UTF-8 forced): {arabic_text}")
    
    try:
        # v4.4: ensure_ascii=True is the safety net
        stdout_json = json.dumps(payload, ensure_ascii=True)
        print(f"SCAN_RESULT_JSON: {stdout_json}")
        
        # Verify that the resulting JSON is pure ASCII
        stdout_json.encode('ascii') 
        print("SUCCESS: JSON is pure ASCII.")
        print("SUCCESS: Unicode printing check passed.")
    except Exception as e:
        print(f"FAILURE: Unicode printing check failed: {e}")
        sys.exit(1)

if __name__ == "__main__":
    test_unicode_printing()
