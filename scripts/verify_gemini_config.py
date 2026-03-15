import os
import sys
from pathlib import Path
from dotenv import load_dotenv

# Add parent directory to path to import key_manager
sys.path.append(str(Path(__file__).resolve().parents[1]))

try:
    from key_manager import GeminiKeyManager
    IMPORT_SUCCESS = True
except ImportError:
    IMPORT_SUCCESS = False

def mask_key(key):
    if not key or len(key) < 8:
        return "********"
    return f"{key[:4]}...{key[-4:]}"

def verify_config():
    print("\n" + "=" * 60)
    print("  Gemini API Configuration Diagnostic Tool")
    print("=" * 60 + "\n")
    
    # 1. Check .env file
    env_path = Path(".env")
    if env_path.exists():
        print(f"[OK] .env file found at: {env_path.absolute()}")
        load_dotenv()
    else:
        print("[FAIL] .env file NOT found in current directory.")
        print("  Please create a .env file with your API key.")
    
    # 2. Check environment variables
    vars_to_check = ["GEMINI_API_KEYS", "GEMINI_API_KEY", "GOOGLE_API_KEY"]
    found_any = False
    
    print("\nChecking environment variables:")
    for var in vars_to_check:
        val = os.getenv(var)
        if val:
            is_placeholder = any(p in val for p in ["key1", "key2", "key3", "key4", "your_key_here", "REPLACE_WITH"])
            status = "[WARN] PLACEHOLDER" if is_placeholder else "[OK] SET"
            print(f"  - {var:16}: {status} ({mask_key(val)})")
            found_any = True
        else:
            print(f"  - {var:16}: NOT SET")
            
    if not found_any:
        print("\n[FAIL] No Gemini-related environment variables found.")
        print("  Recommendation: Add GOOGLE_API_KEY=your_key_here to your .env file.")
        
    # 3. Test KeyManager initialization
    print("\nTesting KeyManager initialization:")
    if not IMPORT_SUCCESS:
        print("[FAIL] Could not import GeminiKeyManager. Ensure you are running from the correct directory.")
        return

    try:
        km = GeminiKeyManager()
        print(f"[OK] KeyManager initialized successfully with {len(km.keys)} key(s).")
        for i, key in enumerate(km.keys):
            valid_format = key.startswith("AIza")
            fmt_status = "[OK] Valid format" if valid_format else "[FAIL] Invalid format (should start with AIza)"
            print(f"  Key {i+1}: {mask_key(key)} | {fmt_status}")
            
        print("\n[DONE] Configuration looks correct!")
        print("You can now run 'python cyberguard-ai/test_gemini_quickstart.py' to test connection.")
        
    except ValueError as e:
        print(f"✗ KeyManager initialization failed: {e}")
        print("\nTip: Make sure your key is a real key from Google AI Studio.")
        print("https://aistudio.google.com/apikey")
    except Exception as e:
        print(f"✗ Unexpected error: {e}")

if __name__ == "__main__":
    verify_config()
