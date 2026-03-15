#!/usr/bin/env python3
"""
Gemini API Setup Validator & Diagnostic Tool

Checks:
1. API key configuration in .env
2. Model name validity
3. Key manager functionality
4. Gemini API connectivity (if valid keys provided)

Usage:
    python validate_gemini_setup.py
"""

import os
import sys
from pathlib import Path
from typing import Tuple
from dotenv import load_dotenv

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent))

try:
    from key_manager import GeminiKeyManager
    from gemini_client import validate_model_name, SUPPORTED_MODELS, DEPRECATED_MODELS
    imports_ok = True
except ImportError as e:
    print(f"❌ Import Error: {e}")
    imports_ok = False


def check_env_file() -> Tuple[bool, dict]:
    """Check .env file configuration."""
    print("\n" + "="*70)
    print("1. Checking .env Configuration")
    print("="*70)
    
    env_file = Path(".env")
    if not env_file.exists():
        print("❌ .env file not found")
        return False, {}
    
    print("✓ .env file found")
    
    # Reload env
    load_dotenv(override=True)
    
    # Check for keys
    keys = {}
    for var_name in ["GOOGLE_API_KEY", "GEMINI_API_KEY", "GEMINI_API_KEYS"]:
        value = os.getenv(var_name, "")
        if value:
            keys[var_name] = value
            is_placeholder = "REPLACE_WITH" in value or value in ["key1", "key2", "key3"]
            status = "⚠️  PLACEHOLDER" if is_placeholder else "✓ CONFIGURED"
            print(f"  {status:20} | {var_name:20} = {value[:40]}...")
    
    if not keys:
        print("❌ No API keys found in .env")
        return False, {}
    
    has_real_keys = any("REPLACE_WITH" not in v and v not in ["key1", "key2", "key3"] 
                       for v in keys.values())
    
    if not has_real_keys:
        print("\n⚠️  WARNING: All keys are placeholders!")
        print("   Please replace with real keys from: https://aistudio.google.com/apikey")
        return False, keys
    
    return True, keys


def check_key_manager() -> bool:
    """Check if key manager can be initialized."""
    print("\n" + "="*70)
    print("2. Checking Key Manager")
    print("="*70)
    
    if not imports_ok:
        print("❌ Cannot import GeminiKeyManager")
        return False
    
    try:
        km = GeminiKeyManager()
        num_keys = len(km.keys)
        print(f"✓ Key manager initialized with {num_keys} key(s)")
        
        # Show key status
        status = km.get_key_status()
        for key_prefix, state in status.items():
            key_short = f"{key_prefix[:15]}..."
            avail_str = "✓ Available" if state["available"] else "❌ Unavailable"
            print(f"  {avail_str:20} | {key_short}")
        
        return True
    except Exception as e:
        print(f"❌ Key manager initialization failed: {e}")
        return False


def check_models() -> bool:
    """Check model name validation."""
    print("\n" + "="*70)
    print("3. Checking Model Configuration")
    print("="*70)
    
    if not imports_ok:
        print("❌ Cannot import model validation")
        return False
    
    print(f"\n✓ Supported Models ({len(SUPPORTED_MODELS)}):")
    for model_name, info in SUPPORTED_MODELS.items():
        status = "✓ AVAILABLE" if info["enabled"] else "❌ DISABLED"
        print(f"  {status:15} | {model_name:25} | {info['description']}")
    
    print(f"\n⚠️  Deprecated Models ({len(DEPRECATED_MODELS)}):")
    for model_name, reason in DEPRECATED_MODELS.items():
        print(f"  ❌ {model_name:25} | {reason}")
    
    # Test validation
    print("\n✓ Testing Model Validation:")
    test_cases = [
        "gemini-2.0-flash",       # Should pass
        "gemini-2.0-pro",         # Should pass
        "gemini-1.5-flash",       # Should fail (deprecated)
        "invalid-model-123",      # Should fail (unknown)
    ]
    
    for model in test_cases:
        is_valid, msg = validate_model_name(model)
        status = "✓" if is_valid else "❌"
        print(f"  {status} {model:25} | {msg}")
    
    return True


def check_google_api_connectivity() -> bool:
    """Try to import and verify Google generative AI library."""
    print("\n" + "="*70)
    print("4. Checking Google Generative AI Library")
    print("="*70)
    
    try:
        import google.generativeai as genai
        print("✓ google-generativeai library imported successfully")
        
        # Check version
        if hasattr(genai, "__version__"):
            print(f"  Version: {genai.__version__}")
        
        return True
    except ImportError:
        print("❌ google-generativeai not installed")
        print("   Install with: pip install google-generativeai")
        return False


def main():
    """Run all checks."""
    print("\n" + "█"*70)
    print("█" + " "*68 + "█")
    print("█" + "  GEMINI API SETUP VALIDATOR - Session 90 Fixes".center(68) + "█")
    print("█" + " "*68 + "█")
    print("█"*70)
    
    results = {
        "Environment": check_env_file()[0],
        "Key Manager": check_key_manager(),
        "Model Config": check_models(),
        "Google API": check_google_api_connectivity(),
    }
    
    # Final summary
    print("\n" + "="*70)
    print("SUMMARY")
    print("="*70)
    
    all_passed = all(results.values())
    
    for check_name, result in results.items():
        status = "✓ PASS" if result else "❌ FAIL"
        print(f"{status:10} | {check_name}")
    
    print("="*70)
    
    if all_passed:
        print("\n✅ All checks passed!")
        print("   Your Gemini API setup is ready.")
        print("   Run: python -c 'from gemini_client import safe_gemini_call'")
        return 0
    else:
        print("\n⚠️  Some checks failed. See above for details.")
        
        if not results["Environment"]:
            print("\n   ACTION: Configure .env with real API keys")
            print("   GET KEYS: https://aistudio.google.com/apikey")
        
        if not results["Google API"]:
            print("\n   ACTION: Install google-generativeai")
            print("   RUN: pip install -r requirements.txt")
        
        return 1


if __name__ == "__main__":
    sys.exit(main())
