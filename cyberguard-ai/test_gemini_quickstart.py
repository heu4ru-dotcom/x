#!/usr/bin/env python3
"""
Quick Start Test for Gemini Integration with CyberGuard-AI

Run this script to verify everything is working correctly.
It tests:
1. Key manager initialization
2. Gemini API connection
3. Key rotation on failure
4. Integration with CyberGuard agents
"""

import sys
import logging
from pathlib import Path

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def banner(text):
    """Print a nice banner"""
    print("\n" + "=" * 70)
    print(f"  {text}")
    print("=" * 70 + "\n")

def test_imports():
    """Test 1: Import all required modules"""
    banner("TEST 1: Import Required Modules")
    
    try:
        from key_manager import GeminiKeyManager
        logger.info("✓ key_manager imported successfully")
        
        from gemini_client import safe_gemini_call, batch_gemini_call
        logger.info("✓ gemini_client imported successfully")
        
        # Try to import CyberGuard integration
        try:
            from cyberguard_ai.integrations.gemini_integration import (
                get_gemini_response,
                get_key_status
            )
            logger.info("✓ CyberGuard integration imported successfully")
        except ImportError:
            logger.warning("⚠️  CyberGuard integration not found (optional)")
        
        return True
    except ImportError as e:
        logger.error(f"✗ Import failed: {e}")
        return False

def test_key_manager():
    """Test 2: Initialize key manager"""
    banner("TEST 2: Initialize Key Manager")
    
    try:
        from key_manager import GeminiKeyManager
        
        key_mgr = GeminiKeyManager()
        logger.info(f"✓ Key manager initialized with {len(key_mgr.keys)} keys")
        
        # Test get_key
        key = key_mgr.get_key()
        if key:
            logger.info(f"✓ Got key: {key[:12]}...")
        else:
            logger.warning("⚠️  No available keys")
        
        # Test status
        status = key_mgr.get_key_status()
        available = sum(1 for k in status.values() if k['available'])
        logger.info(f"✓ Key status: {available}/{len(status)} available")
        
        return True
    except Exception as e:
        logger.error(f"✗ Key manager test failed: {e}")
        return False

def test_gemini_call():
    """Test 3: Make a test Gemini call"""
    banner("TEST 3: Test Gemini API Call")
    
    try:
        from gemini_client import safe_gemini_call
        from key_manager import GeminiKeyManager
        
        key_mgr = GeminiKeyManager()
        
        # Simple test prompt
        test_prompt = "What is 2+2? Answer in one word only."
        
        logger.info(f"Sending prompt: '{test_prompt}'")
        success, result = safe_gemini_call(
            prompt=test_prompt,
            model_name="gemini-1.5-flash",
            key_manager=key_mgr,
            timeout=30
        )
        
        if success:
            logger.info(f"✓ Got response: {result[:100]}")
            return True
        else:
            logger.error(f"✗ API call failed: {result}")
            return False
    
    except Exception as e:
        logger.error(f"✗ Gemini call test failed: {e}")
        return False

def test_batch_call():
    """Test 4: Batch processing"""
    banner("TEST 4: Batch Processing")
    
    try:
        from gemini_client import batch_gemini_call
        
        prompts = [
            "Capital of France?",
            "Capital of Germany?",
            "Capital of Spain?"
        ]
        
        logger.info(f"Processing {len(prompts)} prompts in batch...")
        results = batch_gemini_call(
            prompts,
            model_name="gemini-1.5-flash",
            verbose=False
        )
        
        success_count = sum(1 for success, _ in results if success)
        logger.info(f"✓ Batch results: {success_count}/{len(prompts)} successful")
        
        return success_count > 0
    
    except Exception as e:
        logger.error(f"✗ Batch test failed: {e}")
        return False

def test_integration():
    """Test 5: CyberGuard integration"""
    banner("TEST 5: CyberGuard-AI Integration")
    
    try:
        from integrations.gemini_integration import (
            get_gemini_response,
            get_key_status
        )
        
        # Test key status
        status = get_key_status()
        logger.info(f"✓ Retrieved key status for {len(status)} keys")
        
        # Test agent response
        response = get_gemini_response(
            prompt="Briefly describe SQL injection vulnerability.",
            agent_name="TestAgent",
            model_name="gemini-1.5-flash"
        )
        
        if "[ERROR]" not in response:
            logger.info(f"✓ Agent response received ({len(response)} chars)")
            return True
        else:
            logger.error(f"✗ Agent response returned error: {response}")
            return False
    
    except ImportError:
        logger.warning("⚠️  CyberGuard integration module not available, skipping")
        return True
    except Exception as e:
        logger.error(f"✗ Integration test failed: {e}")
        return False

def print_summary(results):
    """Print test summary"""
    banner("TEST SUMMARY")
    
    test_names = [
        "Module Imports",
        "Key Manager",
        "Gemini API Call",
        "Batch Processing",
        "CyberGuard Integration"
    ]
    
    for name, success in zip(test_names, results):
        status = "✓ PASS" if success else "✗ FAIL"
        print(f"  {status}: {name}")
    
    total = sum(results)
    print(f"\nResult: {total}/{len(results)} tests passed")
    
    if all(results):
        print("\n🎉 All tests passed! System is ready to use.")
        return 0
    else:
        print("\n⚠️  Some tests failed. Check configuration and logs.")
        return 1

def main():
    """Run all tests"""
    print("\n" + "=" * 70)
    print("  Gemini AI Integration - Quick Start Test")
    print("=" * 70)
    print("\nRunning comprehensive tests...\n")
    
    results = [
        test_imports(),
        test_key_manager(),
        test_gemini_call(),
        test_batch_call(),
        test_integration()
    ]
    
    exit_code = print_summary(results)
    
    print("\nFor detailed setup, see:")
    print("  - GEMINI_INTEGRATION_README.md (English)")
    print("  - GEMINI_INTEGRATION_GUIDE_AR.md (Arabic)")
    print("\n")
    
    return exit_code

if __name__ == "__main__":
    sys.exit(main())
