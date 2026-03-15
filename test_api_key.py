#!/usr/bin/env python3
"""
Test script to verify Gemini API key is working correctly
"""

from gemini_client import safe_gemini_call
import logging

logging.basicConfig(level=logging.INFO, format='%(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

print('\n' + '='*70)
print('TESTING GEMINI API WITH YOUR KEY')
print('='*70 + '\n')

# Test 1: Simple test prompt
print('Test 1: Simple Connectivity Test')
print('-'*70)
prompt = "Reply with 'Connection successful' to confirm API is working"
success, result = safe_gemini_call(prompt, model_name='gemini-2.0-flash')

print(f'✓ Status: {"SUCCESS ✅" if success else "FAILED ❌"}')
print(f'✓ Model: gemini-2.0-flash')
print(f'✓ Response (first 300 chars):\n   {result[:300]}\n')

if success:
    print('✅ API KEY WORKS! Gemini is ready for integration!\n')
    
    # Test 2: Security analysis test
    print('\nTest 2: Security Analysis Capability')
    print('-'*70)
    security_prompt = """Analyze this security finding:
    Finding: Open port 80 (HTTP) detected on server
    Impact: High - unencrypted communication possible
    
    Provide 3 recommendations in one sentence each."""
    
    success2, result2 = safe_gemini_call(security_prompt, model_name='gemini-2.0-flash', temperature=0.7)
    
    if success2:
        print('✅ Security analysis works!')
        print(f'Response:\n{result2}\n')
    else:
        print(f'❌ Security analysis failed: {result2}\n')
else:
    print(f'❌ API Connection Error: {result}\n')

print('='*70)
print('TEST COMPLETE')
print('='*70 + '\n')
