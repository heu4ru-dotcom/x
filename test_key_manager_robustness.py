import os
import unittest
from unittest.mock import patch
from key_manager import GeminiKeyManager

class TestKeyManagerRobustness(unittest.TestCase):
    
    @patch.dict(os.environ, {"GEMINI_API_KEYS": "key1,key2,AIzaRealKey1"})
    def test_placeholder_filtering(self):
        """Test that placeholders are filtered out and real keys are kept."""
        km = GeminiKeyManager()
        self.assertEqual(len(km.keys), 1)
        self.assertEqual(km.keys[0], "AIzaRealKey1")
        
    @patch.dict(os.environ, {"GOOGLE_API_KEY": "AIzaGoogleKey1"})
    def test_fallback_to_google_key(self):
        """Test that it falls back to GOOGLE_API_KEY if others are missing."""
        # Clear other vars just in case
        with patch.dict(os.environ, {"GEMINI_API_KEYS": "", "GEMINI_API_KEY": ""}):
            km = GeminiKeyManager()
            self.assertEqual(len(km.keys), 1)
            self.assertEqual(km.keys[0], "AIzaGoogleKey1")

    @patch.dict(os.environ, {"GEMINI_API_KEYS": "key1,key2"})
    def test_all_placeholders_error(self):
        """Test that it raises an error if only placeholders are found."""
        with self.assertRaises(ValueError) as cm:
            GeminiKeyManager()
        self.assertIn("Only placeholder keys found", str(cm.exception))

if __name__ == "__main__":
    unittest.main()
