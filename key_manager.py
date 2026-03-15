import os
import threading
import time
from itertools import cycle
from dotenv import load_dotenv
from typing import Optional, Dict


class GeminiKeyManager:
    """
    Manages multiple Gemini API keys with round-robin rotation and automatic failover.
    Tracks key state (exhausted/cooldown) and ensures thread-safe operations.
    """
    
    # List of common placeholders to ignore
    PLACEHOLDERS = ["key1", "key2", "key3", "key4", "your_key_here", "AIzaSy..."]

    def __init__(self, cooldown_duration: int = 3600):
        """
        Initialize the key manager.
        
        Args:
            cooldown_duration: Cooldown period in seconds after a key is marked exhausted (default: 1 hour)
        """
        load_dotenv()
        
        # 1. Load keys from multiple environment variable options
        api_keys_str = os.getenv("GEMINI_API_KEYS", "") or \
                       os.getenv("GEMINI_API_KEY", "") or \
                       os.getenv("GOOGLE_API_KEY", "")
        
        if not api_keys_str:
            raise ValueError(
                "Gemini API key not found. Please set GEMINI_API_KEY or GOOGLE_API_KEY in your .env file."
            )
        
        # 2. Extract and filter keys
        raw_keys = [key.strip() for key in api_keys_str.split(",") if key.strip()]
        self.keys = [k for k in raw_keys if k not in self.PLACEHOLDERS]
        
        if not self.keys:
            if raw_keys:
                raise ValueError(
                    f"Only placeholder keys found: {raw_keys}. "
                    "Please replace them with real API keys from https://aistudio.google.com/apikey"
                )
            raise ValueError("No valid API keys found in environment variables")
        
        # Initialize round-robin cycle
        self.key_cycle = cycle(self.keys)
        self.current_key = next(self.key_cycle)
        
        # Track key state: {key: {"exhausted": bool, "cooldown_until": timestamp}}
        self.key_state: Dict[str, Dict] = {
            key: {"exhausted": False, "cooldown_until": 0} for key in self.keys
        }
        
        self.cooldown_duration = cooldown_duration
        self.lock = threading.Lock()  # Thread-safety
    
    def get_key(self) -> Optional[str]:
        """
        Get the next available API key.
        Skips keys that are currently in cooldown.
        
        Returns:
            A valid API key string, or None if all keys are exhausted/in cooldown.
        """
        with self.lock:
            current_time = time.time()
            attempts = 0
            max_attempts = len(self.keys)
            
            while attempts < max_attempts:
                self.current_key = next(self.key_cycle)
                state = self.key_state[self.current_key]
                
                # Check if key is available
                if not state["exhausted"] and current_time >= state["cooldown_until"]:
                    return self.current_key
                
                attempts += 1
            
            # All keys are exhausted or in cooldown
            return None
    
    def mark_exhausted(self, key: str) -> None:
        """
        Mark an API key as exhausted and set its cooldown period.
        
        Args:
            key: The API key to mark as exhausted
        """
        with self.lock:
            if key in self.key_state:
                current_time = time.time()
                self.key_state[key] = {
                    "exhausted": True,
                    "cooldown_until": current_time + self.cooldown_duration
                }
    
    def reset_key(self, key: str) -> None:
        """
        Reset a key's exhausted status and cooldown.
        Useful for manual recovery or testing.
        
        Args:
            key: The API key to reset
        """
        with self.lock:
            if key in self.key_state:
                self.key_state[key] = {"exhausted": False, "cooldown_until": 0}
    
    def get_key_status(self) -> Dict:
        """
        Get the current status of all keys.
        
        Returns:
            Dictionary with key status information
        """
        with self.lock:
            current_time = time.time()
            status = {}
            for key in self.keys:
                state = self.key_state[key]
                is_available = (
                    not state["exhausted"] 
                    and current_time >= state["cooldown_until"]
                )
                status[key] = {
                    "available": is_available,
                    "exhausted": state["exhausted"],
                    "cooldown_remaining": max(
                        0, state["cooldown_until"] - current_time
                    )
                }
            return status
