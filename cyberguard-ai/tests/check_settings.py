
import os
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../")))

from core.config import settings, load_env

def check_settings():
    print(f"Current Working Directory: {os.getcwd()}")
    print(f"ENV CG_DISABLE_SSRF_GUARD: {os.environ.get('CG_DISABLE_SSRF_GUARD')}")
    
    load_env()
    print(f"After load_env() CG_DISABLE_SSRF_GUARD: {os.environ.get('CG_DISABLE_SSRF_GUARD')}")
    print(f"Settings DISABLE_SSRF_GUARD: {settings.DISABLE_SSRF_GUARD}")

if __name__ == "__main__":
    check_settings()
